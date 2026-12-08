"""Narrow service boundary for the non-generative Fraud Resolution foundation.

This module accepts only contracts and trusted evidence/case scopes supplied by server-side
read adapters. It has no dependency on the operational mutation API, the LLM client, or MCP writes.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Mapping

from sqlalchemy import select

from fraudguard import config, observabilidad
from fraudguard.audit import casos, ejecuciones
from fraudguard.resolution_store import (ResolutionScopeError, persist_recommendation, persist_run,
                                         update_run)
from fraudguard.schemas import ResolutionEvidence, ResolutionRecommendation, ResolutionRun

log = logging.getLogger("fraudguard.resolution")


def _reject(code: str, resolution_run_id: str | None = None) -> None:
    log.warning("resolution_guardrail_rejected code=%s resolution_run_id=%s",
                code, resolution_run_id or "unavailable")


def ensure_shadow_contract(run: ResolutionRun) -> None:
    """Fail closed on disabled feature or any attempted non-shadow execution."""
    if not config.RESOLUTION_ENABLED:
        _reject("feature_disabled", run.resolution_run_id)
        raise RuntimeError("fraud_resolution_disabled")
    if run.shadow_mode is not True:
        _reject("shadow_mode_required", run.resolution_run_id)
        raise PermissionError("fraud_resolution_shadow_mode_required")
    if run.eligible_cases > config.RESOLUTION_MAX_CASES_PER_RUN:
        _reject("case_limit_exceeded", run.resolution_run_id)
        raise ValueError("fraud_resolution_case_limit_exceeded")


def start_resolution(engine, run: ResolutionRun) -> bool:
    ensure_shadow_contract(run)
    _check_payload_size(run.model_dump(mode="json"), config.RESOLUTION_MAX_RESULT_BYTES)
    if run.status not in {"CREATED", "RUNNING"}:
        raise ValueError("new resolution run must be CREATED or RUNNING")
    case_refs = _authorized_case_refs(engine, run.operational_run_id)
    with engine.connect() as conn:
        operational = conn.execute(select(ejecuciones.c.estado).where(
            ejecuciones.c.run_id == run.operational_run_id)).scalar_one_or_none()
    if operational != "completado" or run.eligible_cases > len(case_refs):
        _reject("operational_run_scope_unavailable", run.resolution_run_id)
        raise ResolutionScopeError("operational execution is incomplete or outside the verified case scope")
    with observabilidad.span("fraud_resolution_run_start", observabilidad.activo(),
                             run_id=run.operational_run_id, agente="fraud_resolution",
                             resolution_run_id=run.resolution_run_id,
                             n_casos=run.eligible_cases) as span:
        created = persist_run(engine, run)
        observabilidad.salidas(span, estado=run.status, n_casos=run.eligible_cases)
    return created


def advance_resolution(engine, run: ResolutionRun) -> None:
    ensure_shadow_contract(run)
    _check_payload_size(run.model_dump(mode="json"), config.RESOLUTION_MAX_RESULT_BYTES)
    with observabilidad.span("fraud_resolution_run_update", observabilidad.activo(),
                             run_id=run.operational_run_id, agente="fraud_resolution",
                             resolution_run_id=run.resolution_run_id,
                             n_casos=run.processed_cases) as span:
        update_run(engine, run)
        observabilidad.salidas(span, estado=run.status, n_casos=run.processed_cases)


def record_recommendation(engine, recommendation: ResolutionRecommendation, *,
                          authorized_evidence: Mapping[str, ResolutionEvidence],
                          authorized_case_refs: set[str] | None = None) -> bool:
    ensure_recommendation_shadow(recommendation)
    _check_payload_size(recommendation.model_dump(mode="json"), config.RESOLUTION_MAX_RESULT_BYTES)
    try:
        with observabilidad.span("fraud_resolution_recommendation", observabilidad.activo(),
                                 run_id=recommendation.operational_run_id, agente="fraud_resolution",
                                 resolution_run_id=recommendation.resolution_run_id,
                                 recommendation_id=recommendation.recommendation_id,
                                 case_ref=recommendation.case_ref) as span:
            created = persist_recommendation(engine, recommendation, authorized_evidence,
                authorized_case_refs if authorized_case_refs is not None else
                _authorized_case_refs(engine, recommendation.operational_run_id))
            observabilidad.salidas(span, estado="persisted" if created else "idempotent_replay",
                                   evidence_ref_count=len(recommendation.favorable_evidence)
                                   + len(recommendation.contradictory_evidence))
    except ResolutionScopeError:
        _reject("scope_or_evidence_validation_failed", recommendation.resolution_run_id)
        raise
    return created


def ensure_recommendation_shadow(recommendation: ResolutionRecommendation) -> None:
    if not config.RESOLUTION_ENABLED:
        _reject("feature_disabled", recommendation.resolution_run_id)
        raise RuntimeError("fraud_resolution_disabled")
    if recommendation.shadow_mode is not True:
        _reject("shadow_mode_required", recommendation.resolution_run_id)
        raise PermissionError("fraud_resolution_shadow_mode_required")
    if (len(recommendation.favorable_evidence) + len(recommendation.contradictory_evidence)
            > config.RESOLUTION_MAX_EVIDENCE_PER_RECOMMENDATION):
        _reject("evidence_limit_exceeded", recommendation.resolution_run_id)
        raise ValueError("fraud_resolution_evidence_limit_exceeded")


def _check_payload_size(payload: dict, limit: int) -> None:
    if len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > limit:
        _reject("payload_limit_exceeded", payload.get("resolution_run_id"))
        raise ValueError("fraud_resolution_payload_limit_exceeded")


def _authorized_case_refs(engine, operational_run_id: str) -> set[str]:
    """Resolve the same run-local aliases as the read API from persisted operational cases."""
    with engine.connect() as conn:
        rows = conn.execute(select(casos.c.id, casos.c.categoria, casos.c.prioridad,
                                  casos.c.score_modelo).where(casos.c.run_id == operational_run_id)
                            .order_by(casos.c.id)).mappings().all()
    rank = {config.CAT_FRAUDE: 0, config.CAT_SEGUIMIENTO: 1, config.CAT_FP: 2}
    ordered = sorted(rows, key=lambda row: (rank.get(row["categoria"], 99),
                                            row["prioridad"] != "Alta",
                                            -(row["score_modelo"] or 0), row["id"]))
    return {f"CASE-{index:04d}" for index, _ in enumerate(ordered, start=1)}
