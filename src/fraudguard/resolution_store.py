"""Append-only persistence for experimental Fraud Resolution runs and recommendations.

This store deliberately imports no operational write API. Its schema is additive and separate from
the operational case/review tables. Recommendation evidence must be checked against an authorized
catalog by the caller before it can be persisted.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone

from sqlalchemy import (Boolean, Column, ForeignKey, Integer, MetaData, String, Table, Text,
                        UniqueConstraint, create_engine, func, insert, select, update)

from fraudguard.schemas import ResolutionEvidence, ResolutionRecommendation, ResolutionRun

RESOLUTION_METADATA = MetaData()
resolution_runs = Table(
    "resolution_runs", RESOLUTION_METADATA,
    Column("resolution_run_id", String(32), primary_key=True),
    Column("operational_run_id", String(32), nullable=False, index=True),
    Column("owner_ref", String(80), nullable=False, index=True),
    Column("status", String(16), nullable=False, index=True),
    Column("started_at", String(40), nullable=False),
    Column("finished_at", String(40)),
    Column("eligible_cases", Integer, nullable=False),
    Column("processed_cases", Integer, nullable=False),
    Column("recommendation_count", Integer, nullable=False),
    Column("abstention_count", Integer, nullable=False),
    Column("error_count", Integer, nullable=False),
    Column("component_version", String(64), nullable=False),
    Column("policy_version", String(64), nullable=False),
    Column("config_version", String(64), nullable=False),
    Column("trace_id", String(32), nullable=False, index=True),
    Column("performance_metrics_json", Text, nullable=False),
    Column("shadow_mode", Boolean, nullable=False),
    Column("payload_json", Text, nullable=False),
)
resolution_recommendations = Table(
    "resolution_recommendations", RESOLUTION_METADATA,
    Column("recommendation_id", String(32), primary_key=True),
    Column("resolution_run_id", String(32), ForeignKey("resolution_runs.resolution_run_id"),
           nullable=False, index=True),
    Column("operational_run_id", String(32), nullable=False, index=True),
    Column("case_ref", String(9), nullable=False),
    Column("action", String(32), nullable=False, index=True),
    Column("created_at", String(40), nullable=False),
    Column("trace_id", String(32), nullable=False, index=True),
    Column("shadow_mode", Boolean, nullable=False),
    Column("payload_json", Text, nullable=False),
    UniqueConstraint("resolution_run_id", "operational_run_id", "case_ref",
                     name="uq_resolution_recommendation_per_case_run"),
)


class ResolutionConflict(RuntimeError):
    """An immutable ID was reused with different content or scope."""


class ResolutionScopeError(PermissionError):
    """Recommendation does not match its parent run or authorized evidence catalog."""


def create_schema(engine) -> None:
    """Create only the two additive resolution tables; safe to call repeatedly."""
    RESOLUTION_METADATA.create_all(engine, checkfirst=True)


def schema_available(engine) -> bool:
    from sqlalchemy import inspect

    return {"resolution_runs", "resolution_recommendations"} <= set(inspect(engine).get_table_names())


def make_engine(database_url: str):
    return create_engine(database_url, future=True, pool_pre_ping=True)


def _run_values(run: ResolutionRun) -> dict:
    payload = run.model_dump(mode="json")
    return {
        "resolution_run_id": run.resolution_run_id,
        "operational_run_id": run.operational_run_id,
        "owner_ref": run.owner_ref,
        "status": run.status,
        "started_at": run.started_at.isoformat(),
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "eligible_cases": run.eligible_cases,
        "processed_cases": run.processed_cases,
        "recommendation_count": run.recommendation_count,
        "abstention_count": run.abstention_count,
        "error_count": run.error_count,
        "component_version": run.component_version,
        "policy_version": run.policy_version,
        "config_version": run.config_version,
        "trace_id": run.trace_id,
        "performance_metrics_json": __import__("json").dumps(run.performance_metrics, sort_keys=True),
        "shadow_mode": True,
        "payload_json": run.model_dump_json(),
    }


def persist_run(engine, run: ResolutionRun) -> bool:
    """Insert run; identical replay is idempotent, changed content under same ID is rejected."""
    if not schema_available(engine):
        raise RuntimeError("resolution_schema_unavailable")
    values = _run_values(run)
    with engine.begin() as conn:
        old = conn.execute(select(resolution_runs).where(
            resolution_runs.c.resolution_run_id == run.resolution_run_id)).mappings().first()
        if old:
            if old["payload_json"] != values["payload_json"]:
                raise ResolutionConflict("resolution run ID reused with different content")
            return False
        conn.execute(insert(resolution_runs).values(**values))
    return True


def update_run(engine, run: ResolutionRun) -> None:
    """Advance one run without changing its owner, operational scope, or accumulated counters."""
    if not schema_available(engine):
        raise RuntimeError("resolution_schema_unavailable")
    values = _run_values(run)
    with engine.begin() as conn:
        old = conn.execute(select(resolution_runs).where(
            resolution_runs.c.resolution_run_id == run.resolution_run_id).with_for_update()).mappings().first()
        if old is None:
            raise KeyError("resolution_run_not_found")
        if old["operational_run_id"] != run.operational_run_id or old["owner_ref"] != run.owner_ref:
            raise ResolutionScopeError("resolution run scope is immutable")
        old_payload = __import__("json").loads(old["payload_json"])
        new_payload = __import__("json").loads(values["payload_json"])
        if (old_payload.get("policy_snapshot") != new_payload.get("policy_snapshot")
                or old["policy_version"] != run.policy_version):
            raise ResolutionConflict("resolution policy snapshot is immutable")
        # Error count describes unresolved case failures and may decrease after a controlled resume.
        for field in ("eligible_cases", "processed_cases", "recommendation_count", "abstention_count"):
            if values[field] < old[field]:
                raise ResolutionConflict("resolution run counters cannot decrease")
        actual_count = conn.execute(select(func.count()).select_from(resolution_recommendations).where(
            resolution_recommendations.c.resolution_run_id == run.resolution_run_id)).scalar_one()
        actual_abstentions = conn.execute(select(func.count()).select_from(resolution_recommendations).where(
            resolution_recommendations.c.resolution_run_id == run.resolution_run_id,
            resolution_recommendations.c.action == "ABSTAIN")).scalar_one()
        if actual_count != run.recommendation_count or actual_abstentions != run.abstention_count:
            raise ResolutionConflict("run counters do not match persisted recommendations")
        allowed = {"CREATED": {"CREATED", "RUNNING", "FAILED"},
                   "RUNNING": {"RUNNING", "COMPLETED", "PARTIAL", "FAILED"},
                   "PARTIAL": {"PARTIAL", "RUNNING"},
                   "COMPLETED": {"COMPLETED"}, "FAILED": {"FAILED", "RUNNING"}}
        if run.status not in allowed[old["status"]]:
            raise ResolutionConflict("invalid resolution run state transition")
        conn.execute(update(resolution_runs).where(
            resolution_runs.c.resolution_run_id == run.resolution_run_id).values(**values))


def persist_recommendation(engine, recommendation: ResolutionRecommendation,
                           authorized_evidence: Mapping[str, ResolutionEvidence],
                           authorized_case_refs: set[str]) -> bool:
    """Append only when each attached evidence object exactly matches the server-built catalog."""
    if not schema_available(engine):
        raise RuntimeError("resolution_schema_unavailable")
    with engine.begin() as conn:
        parent = conn.execute(select(resolution_runs).where(
            resolution_runs.c.resolution_run_id == recommendation.resolution_run_id).with_for_update()).mappings().first()
        if parent is None:
            raise KeyError("resolution_run_not_found")
        if parent["operational_run_id"] != recommendation.operational_run_id:
            raise ResolutionScopeError("recommendation belongs to a different operational run")
        if recommendation.case_ref not in authorized_case_refs:
            raise ResolutionScopeError("case reference is outside the verified operational run")
        if not recommendation.shadow_mode or not parent["shadow_mode"]:
            raise ResolutionScopeError("shadow mode is mandatory")
        parent_payload = __import__("json").loads(parent["payload_json"])
        if (parent_payload["component_version"] != recommendation.component_version
                or parent_payload["policy_version"] != recommendation.policy_version):
            raise ResolutionScopeError("recommendation version differs from its parent run")
        current_count = conn.execute(select(func.count()).select_from(resolution_recommendations).where(
            resolution_recommendations.c.resolution_run_id == recommendation.resolution_run_id)).scalar_one()
        if current_count >= parent["eligible_cases"]:
            raise ResolutionConflict("recommendation count exceeds eligible case population")
        citations = [*recommendation.favorable_evidence, *recommendation.contradictory_evidence]
        if not citations and recommendation.action != "ABSTAIN":
            raise ResolutionScopeError("non-abstaining recommendation requires evidence")
        for item in citations:
            catalog_item = authorized_evidence.get(item.evidence_ref)
            if (catalog_item is None or catalog_item != item
                    or item.operational_run_id != recommendation.operational_run_id
                    or item.case_ref != recommendation.case_ref):
                raise ResolutionScopeError("evidence reference is not authorized for this case and source")
        old = conn.execute(select(resolution_recommendations).where(
            resolution_recommendations.c.recommendation_id == recommendation.recommendation_id)).mappings().first()
        if old:
            if old["payload_json"] != recommendation.model_dump_json():
                raise ResolutionConflict("recommendation ID reused with different content")
            return False
        if parent["status"] not in {"CREATED", "RUNNING", "PARTIAL"}:
            raise ResolutionConflict("recommendations cannot be appended to a terminal run")
        duplicate_case = conn.execute(select(resolution_recommendations.c.recommendation_id).where(
            resolution_recommendations.c.resolution_run_id == recommendation.resolution_run_id,
            resolution_recommendations.c.operational_run_id == recommendation.operational_run_id,
            resolution_recommendations.c.case_ref == recommendation.case_ref)).first()
        if duplicate_case:
            raise ResolutionConflict("duplicate recommendation for case in resolution run")
        conn.execute(insert(resolution_recommendations).values(
            recommendation_id=recommendation.recommendation_id,
            resolution_run_id=recommendation.resolution_run_id,
            operational_run_id=recommendation.operational_run_id,
            case_ref=recommendation.case_ref,
            action=recommendation.action,
            created_at=recommendation.created_at.isoformat(),
            trace_id=recommendation.trace_id,
            shadow_mode=True,
            payload_json=recommendation.model_dump_json(),
        ))
    return True


def _model(table, row, model):
    if row is None:
        return None
    import json
    data = json.loads(row["payload_json"])
    return model.model_validate(data)


def get_run(engine, resolution_run_id: str) -> ResolutionRun | None:
    with engine.connect() as conn:
        row = conn.execute(select(resolution_runs).where(
            resolution_runs.c.resolution_run_id == resolution_run_id)).mappings().first()
    return _model(resolution_runs, row, ResolutionRun)


def reconcile_stale_running_run(engine, resolution_run_id: str, *, stale_after_seconds: float) -> bool:
    """Turn an abandoned RUNNING row into resumable PARTIAL without deleting evidence."""
    if stale_after_seconds <= 0:
        raise ValueError("stale threshold must be positive")
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        row = conn.execute(select(resolution_runs).where(
            resolution_runs.c.resolution_run_id == resolution_run_id).with_for_update()).mappings().first()
        if row is None or row["status"] != "RUNNING":
            return False
        started_at = datetime.fromisoformat(row["started_at"])
        if started_at.tzinfo is None or (now-started_at).total_seconds() < stale_after_seconds:
            return False
        persisted_count = conn.execute(select(func.count()).select_from(resolution_recommendations).where(
            resolution_recommendations.c.resolution_run_id == resolution_run_id)).scalar_one()
        persisted_abstentions = conn.execute(select(func.count()).select_from(resolution_recommendations).where(
            resolution_recommendations.c.resolution_run_id == resolution_run_id,
            resolution_recommendations.c.action == "ABSTAIN")).scalar_one()
        data = __import__("json").loads(row["payload_json"])
        data.update({"status": "PARTIAL", "finished_at": now.isoformat(),
            "processed_cases": int(persisted_count), "recommendation_count": int(persisted_count),
            "abstention_count": int(persisted_abstentions),
            "error_count": max(0, int(row["eligible_cases"])-int(persisted_count))})
        recovered = ResolutionRun.model_validate(data)
        values = _run_values(recovered)
        conn.execute(update(resolution_runs).where(
            resolution_runs.c.resolution_run_id == resolution_run_id).values(**values))
    return True


def list_runs(engine, *, owner_ref: str | None, operational_run_id: str | None,
              status: str | None, limit: int, offset: int) -> tuple[list[ResolutionRun], int]:
    clauses = []
    if owner_ref is not None:
        clauses.append(resolution_runs.c.owner_ref == owner_ref)
    if operational_run_id is not None:
        clauses.append(resolution_runs.c.operational_run_id == operational_run_id)
    if status is not None:
        clauses.append(resolution_runs.c.status == status)
    query = select(resolution_runs).where(*clauses).order_by(
        resolution_runs.c.started_at.desc()).limit(limit).offset(offset)
    with engine.connect() as conn:
        total = conn.execute(select(func.count()).select_from(resolution_runs).where(*clauses)).scalar_one()
        rows = conn.execute(query).mappings().all()
    return [_model(resolution_runs, row, ResolutionRun) for row in rows], int(total)


def list_recommendations(engine, resolution_run_id: str, *, action: str | None,
                         limit: int, offset: int) -> tuple[list[ResolutionRecommendation], int]:
    from sqlalchemy import func
    clauses = [resolution_recommendations.c.resolution_run_id == resolution_run_id]
    if action is not None:
        clauses.append(resolution_recommendations.c.action == action)
    query = select(resolution_recommendations).where(*clauses).order_by(
        resolution_recommendations.c.created_at, resolution_recommendations.c.case_ref).limit(limit).offset(offset)
    with engine.connect() as conn:
        total = conn.execute(select(func.count()).select_from(resolution_recommendations).where(*clauses)).scalar_one()
        rows = conn.execute(query).mappings().all()
    return [_model(resolution_recommendations, row, ResolutionRecommendation) for row in rows], int(total)


def get_recommendation(engine, resolution_run_id: str, recommendation_id: str) -> ResolutionRecommendation | None:
    with engine.connect() as conn:
        row = conn.execute(select(resolution_recommendations).where(
            resolution_recommendations.c.resolution_run_id == resolution_run_id,
            resolution_recommendations.c.recommendation_id == recommendation_id)).mappings().first()
    return _model(resolution_recommendations, row, ResolutionRecommendation)


def action_counts(engine, resolution_run_id: str) -> dict[str, int]:
    from sqlalchemy import func
    with engine.connect() as conn:
        rows = conn.execute(select(resolution_recommendations.c.action, func.count()).where(
            resolution_recommendations.c.resolution_run_id == resolution_run_id).group_by(
                resolution_recommendations.c.action)).all()
    return {str(action): int(count) for action, count in rows}
