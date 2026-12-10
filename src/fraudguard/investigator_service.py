"""Servicio de aplicación del Investigator; API solo autentica y traduce estados HTTP."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import traceback
import uuid
from pydantic import ValidationError

from sqlalchemy import select
from sqlalchemy import MetaData, Table, inspect, desc

from fraudguard import config, observabilidad, runtime_configuration
from fraudguard.audit import AuditLog, casos, ejecuciones
from fraudguard.auth import Principal
from fraudguard.investigator import Investigator, OpenRouterToolPlanner, SENSITIVE, INTENT_VALUES
from fraudguard.investigator_store import InvestigatorAuditStore, make_engine, schema_available
from fraudguard.schemas import (InvestigationFinding, InvestigationRequest,
                                InvestigationCompareRequest, InvestigationUnifiedRequest,
                                InvestigationResponse, INVESTIGATION_RESPONSE_MAX_CHARS,
                                SharedEntitiesResult)
from fraudguard.investigator_performance import (current as current_performance,
    measure as measure_performance, set_investigation_id)
from fraudguard.investigator_analytics import (ANALYTICAL_TOOL_NAMES, finding_catalog_entry,
    verify_analytical_result)


class InvestigatorServiceError(RuntimeError):
    status_code = 503


class InvestigatorDisabled(InvestigatorServiceError):
    status_code = 404


class InvestigatorCredentialsMissing(InvestigatorServiceError):
    status_code = 503


class InvestigatorScopeNotFound(InvestigatorServiceError):
    status_code = 404


class InvestigatorSchemaUnavailable(InvestigatorServiceError):
    status_code = 503


class InvestigatorBudgetExceeded(InvestigatorServiceError):
    status_code = 503


class InvestigatorConversationContextInvalid(InvestigatorServiceError):
    status_code = 409

    def __init__(self, code: str = "conversation_context_invalid"):
        self.code = code if code in {"conversation_context_invalid", "conversation_turn_limit_exceeded"} \
            else "conversation_context_invalid"
        super().__init__(self.code)

    @property
    def public_message(self) -> str:
        if self.code == "conversation_turn_limit_exceeded":
            return "La conversación alcanzó su límite de turnos; inicia una conversación nueva para continuar."
        return "El contexto conversacional venció o ya no coincide con esta selección; inicia una conversación nueva."


_delivery_log = logging.getLogger("fraudguard.investigator.delivery")
_claim_log = logging.getLogger("fraudguard.investigator.claim_validation")
_SAFE_ERROR_CODE = re.compile(r"^[a-zA-Z0-9_.:-]{1,120}$")
_SAFE_VALIDATION_LOC_PART = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def _log_delivery_failure(stage: str, exc: Exception,
                          investigation_id: str | None = None) -> None:
    """Log exception origin without prompts, model output, or arbitrary values."""
    frames = traceback.extract_tb(exc.__traceback__)
    frame = next((item for item in reversed(frames)
                  if os.path.basename(item.filename) in {
                      "investigator_service.py", "schemas.py", "investigator_store.py"}),
                 frames[-1] if frames else None)
    if isinstance(exc, ValidationError):
        safe_id = investigation_id if isinstance(investigation_id, str) \
            and re.fullmatch(r"[a-f0-9]{32}", investigation_id) else "unknown"
        locations = []
        for error in exc.errors(include_input=False):
            loc = []
            for part in error.get("loc", ())[:8]:
                if isinstance(part, int):
                    loc.append(part)
                elif isinstance(part, str) and _SAFE_VALIDATION_LOC_PART.fullmatch(part):
                    loc.append(part)
                else:
                    loc.append("[key]")
            locations.append({"loc": loc, "type": str(error.get("type", "validation_error"))[:80]})
        _delivery_log.error(
            "response_validation_failed stage=%s model=%s locations=%s function=%s line=%s investigation_id=%s",
            stage, getattr(exc, "title", "PydanticModel")[:100],
            json.dumps(locations, separators=(",", ":")), frame.name if frame else "unknown",
            frame.lineno if frame else 0, safe_id)
        return
    raw_message = str(exc)
    message_code = (raw_message if _SAFE_ERROR_CODE.fullmatch(raw_message)
                    and not SENSITIVE.search(raw_message) else "redacted")
    _delivery_log.error("response_delivery_failed stage=%s exception_type=%s function=%s line=%s code=%s",
        stage, type(exc).__name__, frame.name if frame else "unknown",
        frame.lineno if frame else 0, message_code)


def _resolution_evidence_context(recommendations: list[dict]) -> tuple[dict[str, list[dict]], dict[str, dict]]:
    """Expose only persisted evidence attached to the scoped Resolution recommendations."""
    by_case: dict[str, list[dict]] = {}
    catalog: dict[str, dict] = {}
    for recommendation in recommendations:
        case_ref = recommendation.get("case_ref")
        if not isinstance(case_ref, str):
            continue
        evidence_rows: list[dict] = []
        for polarity, field in (("FAVORABLE", "favorable_evidence"),
                                ("CONTRADICTORY", "contradictory_evidence")):
            for evidence in recommendation.get(field, []):
                if not isinstance(evidence, dict):
                    continue
                evidence_ref = evidence.get("evidence_ref")
                if not isinstance(evidence_ref, str) or not evidence_ref:
                    continue
                row = {key: evidence.get(key) for key in (
                    "evidence_ref", "source", "summary", "observed_at", "window",
                    "metrics", "limitations", "provenance", "component_version")}
                row.update({"case_ref": case_ref, "polarity": polarity,
                            "recommendation_action": recommendation.get("action")})
                evidence_rows.append(row)
                catalog[evidence_ref] = {
                    "source": "investigator_analytics",
                    "summary": str(evidence.get("summary") or "Evidencia persistida de Resolution")[:500],
                    "case_ref": case_ref, "evidence_source": evidence.get("source"),
                    "evidence_polarity": polarity,
                    "recommendation_action": recommendation.get("action"),
                    "observed_at": (str(evidence.get("observed_at"))
                                    if evidence.get("observed_at") is not None else None),
                    "window": evidence.get("window") if isinstance(evidence.get("window"), str) else None,
                    "metrics_json": json.dumps(evidence.get("metrics", {}), ensure_ascii=False,
                                                sort_keys=True, separators=(",", ":"))[:1000],
                    "limitations_json": json.dumps(evidence.get("limitations", []), ensure_ascii=False,
                                                    separators=(",", ":"))[:500],
                    "provenance": evidence.get("provenance") if isinstance(evidence.get("provenance"), str) else None,
                    "component_version": evidence.get("component_version")
                        if isinstance(evidence.get("component_version"), str) else None,
                }
        by_case[case_ref] = evidence_rows
    return by_case, catalog


def _log_claim_validation(investigation_id: str | None, codes: list[str]) -> None:
    safe_id = investigation_id if isinstance(investigation_id, str) \
        and re.fullmatch(r"[a-f0-9]{32}", investigation_id) else "unknown"
    counts: dict[str, int] = {}
    for code in codes:
        if re.fullmatch(r"[a-z0-9_]{1,64}", code):
            counts[code] = counts.get(code, 0) + 1
    _claim_log.info("claim_validation investigation_id=%s outcomes=%s",
                    safe_id, json.dumps(counts, sort_keys=True, separators=(",", ":")))


def _json(value):
    if not value:
        return []
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return []


def _ordered_run_cases(audit: AuditLog, run_id: str) -> tuple[dict, list[dict]]:
    runs = audit.query(select(ejecuciones).where(ejecuciones.c.run_id == run_id))
    if not runs or runs[0].get("estado") != "completado":
        raise InvestigatorScopeNotFound("run_scope_not_found")
    rows = audit.query(select(casos).where(casos.c.run_id == run_id).order_by(casos.c.id.asc()))
    rank = {config.CAT_FRAUDE: 0, config.CAT_SEGUIMIENTO: 1, config.CAT_FP: 2}
    rows.sort(key=lambda item: (rank.get(item.get("categoria"), 99),
                                item.get("prioridad") != "Alta",
                                -(item.get("score_modelo") or 0), item.get("id", 0)))
    return runs[0], rows


def _run_data_as_of(audit: AuditLog, run_id: str, run_row: dict) -> str | None:
    from fraudguard.unified_dataset import data_as_of_for_run
    engine = getattr(audit, "engine", None)
    if engine is None:
        return run_row.get("inicio")
    return data_as_of_for_run(engine, run_id, run_row.get("inicio"))


def build_case_context(audit: AuditLog, run_id: str, case_ref: str) -> tuple[dict, str, dict]:
    """Resolve a public run-scoped alias; internal database case IDs never leave this function."""
    run_row, ordered = _ordered_run_cases(audit, run_id)
    selected = next((row for index, row in enumerate(ordered, start=1)
                     if f"CASE-{index:04d}" == case_ref), None)
    if selected is None:
        raise InvestigatorScopeNotFound("case_scope_not_found")
    row = selected
    case_alias = case_ref
    entity_alias = "ENTITY-0001"
    rule_catalog = config.rules().get("reglas", {})
    evidence = []
    for index, finding in enumerate(_json(row.get("hallazgos"))[:20], start=1):
        if isinstance(finding, dict):
            evidence.append({"evidence_ref": f"CASE-EV-{index:04d}", "source": "case",
                             "rule": str(finding.get("regla_id", ""))[:16],
                             "summary": str(finding.get("nombre", ""))[:160],
                             "meaning": str(rule_catalog.get(str(finding.get("regla_id", "")), {}).get("nombre", ""))[:160],
                             "value": SENSITIVE.sub("[redacted]", str(finding.get("evidencia", "")))[:240]})
    summary = {"status": "AVAILABLE", "case_ref": case_alias,
               "category": str(row.get("categoria", "")),
               "confidence": row.get("confianza"), "human_review": (
                   None if row.get("escalado_humano") is None else bool(row.get("escalado_humano"))),
               "rule_score": row.get("score_reglas"), "transaction_count": row.get("n_tx"),
               "total_amount": row.get("monto_total"),
               "evidence_refs": ["CASE-EV-0000", *[item["evidence_ref"] for item in evidence]]}
    context = {"case_alias": case_alias, "target_entity_alias": entity_alias,
        "entity_aliases": [], "tools": {
        "get_case": summary,
        "get_case_evidence": {"status": "AVAILABLE", "items": evidence,
                              "evidence_refs": [item["evidence_ref"] for item in evidence]},
        "get_data_availability": {"status": "AVAILABLE", "case_evidence": "AVAILABLE" if evidence else "NO_FINDINGS",
                                  "fraud_dna": "SOURCE_UNAVAILABLE",
                                  "fraud_network": "SOURCE_UNAVAILABLE",
                                  "fraud_memory": "SOURCE_UNAVAILABLE", "evidence_refs": []},
    }, "availability_reasons": {
        "case_evidence": None if evidence else "no_rule_findings_in_case",
        "fraud_dna": "feature_disabled" if not config.DNA_ENABLED else "no_compatible_historical_profile",
        "fraud_network": "feature_disabled" if not config.NETWORK_ENABLED else "no_compatible_temporal_snapshot",
        "fraud_memory": "feature_disabled" if not config.RAG_ENABLED else "no_authorized_documents_before_as_of_date",
    }}
    catalog = {item["evidence_ref"]: item for item in evidence}
    catalog["CASE-EV-0000"] = {"source": "case", "summary": "Resumen determinista del caso",
        "rule": "case_summary", "category": summary["category"],
        "confidence": summary["confidence"], "human_review": summary["human_review"],
        "rule_score": summary["rule_score"], "transaction_count": summary["transaction_count"],
        "total_amount": summary["total_amount"]}
    as_of = _run_data_as_of(audit, run_id, run_row)
    entity_id = row.get("cliente_id")
    eligible_lineages = _event_lineages(audit.engine, entity_id)
    if config.DNA_ENABLED and as_of:
        dna_rows = _snapshot_rows(audit.engine, "fraud_dna_profiles", entity_id, as_of)
        dna_lineage = None
        profiles = {}
        for index, dna_row in enumerate(dna_rows, start=1):
            row_lineage = (dna_row["source_id"], dna_row["source_version"],
                           dna_row["identifier_namespace"], dna_row["pseudonymization_version"],
                           dna_row["key_version"])
            if row_lineage not in eligible_lineages:
                continue
            if dna_lineage is None:
                dna_lineage = row_lineage
            if row_lineage != dna_lineage:
                continue
            payload = _json(dna_row["payload_json"])
            payload = payload if isinstance(payload, dict) else {}
            window = payload.get("window", {}) if isinstance(payload, dict) else {}
            assessment = payload.get("assessment", {}) if isinstance(payload, dict) else {}
            reference = f"DNA-EV-{index:04d}"
            profiles[str(dna_row["window_days"])] = {"status": "AVAILABLE",
                "profile_state": assessment.get("profile_state", {}).get("state"),
                "as_of": dna_row["as_of"], "window_days": dna_row["window_days"],
                "observations": dna_row["n_observations"],
                "amount": window.get("amount"), "daily_frequency": window.get("daily_frequency"),
                "recent_frequency_per_day": window.get("recent_frequency_per_day"),
                "prior_frequency_per_day": window.get("prior_frequency_per_day"),
                "frequency_change_ratio": window.get("frequency_change_ratio"),
                "amount_change_ratio": window.get("amount_change_ratio"),
                "product_mix_total_variation": window.get("product_mix_total_variation"),
                "novelty": payload.get("novelty", {}), "evidence_refs": [reference]}
            catalog[reference] = {"source": "fraud_dna",
                "summary": f"Perfil Fraud DNA existente en ventana de {dna_row['window_days']} días",
                "profile_state": assessment.get("profile_state", {}).get("state"),
                "window_days": int(dna_row["window_days"]),
                "as_of": str(dna_row["as_of"]),
                "observations": int(dna_row["n_observations"]),
                **{key: value for key, value in window.items()
                   if key in {"amount_median", "amount_mad", "amount_iqr", "daily_frequency_median",
                              "frequency_change_ratio", "amount_change_ratio",
                              "product_mix_total_variation"}
                   and isinstance(value, (str, int, float, bool, type(None)))}}
        if profiles:
            profiles["changes"] = {"status": "AVAILABLE",
                "windows": {days: {key: profile.get(key) for key in (
                    "frequency_change_ratio", "amount_change_ratio", "product_mix_total_variation")}
                    for days, profile in profiles.items() if days.isdigit()},
                "evidence_refs": sorted({ref for profile in profiles.values()
                                         for ref in profile.get("evidence_refs", [])})}
            context["dna_profiles"] = {entity_alias: profiles}
            context["entity_aliases"].append(entity_alias)
            context["tools"]["get_behavior_profile"] = profiles.get("30", next(iter(profiles.values())))
            context["tools"]["get_behavior_changes"] = profiles["changes"]
            context["tools"]["get_data_availability"]["fraud_dna"] = "AVAILABLE"
            context["availability_reasons"]["fraud_dna"] = None
    if config.NETWORK_ENABLED and as_of:
        context["network"] = _network_context(audit.engine, entity_id, as_of, entity_alias,
                                              eligible_lineages)
        if context["network"].get("snapshots"):
            catalog.update(context["network"].get("network_evidence_catalog", {}))
            context["entity_aliases"].extend(context["network"].get("allowed_aliases", []))
            context["tools"]["get_data_availability"]["fraud_network"] = "AVAILABLE"
            context["availability_reasons"]["fraud_network"] = None
            context["tools"].update({name: {"status": "AVAILABLE", "evidence_refs": []} for name in (
                "get_network_metrics", "get_shared_entities", "get_entity_neighborhood",
                "get_community", "find_relationship_path")})
    if config.RAG_ENABLED and config.RAG_DATABASE_URL:
        try:
            from fraudguard.fraud_memory_runtime import get_retriever
            sources = get_retriever().store.list_chunks(sources=list(config.RAG_ALLOWED_SOURCES),
                as_of=__import__("datetime").date.fromisoformat(as_of[:10]) if as_of else None)
            if sources:
                context["tools"]["get_data_availability"]["fraud_memory"] = "AVAILABLE"
                context["availability_reasons"]["fraud_memory"] = None
        except Exception:
            context["availability_reasons"]["fraud_memory"] = "retriever_unavailable"
        except Exception:
            pass
    return context, case_alias, catalog


def build_compare_case_context(audit: AuditLog, run_id: str,
                               case_refs: list[str]) -> tuple[dict, str, dict]:
    """Resolve aliases against one completed run and prepare sanitized, read-only MCP inputs."""
    from fraudguard.investigator_compare import case_evidence_ref, compare_case_records, comparison_facts
    if not 2 <= len(case_refs) <= config.INVESTIGATOR_MAX_COMPARE_CASES \
            or len(set(case_refs)) != len(case_refs):
        raise InvestigatorScopeNotFound("case_selection_invalid")
    run_row, ordered = _ordered_run_cases(audit, run_id)
    aliases = [f"CASE-{index:04d}" for index in range(1, len(ordered) + 1)]
    by_alias = dict(zip(aliases, ordered))
    if any(alias not in by_alias for alias in case_refs):
        raise InvestigatorScopeNotFound("case_scope_not_found")
    records = []
    for alias in case_refs:
        row = by_alias[alias]
        raw_findings = _json(row.get("hallazgos"))
        rules = []
        for item in raw_findings[:20]:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("regla_id") or "")[:16]
            rules.append({"rule_id": rule_id,
                "name": str(item.get("nombre") or "")[:120],
                "meaning": str(config.rules().get("reglas", {}).get(rule_id, {}).get("nombre", ""))[:160],
                "evidence": SENSITIVE.sub("[redacted]", str(item.get("evidencia") or ""))[:160]})
        missing = [name for name, value in (
            ("model_score", row.get("score_modelo")), ("rule_score", row.get("score_reglas")),
            ("transaction_count", row.get("n_tx")), ("priority", row.get("prioridad")),
            ("category", row.get("categoria")), ("human_review", row.get("escalado_humano")),
            ("rules", row.get("hallazgos"))) if value is None]
        records.append({"case_ref": alias, "category": str(row.get("categoria") or "") or None,
            "priority": str(row.get("prioridad") or "") or None,
            "model_score": _finite_number(row.get("score_modelo")),
            "rule_score": _finite_number(row.get("score_reglas")),
            "transaction_count": _finite_number(row.get("n_tx")),
            "human_review": (None if row.get("escalado_humano") is None
                             else bool(row.get("escalado_humano"))), "rules": rules,
            "missing_fields": missing})
    comparison = compare_case_records(records, case_refs)
    aggregate_facts = comparison_facts(comparison)
    catalog: dict[str, dict] = {}
    for index, record in enumerate(records):
        ref = case_evidence_ref(record["case_ref"])
        rule_text = "; ".join(f"{r['rule_id']} {r['name']}: {r['evidence']}".strip()
                               for r in record["rules"] if r["rule_id"])
        catalog[ref] = {"source": "case",
            "summary": (f"{record['case_ref']}: categoría {record['category'] or 'no disponible'}, "
                        f"prioridad {record['priority'] or 'no disponible'}; reglas: "
                        f"{rule_text or 'sin reglas registradas'}")[:500],
            "case_ref": record["case_ref"], "category": record["category"],
            "priority": record["priority"], "model_score": record["model_score"],
            "rule_score": record["rule_score"], "transaction_count": record["transaction_count"],
            "human_review": record["human_review"], "rules": rule_text[:350],
            "rule_count": len(record["rules"]), "source_kind": "persisted_case_comparison"}
    if records:
        catalog[case_evidence_ref(records[0]["case_ref"])].update(aggregate_facts)
    context = {"case_alias": case_refs[0], "case_aliases": list(case_refs),
        "target_entity_alias": "", "entity_aliases": [], "case_records": records,
        "run_as_of": _run_data_as_of(audit, run_id, run_row),
        "comparison": comparison,
        "evidence_namespace": uuid.uuid4().hex[:12],
        "tools": {
            "get_selected_case_summaries": {"status": "AVAILABLE",
                "case_refs": list(case_refs), "evidence_refs": list(comparison["evidence_refs"])},
            "compare_selected_cases": comparison,
            "get_selected_case_evidence": {"status": "AVAILABLE",
                "case_refs": list(case_refs), "evidence_refs": list(comparison["evidence_refs"])},
            **{name: {"status": "AVAILABLE", "evidence_refs": []} for name in (
                "get_risk_group_profile", "compare_risk_groups", "get_common_rule_patterns",
                "get_rule_cooccurrence", "get_score_distribution")},
        }}
    return context, case_refs[0], catalog


def build_execution_context(audit: AuditLog, run_id: str,
                            exclude_case_refs: list[str] | None = None) -> tuple[dict, str, dict]:
    """Create compact run-level evidence while retaining sanitized details only for MCP reads."""
    from fraudguard.investigator_compare import (case_evidence_ref, prioritize_execution_records,
                                                 summarize_execution_records)
    run_row, ordered = _ordered_run_cases(audit, run_id)
    if len(ordered) > 5000:
        raise InvestigatorScopeNotFound("execution_case_limit_exceeded")
    all_aliases = {f"CASE-{index:04d}" for index in range(1, len(ordered) + 1)}
    excluded = set(exclude_case_refs or [])
    if not excluded <= all_aliases or len(excluded) > 20:
        raise InvestigatorScopeNotFound("case_scope_not_found")
    if len(excluded) == len(all_aliases):
        raise InvestigatorScopeNotFound("case_selection_empty")
    rule_catalog = config.rules().get("reglas", {})
    records = []
    for index, row in enumerate(ordered, start=1):
        alias = f"CASE-{index:04d}"
        rules = []
        for item in _json(row.get("hallazgos"))[:20]:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("regla_id") or "")[:16]
            if not rule_id:
                continue
            name = str(item.get("nombre") or "")[:120]
            definition = rule_catalog.get(rule_id, {}).get("nombre", "")
            rules.append({"rule_id": rule_id, "name": name or str(definition)[:120],
                          "meaning": str(definition)[:160],
                          "evidence": SENSITIVE.sub("[redacted]", str(item.get("evidencia") or ""))[:160]})
        missing = [name for name, value in (
            ("model_score", row.get("score_modelo")), ("rule_score", row.get("score_reglas")),
            ("transaction_count", row.get("n_tx")), ("priority", row.get("prioridad")),
            ("category", row.get("categoria")), ("human_review", row.get("escalado_humano")),
            ("rules", row.get("hallazgos"))) if value is None]
        records.append({"case_ref": alias, "category": str(row.get("categoria") or "") or None,
            "priority": str(row.get("prioridad") or "") or None,
            "model_score": _finite_number(row.get("score_modelo")),
            "rule_score": _finite_number(row.get("score_reglas")),
            "transaction_count": _finite_number(row.get("n_tx")),
            "human_review": (None if row.get("escalado_humano") is None
                             else bool(row.get("escalado_humano"))), "rules": rules,
            "missing_fields": missing})
    aggregate = summarize_execution_records(records)
    if excluded:
        records = [row for row in records if row["case_ref"] not in excluded]
        aggregate = summarize_execution_records(records)
    ref = "RUN-EV-AGG-0001"
    context = {"case_alias": "RUN-EXECUTION", "case_aliases": [],
        "evidence_namespace": uuid.uuid4().hex[:12],
        "execution_scope": True, "case_records": records, "execution_summary": aggregate,
        "run_as_of": _run_data_as_of(audit, run_id, run_row), "target_entity_alias": "", "entity_aliases": [],
        "tools": {"get_execution_summary": aggregate,
                  "get_execution_case_details": {"status": "AVAILABLE", "evidence_refs": []},
                  "get_selected_case_summaries": {"status": "AVAILABLE", "evidence_refs": []},
                  "compare_selected_cases": {"status": "AVAILABLE", "evidence_refs": []},
                  "get_selected_case_evidence": {"status": "AVAILABLE", "evidence_refs": []},
                  "get_execution_priority_candidates": {"status": "AVAILABLE",
                      "evidence_refs": [f"RUN-EV-PRIORITY-{n:04d}" for n in range(1, 11)]},
                  **{name: {"status": "AVAILABLE", "evidence_refs": []} for name in (
                      "get_risk_group_profile", "compare_risk_groups", "get_common_rule_patterns",
                      "get_rule_cooccurrence", "get_score_distribution")}}}
    facts = {"case_count": aggregate["case_count"],
        "category_distribution": json.dumps(aggregate["category_distribution"], ensure_ascii=False, sort_keys=True),
        "priority_distribution": json.dumps(aggregate["priority_distribution"], ensure_ascii=False, sort_keys=True),
        "rule_frequency": json.dumps([{k: x[k] for k in ("rule_id", "name", "count")}
            for x in aggregate["rule_frequency"]], ensure_ascii=False),
        "score_minimum": aggregate["score_distribution"]["minimum"],
        "score_median": aggregate["score_distribution"]["median"],
        "score_mean": aggregate["score_distribution"]["mean"],
        "score_maximum": aggregate["score_distribution"]["maximum"],
        "human_review_required": aggregate["human_review"]["required"],
        "human_review_percentage": aggregate["human_review"]["percentage"],
        "transaction_count_sum": aggregate["transaction_count"]["sum"]}
    catalog = {ref: {"source": "case",
        "summary": "Agregaciones deterministas de la ejecución completa", **facts}}
    for limit in range(1, 11):
        priority = prioritize_execution_records(records, limit)
        priority_ref = f"RUN-EV-PRIORITY-{limit:04d}"
        catalog[priority_ref] = {"source": "case",
            "summary": "Candidatos ordenados por prioridad y score ya persistidos; no es una política o score nuevo.",
            "candidate_count": priority.get("count", 0),
            "ordering": priority.get("ordering", ""),
            "candidates_json": json.dumps(priority.get("candidates", []), ensure_ascii=False,
                                           sort_keys=True, separators=(",", ":"))[:3000]}
    for record in records:
        evidence_ref = case_evidence_ref(record["case_ref"])
        rule_text = "; ".join(f"{rule['rule_id']} {rule['meaning'] or rule['name']}: {rule['evidence']}"
                               for rule in record["rules"])
        catalog[evidence_ref] = {"source": "case", "summary":
            f"{record['case_ref']}: categoría {record['category'] or 'no disponible'}; {rule_text or 'sin reglas'}",
            "case_ref": record["case_ref"], "rules": rule_text[:350],
            "category": record["category"], "priority": record["priority"],
            "model_score": record["model_score"], "rule_score": record["rule_score"],
            "transaction_count": record["transaction_count"], "human_review": record["human_review"]}
    return context, "RUN-EXECUTION", catalog


def _finite_number(value):
    import math
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        return None
    return value


def _snapshot_rows(engine, table_name: str, entity_id: str, as_of: str) -> list[dict]:
    if not entity_id or table_name not in set(inspect(engine).get_table_names()):
        return []
    table = Table(table_name, MetaData(), autoload_with=engine)
    # Snapshots strictly before the run prevent same-time/future leakage.
    statement = select(table).where(table.c.as_of < as_of)
    valid_identity_pairs = ((table.c.identifier_namespace == "fraudguard_customer")
                            & (table.c.pseudonymization_version == "hmac_sha256_v1")) | (
                            (table.c.identifier_namespace == "synthetic_fraud_dna")
                            & (table.c.pseudonymization_version == "synthetic_sha256_v1"))
    if table_name == "fraud_dna_profiles":
        statement = statement.where(table.c.entity_id == entity_id, valid_identity_pairs)
    else:
        statement = statement.where(valid_identity_pairs)
    with engine.connect() as connection:
        return [dict(row) for row in connection.execute(
            statement.order_by(desc(table.c.as_of)).limit(20)).mappings().all()]


def _event_lineages(engine, entity_id: str) -> set[tuple[str, str, str, str, str]]:
    """Use the persisted event stream as the source/namespace/key compatibility anchor."""
    if not entity_id or "fraud_dna_events" not in set(inspect(engine).get_table_names()):
        return set()
    table = Table("fraud_dna_events", MetaData(), autoload_with=engine)
    statement = select(table.c.source_id, table.c.source_version, table.c.identifier_namespace,
                       table.c.pseudonymization_version, table.c.key_version).where(
        table.c.entity_id == entity_id)
    with engine.connect() as connection:
        return {tuple(row) for row in connection.execute(statement).all()}


def _network_context(engine, target_entity_id: str, as_of: str, target_alias: str,
                     eligible_lineages: set[tuple[str, str, str, str, str]] | None = None) -> dict:
    """Load only existing as-of snapshots and preauthorize the target's depth-two ego network."""
    from fraudguard.schemas import GraphSnapshot
    from fraudguard.fraud_network import get_neighbors
    rows = _snapshot_rows(engine, "fraud_network_snapshots", target_entity_id, as_of)
    snapshots: dict[str, dict] = {}
    alias_to_entity = {target_alias: target_entity_id, "CASE-0001": target_entity_id}
    entity_alias_by_id = {target_entity_id: target_alias}
    node_to_alias: dict[str, str] = {}
    edge_to_ref: dict[str, str] = {}
    node_evidence_refs: dict[str, list[str]] = {}
    allowed: set[str] = {target_alias}
    next_entity, next_artifact, next_edge = 2, 1, 1
    lineage = None
    for row in rows:
        raw = _json(row["payload_json"])
        snapshot = GraphSnapshot.model_validate(raw)
        row_lineage = (row["source_id"], row["source_version"], row["identifier_namespace"],
                       row["pseudonymization_version"], row["key_version"])
        snapshot_lineage = (snapshot.source_id, snapshot.source_version, snapshot.identifier_namespace,
                            snapshot.pseudonymization_version, snapshot.key_version)
        valid_identity = ((snapshot.identifier_namespace == "fraudguard_customer"
                           and snapshot.pseudonymization_version == "hmac_sha256_v1")
                          or (snapshot.identifier_namespace == "synthetic_fraud_dna"
                              and snapshot.pseudonymization_version == "synthetic_sha256_v1"))
        if (row_lineage != snapshot_lineage or not valid_identity
                or (eligible_lineages is not None and row_lineage not in eligible_lineages)):
            continue
        if lineage is None:
            lineage = row_lineage
        if row_lineage != lineage:
            continue
        neighborhood = get_neighbors(snapshot, target_entity_id, 2)
        in_scope = set(neighborhood.node_ids)
        if not in_scope:
            continue
        for node in snapshot.nodes:
            if node.node_id not in in_scope:
                continue
            if node.node_type == "CUSTOMER":
                entity = node.node_id.split(":", 2)[-1]
                alias = entity_alias_by_id.get(entity)
                if alias is None:
                    alias = f"ENTITY-{next_entity:04d}"; next_entity += 1
                    entity_alias_by_id[entity] = alias
                    alias_to_entity[alias] = entity
                    allowed.add(alias)
            else:
                alias = node_to_alias.get(node.node_id)
                if alias is None:
                    alias = f"ARTIFACT-{next_artifact:04d}"; next_artifact += 1
                allowed.add(alias)
            node_to_alias[node.node_id] = alias
        edge_ids = set(neighborhood.edge_ids)
        for edge in snapshot.edges:
            if edge.edge_id in edge_ids and edge.edge_id not in edge_to_ref:
                edge_to_ref[edge.edge_id] = f"NET-EV-{next_edge:04d}"; next_edge += 1
            if edge.edge_id in edge_ids:
                ref = edge_to_ref[edge.edge_id]
                node_evidence_refs.setdefault(edge.source, []).append(ref)
                node_evidence_refs.setdefault(edge.target, []).append(ref)
        if str(row["window_days"]) not in snapshots:
            snapshots[str(row["window_days"])] = snapshot.model_dump(mode="json")
    evidence_by_alias = {alias: sorted(set(node_evidence_refs.get(node_id, [])))
                         for node_id, alias in node_to_alias.items()}
    network_evidence_catalog: dict[str, dict] = {}
    from fraudguard.schemas import GraphSnapshot
    for window, raw_snapshot in snapshots.items():
        snapshot = GraphSnapshot.model_validate(raw_snapshot)
        node_types = {node.node_id: node.node_type for node in snapshot.nodes}
        for edge in snapshot.edges:
            evidence_ref = edge_to_ref.get(edge.edge_id)
            customer_alias = node_to_alias.get(edge.source)
            artifact_alias = node_to_alias.get(edge.target)
            if not evidence_ref or not customer_alias or not artifact_alias:
                continue
            network_evidence_catalog.setdefault(evidence_ref, {
                "source": "fraud_network",
                "summary": ("Relación observada de uso de dispositivo compartido" if edge.relation ==
                            "CUSTOMER_USES_DEVICE" else "Relación observada de uso de tarjeta compartida"),
                "entity_alias": customer_alias, "artifact_alias": artifact_alias,
                "artifact_type": node_types.get(edge.target), "relation": edge.relation,
                "event_count": int(edge.event_count), "window_days": int(window),
                "as_of": snapshot.as_of.isoformat(),
                "first_seen_at": edge.first_seen_at.isoformat(),
                "last_seen_at": edge.last_seen_at.isoformat(),
                "limitation": "Relación observada en la fuente; no verifica identidad ni indica fraude."})
    target_refs = evidence_by_alias.get(target_alias, [])
    return {"snapshots": snapshots, "alias_to_entity": alias_to_entity,
            "entity_alias_by_id": entity_alias_by_id, "node_to_alias": node_to_alias,
            "edge_to_ref": edge_to_ref, "node_evidence_refs": node_evidence_refs,
            "metric_evidence_refs": evidence_by_alias,
            "shared_evidence_refs": evidence_by_alias,
            "community_evidence_refs": evidence_by_alias,
            "network_evidence_catalog": network_evidence_catalog,
            "target_alias": target_alias, "allowed_aliases": sorted(allowed)}


_RESPONSE_OMISSION_NOTICE = (
    "[Se omitió el contenido restante por superar el límite de "
    f"{INVESTIGATION_RESPONSE_MAX_CHARS:,} caracteres.]"
)


def _bounded_investigation_response(text: str) -> str:
    """Keep final response text within its contract without cutting a sentence/claim."""
    if len(text) <= INVESTIGATION_RESPONSE_MAX_CHARS:
        return text

    notice = f"\n\n{_RESPONSE_OMISSION_NOTICE}"
    content_limit = INVESTIGATION_RESPONSE_MAX_CHARS - len(notice)
    bounded_source = text[:content_limit]
    boundaries = [match.start() for match in re.finditer(r"\n{2,}", bounded_source)]
    boundaries.extend(match.end() for match in re.finditer(
        r"[.!?](?:[\"'»”’)]*)(?=\s+[A-ZÁÉÍÓÚÜÑ¿¡])", bounded_source))
    if not boundaries:
        return notice.strip()
    complete_text = bounded_source[:max(boundaries)].rstrip()
    if not complete_text:
        return notice.strip()
    return complete_text + notice


def render_investigation_result(result: dict, context: dict, catalog: dict,
                                question: str = "") -> tuple[str, str, list[dict]]:
    """Render only locally verified facts from tool outputs and a source-specific evidence catalog."""
    insufficient = ("INSUFFICIENT",
        "La información disponible no permite responder con evidencia verificada.", [])
    conversational = {"CONVERSATIONAL", "OUT_OF_SCOPE", "UNAUTHORIZED_ACTION", "CLARIFICATION"}
    if result.get("status") in conversational:
        return result["status"], _bounded_investigation_response(
            result.get("answer", "No puedo responder esa solicitud.")), []
    tool_outputs = result.get("consulted_tools", [])
    investigation_id = result.get("investigation_id")
    fallback_topics, unsupported_fallback_scope = _current_question_fallback_scope(
        question, set(result.get("topics", [])))
    finding_cache: dict[str, dict | None] = {}

    def get_finding(ref: str) -> dict | None:
        if ref not in finding_cache:
            with measure_performance("finding_pydantic_validation"):
                finding_cache[ref] = _finding_from_catalog(ref, catalog, investigation_id)
        return finding_cache[ref]

    catalog = dict(catalog)
    from fraudguard.fraud_memory import RetrievedChunk, evidence_ref as rag_evidence_ref
    for item in tool_outputs:
        if item.get("tool") != "search_fraud_memory" or not isinstance(item.get("result"), dict):
            continue
        for raw in item["result"].get("results", []):
            try:
                chunk = RetrievedChunk.model_validate(raw)
            except Exception:
                continue
            if (chunk.evidence_ref != rag_evidence_ref(chunk.chunk_id)
                    or hashlib.sha256(chunk.content.encode("utf-8")).hexdigest() != chunk.content_hash
                    or not any(chunk.source == source or chunk.source.startswith(source)
                               for source in config.RAG_ALLOWED_SOURCES)):
                continue
            catalog[chunk.evidence_ref] = {"source": "fraud_memory", "summary": chunk.content,
                "document_id": chunk.document_id, "document_source": chunk.source,
                "source_version": chunk.source_version, "document_type": chunk.document_type,
                "provenance": chunk.provenance, "content_hash": chunk.content_hash,
                "score": chunk.score, "valid_from": chunk.valid_from.isoformat() if chunk.valid_from else None,
                "valid_to": chunk.valid_to.isoformat() if chunk.valid_to else None}
    observed_refs = {ref for item in tool_outputs if isinstance(item, dict)
                     and isinstance(item.get("result"), dict)
                     for ref in item["result"].get("evidence_refs", []) if isinstance(ref, str)}
    historical_refs = {ref for ref in context.get("historical_evidence_refs", [])
                       if isinstance(ref, str) and ref in catalog}
    authorized_refs = observed_refs | historical_refs
    selected = result.get("findings", [])
    topics = set(result.get("topics", []))
    renderable_status = result.get("status") == "EVIDENCE_BACKED"
    safe_insufficient_fallback = (result.get("status") == "INSUFFICIENT"
        and set(result.get("limitations", [])) <= {"insufficient_verified_evidence",
            "planner_no_final_contract", "planning_budget_exhausted", "unstructured_final_response"}
        and result.get("intent") in INTENT_VALUES
        and bool(result.get("topics"))
        and bool(tool_outputs))
    if renderable_status or safe_insufficient_fallback:
        fallback_refs = observed_refs if safe_insufficient_fallback else set(selected)
        if safe_insufficient_fallback:
            selected = sorted(fallback_refs)
        if (not selected or len(selected) != len(set(selected))
                or not set(selected) <= authorized_refs or not set(selected) <= set(catalog)):
            return insufficient
        claims = result.get("claims", [])
        if claims:
            rendered_claims = []
            accepted_claims = []
            finding_refs = set()
            covered_topics: set[str] = set()
            omitted_claims = 0
            invalid_finding_claims = 0
            claim_audit_codes: list[str] = []
            for claim in claims:
                refs = claim.get("evidence_refs", [])
                claim_topics = set(claim.get("topics", []))
                # A fabricated or unconsulted reference is a security/integrity failure;
                # never hide it behind a local renderer.
                with measure_performance("claim_reference_validation"):
                    invalid_refs = (not refs or not set(refs) <= set(selected)
                                    or not set(refs) <= authorized_refs)
                if invalid_refs:
                    result["validated_claims"] = []
                    claim_audit_codes.append("reference_not_selected_or_observed")
                    _log_claim_validation(investigation_id, claim_audit_codes)
                    return insufficient
                if not claim_topics or not claim_topics <= topics:
                    omitted_claims += 1
                    claim_audit_codes.append("topic_not_requested")
                    continue
                # Numeric values in a generated claim must appear in its cited structured
                # evidence. This catches mismatched counts, but is not semantic proof.
                with measure_performance("claim_numeric_fact_validation"):
                    evidence_blob = json.dumps([catalog[ref] for ref in refs], ensure_ascii=False)
                    evidence_blob = re.sub(r"\b[A-Z][A-Z0-9]*-[A-Z0-9-]+\b", " ", evidence_blob)
                    allowed_numbers = _normalized_numbers(evidence_blob)
                    claim_text = re.sub(r"\b[A-Z][A-Z0-9]*-[A-Z0-9-]+\b", " ", claim.get("text", ""))
                    claim_numbers = _normalized_numbers(claim_text)
                    unsupported_numbers = not claim_numbers <= allowed_numbers
                if unsupported_numbers:
                    omitted_claims += 1
                    claim_audit_codes.append("numeric_fact_not_in_cited_evidence")
                    continue
                claim_findings = [get_finding(ref) for ref in refs]
                if any(item is None for item in claim_findings):
                    omitted_claims += 1
                    invalid_finding_claims += 1
                    claim_audit_codes.append("finding_contract_invalid")
                    continue
                finding_cache.update(zip(refs, claim_findings))
                finding_refs.update(refs)
                covered_topics.update(claim_topics)
                accepted_claims.append(claim)
                rendered_claims.append(claim["text"])
                claim_audit_codes.append("accepted_structural_and_reference_checks")
            _log_claim_validation(investigation_id, claim_audit_codes)
            result["validated_claims"] = accepted_claims
            if omitted_claims:
                result["synthesis_limitations"] = list(dict.fromkeys([
                    *result.get("synthesis_limitations", []),
                    "irrelevant_or_unsupported_claims_omitted"]))
            if invalid_finding_claims:
                result["limitations"] = list(dict.fromkeys([
                    *result.get("limitations", []), "finding_contract_invalid"]))
                result["rendered_response_mode"] = "GENERATED_VERIFIED" if accepted_claims else "DETERMINISTIC_VERIFIED"
            non_blocking_caveats = {"no_fraud_conclusion", "association_not_causation",
                "descriptive_not_causal", "score_not_calibrated_probability",
                "priority_not_fraud_confirmation", "small_sample_limit",
                "irrelevant_or_unsupported_claims_omitted"}
            active_synthesis_limitations = set(result.get("synthesis_limitations", [])) - non_blocking_caveats
            deterministic_comparison_topics = {"CASE_COMPARISON", "CASE_EVIDENCE",
                "RULE_FREQUENCY", "HITL_LOAD", "PRIORITY_DISTRIBUTION", "SCORE_DISTRIBUTION"}
            if (topics and topics <= deterministic_comparison_topics
                    and fallback_topics and not unsupported_fallback_scope):
                # The model may cite only examples from a complete selected-case comparison.
                # Once its references pass validation, render the full server-computed scope so
                # omitted cases do not disappear from an otherwise successful group analysis.
                complete_comparison = _render_deterministic_focus(fallback_topics, tool_outputs, catalog,
                    context, observed_refs, investigation_id=investigation_id)
                if complete_comparison is not None and complete_comparison[0] == "ANSWERED":
                    result["validated_claims"] = []
                    result["rendered_response_mode"] = "DETERMINISTIC_VERIFIED"
                    if active_synthesis_limitations or invalid_finding_claims:
                        complete_comparison = ("PARTIAL", complete_comparison[1], complete_comparison[2])
                    return complete_comparison
            if not accepted_claims:
                # Only answer from a topic-specific local renderer using the exact
                # consulted result; expose that generated claims were omitted.
                if unsupported_fallback_scope:
                    return insufficient
                local = _render_deterministic_focus(fallback_topics, tool_outputs, catalog,
                    context, set(selected), investigation_id=investigation_id)
                if local and (invalid_finding_claims or active_synthesis_limitations):
                    local = ("PARTIAL", local[1], local[2])
                if local is not None:
                    result["rendered_response_mode"] = "DETERMINISTIC_VERIFIED"
                return local if local is not None else insufficient
            if not finding_refs <= set(selected):
                return insufficient
            findings = [finding_cache[ref] for ref in sorted(finding_refs)]
            active_limitations = active_synthesis_limitations
            status = "ANSWERED" if (topics <= covered_topics and not omitted_claims
                                     and not active_limitations) else "PARTIAL"
            narrative = "\n\n".join(rendered_claims)
            missing = topics - covered_topics
            if covered_topics == {"RULE_COOCCURRENCE"}:
                by_tool = {item.get("tool"): item.get("result", {}) for item in tool_outputs
                           if isinstance(item, dict) and isinstance(item.get("result"), dict)}
                cooccurrence = _render_deterministic_analytics(
                    {"RULE_COOCCURRENCE"}, by_tool, catalog, context, set(selected), investigation_id)
                if cooccurrence is not None:
                    narrative = cooccurrence[1]
                    if missing:
                        missing_labels = ", ".join(_investigator_topic_label(topic) for topic in sorted(missing))
                        narrative += ("\n\nNo encontré evidencia suficiente para responder sobre: "
                                      f"{missing_labels}.")
                    result["validated_claims"] = []
                    result["rendered_response_mode"] = "DETERMINISTIC_VERIFIED"
                    return status, _bounded_investigation_response(narrative), cooccurrence[2]
            if missing:
                missing_labels = ", ".join(_investigator_topic_label(topic) for topic in sorted(missing))
                narrative += ("\n\nNo encontré evidencia suficiente para responder sobre: "
                              f"{missing_labels}.")
            # A complete server-side selected-case comparison is itself a bounded,
            # trustworthy source for every selected alias. Preserve that full scope even
            # when synthesis also requested a topic the comparison cannot answer.
            comparison = _render_deterministic_focus({"CASE_COMPARISON"}, tool_outputs,
                catalog, context, observed_refs, investigation_id=investigation_id)
            expected_case_count = len(context.get("case_aliases", []))
            if (comparison is not None and comparison[0] == "ANSWERED"
                    and expected_case_count >= 2 and len(comparison[2]) == expected_case_count):
                if topics <= {"CASE_COMPARISON", "CASE_EVIDENCE", "RULE_FREQUENCY",
                              "HITL_LOAD", "PRIORITY_DISTRIBUTION", "SCORE_DISTRIBUTION"}:
                    result["validated_claims"] = []
                    result["rendered_response_mode"] = "DETERMINISTIC_VERIFIED"
                    return comparison
                response = comparison[1]
                missing = topics - {"CASE_COMPARISON", "CASE_EVIDENCE", "RULE_FREQUENCY",
                    "HITL_LOAD", "PRIORITY_DISTRIBUTION", "SCORE_DISTRIBUTION"}
                missing_labels = ", ".join(_investigator_topic_label(topic) for topic in sorted(missing))
                response += (f" No encontré evidencia suficiente para responder sobre: {missing_labels}."
                    if missing_labels else " No pude respaldar por completo todos los aspectos solicitados.")
                result["validated_claims"] = []
                result["rendered_response_mode"] = "DETERMINISTIC_VERIFIED"
                return "PARTIAL", _bounded_investigation_response(response), comparison[2]
            result["rendered_response_mode"] = "GENERATED_VERIFIED"
            return status, _bounded_investigation_response(narrative), findings
        # A failed/unavailable synthesis may fall back only to a matching, structured focus.
        if unsupported_fallback_scope:
            return insufficient
        local = _render_deterministic_focus(fallback_topics, tool_outputs, catalog, context, set(selected),
                                            investigation_id=investigation_id)
        if local is not None:
            result["validated_claims"] = []
            result["rendered_response_mode"] = "DETERMINISTIC_VERIFIED"
        return local if local is not None else insufficient

    return insufficient


def _investigator_topic_label(topic: str) -> str:
    """Human-readable name for a requested focus that was not evidence-backed."""
    labels = {
        "RULE_FREQUENCY": "frecuencia de reglas",
        "HITL_LOAD": "carga de revisión humana",
        "EXECUTION_SUMMARY": "resumen de la ejecución",
        "PRIORITIZATION": "priorización de casos",
        "PRIORITY_DISTRIBUTION": "distribución de prioridades",
        "CASE_EVIDENCE": "evidencia de los casos",
        "CASE_STATUS": "estado de los casos",
        "CASE_COMPARISON": "comparación entre casos",
        "BEHAVIOR_PROFILE": "perfil de comportamiento",
        "BEHAVIOR_CHANGE": "cambios de comportamiento",
        "NETWORK_RELATIONSHIPS": "relaciones de red",
        "POLICY_DOCUMENTATION": "documentación de políticas",
        "RISK_PROBABILITY": "probabilidad de riesgo",
        "RULE_COOCCURRENCE": "coincidencia entre reglas",
        "SCORE_DISTRIBUTION": "distribución de scores",
        "SCORE_MAXIMUM": "score máximo",
        "RISK_GROUP_PROFILE": "perfil del grupo de riesgo",
        "RISK_GROUP_COMPARISON": "comparación de grupos de riesgo",
        "OTHER": "el tema adicional de la consulta, que no se pudo identificar con precisión",
    }
    return labels.get(topic, topic.replace("_", " ").lower())


def _investigator_rule_label(rule_id: str) -> str:
    rules = config.rules().get("reglas", {})
    name = str(rules.get(rule_id, {}).get("nombre") or rule_id)
    name = re.sub(r"\s+vs\.\s+historial", "", name, flags=re.IGNORECASE)
    name = re.sub(r"\s*\(Z-score\)", "", name, flags=re.IGNORECASE)
    display_id = f"{rule_id[:1]}-{rule_id[1:]}" if re.fullmatch(r"R\d+", rule_id) else rule_id
    return f"{name} ({display_id})"


def _finding_from_catalog(ref: str, catalog: dict,
                          investigation_id: str | None = None) -> dict | None:
    entry = catalog.get(ref)
    if not isinstance(entry, dict) or entry.get("source") not in {
            "case", "fraud_dna", "fraud_network", "fraud_memory", "investigator_analytics"}:
        return None
    facts = {key: value for key, value in entry.items()
             if key not in {"source", "summary", "evidence_ref"}}
    try:
        # The persisted comparison catalogue can concatenate many rule descriptions;
        # InvestigationFinding.summary has a deliberate 500-character bound.
        summary = str(entry.get("summary") or "Evidencia consultada.")[:500]
        return InvestigationFinding(evidence_ref=ref, source=entry["source"],
            summary=summary, facts=facts).model_dump()
    except ValidationError as exc:
        _log_delivery_failure("evidence_render", exc, investigation_id)
        return None


def _current_question_fallback_scope(question: str, planner_topics: set[str]) -> tuple[set[str], bool]:
    """Use only explicit intent in the current turn for deterministic fallback.

    Planner topics may include prior conversational context. Unknown dimensions and
    predicates not represented by verified analytical evidence fail closed.
    """
    text = re.sub(r"\s+", " ", str(question or "").casefold()).strip()
    if not text:
        return set(planner_topics), False

    has_rule_id = re.search(r"\br\s*[- ]?\d{1,2}\b", text) is not None
    has_predicate = re.search(
        r"(?:>=|<=|>|<|mayor(?:es)? que|superior(?:es)? a|menor(?:es)? que|por encima de)", text) is not None
    # The current aggregate tools support score filters but not rule-ID predicates.
    if has_rule_id and has_predicate:
        return set(), True
    if re.search(r"\b(clientes? únicos?|clientes? distintos?|cantidad de clientes|número de clientes)\b", text):
        return set(), True

    topics: set[str] = set()
    if re.search(r"\b(score|scores|puntaje|puntajes)\b", text):
        maximum_requested = re.search(
            r"\b(máximo|máxima|mayor|más alto|más alta|highest|max)\b", text) is not None
        distribution_requested = re.search(
            r"\b(distribución|distribuir|histograma|media|mediana|promedio|percentil)\b", text) is not None
        if maximum_requested:
            topics.add("SCORE_MAXIMUM")
        if distribution_requested or not maximum_requested:
            topics.add("SCORE_DISTRIBUTION")
    if re.search(r"\b(frecuencia|frecuencias|más frecuentes?|más comunes?|reglas activadas|conteo de reglas|reglas por caso)\b", text):
        topics.add("RULE_FREQUENCY")

    if re.search(r"\b(distribución|frecuencia|score|puntaje|cliente|clientes)\b", text) and not topics:
        return set(), True
    return topics, not bool(topics)


def _render_deterministic_analytics(topics: set[str], by_tool: dict, catalog: dict,
                                    context: dict, selected_refs: set[str],
                                    investigation_id: str | None):
    """Render all requested analytical dimensions from verified results, never first-match only."""
    rendered_texts: list[str] = []
    findings: list[dict] = []
    covered: set[str] = set()
    for tool in sorted(ANALYTICAL_TOOL_NAMES):
        tool_covered: set[str] = set()
        data = by_tool.get(tool)
        if not isinstance(data, dict) or not verify_analytical_result(
                tool, data, context.get("evidence_namespace", "")):
            continue
        ref = data["evidence_ref"]
        if ref not in selected_refs or ref not in catalog:
            continue
        expected_entry = finding_catalog_entry(tool, data, context.get("evidence_namespace", ""))
        if expected_entry is None or catalog.get(ref) != expected_entry:
            continue
        if tool == "get_common_rule_patterns" and "RULE_FREQUENCY" in topics:
            patterns = data.get("patterns", [])
            if patterns:
                details = "; ".join(f"{item['rule_id']}: {item['case_count']} casos de "
                    f"{item['denominator_cases']} ({item['case_rate'] * 100:.1f}%)"
                    for item in patterns[:5])
                text = (f"Frecuencia por caso en el grupo de {data['group_count']} "
                    f"(población autorizada: {data['population_count']}): {details}. "
                    f"No representa transacciones ni clientes únicos. [evidencia {ref}]")
            else:
                text = (f"No hay reglas activadas en el grupo de {data['group_count']} casos. "
                        f"[evidencia {ref}]")
            tool_covered.add("RULE_FREQUENCY")
        elif tool == "get_risk_group_profile" and topics & {
                "RISK_GROUP_PROFILE", "PRIORITIZATION", "PRIORITY_DISTRIBUTION", "HITL_LOAD"}:
            hitl, score = data.get("human_review", {}), data.get("model_score", {})
            text = (f"Grupo: {data.get('group_count')} de {data.get('population_count')} casos; "
                f"scores disponibles: {score.get('available')}, mediana: {score.get('median')}; "
                f"revisión humana: {hitl.get('required')} de {hitl.get('available')} registros "
                f"con estado conocido. El score no se interpreta como probabilidad calibrada de fraude. "
                f"[evidencia {ref}]")
        elif tool == "compare_risk_groups" and topics & {"CASE_COMPARISON", "RISK_GROUP_COMPARISON",
                "RULE_FREQUENCY", "HITL_LOAD", "PRIORITY_DISTRIBUTION", "SCORE_DISTRIBUTION"}:
            dimensions = data.get("dimensions", {})
            parts = [f"Comparación descriptiva: grupo A n={data['group_a']['size']}, "
                     f"grupo B n={data['group_b']['size']}."]
            general_comparison = bool(topics & {"CASE_COMPARISON", "RISK_GROUP_COMPARISON"})
            if general_comparison or "SCORE_DISTRIBUTION" in topics:
                score = dimensions.get("scores", {}).get("statistics", {}).get("model_score", {})
                score_diff = score.get("difference_a_minus_b", {}).get("mean", {}).get("absolute_a_minus_b")
                if score_diff is not None:
                    parts.append(f"Diferencia de medias de model_score (A−B)={score_diff}.")
            rules = dimensions.get("rules", {}).get("items", [])
            if rules and (general_comparison or "RULE_FREQUENCY" in topics):
                parts.append("Diferencias de frecuencia por caso: " + "; ".join(
                    f"{item['rule_id']} {item['group_a_count']}/{dimensions['rules']['group_a_denominator']} "
                    f"vs {item['group_b_count']}/{dimensions['rules']['group_b_denominator']}"
                    for item in rules[:5]) + ".")
            human_review = dimensions.get("human_review", {})
            if (general_comparison or "HITL_LOAD" in topics) \
                    and "group_a" in human_review and "group_b" in human_review:
                parts.append(f"Revisión humana: {human_review['group_a']['required']}/"
                    f"{human_review['group_a']['known']} en A y {human_review['group_b']['required']}/"
                    f"{human_review['group_b']['known']} en B (denominadores conocidos).")
            for dimension, topic, label in (("categories", "CASE_COMPARISON", "categorías"),
                                             ("priorities", "PRIORITY_DISTRIBUTION", "prioridades")):
                data_dimension = dimensions.get(dimension, {})
                if data_dimension and (general_comparison or topic in topics):
                    items = data_dimension.get("items", [])[:5]
                    rendered = "; ".join(f"{item['value']}: "
                        f"A {item['group_a_count']}/{data_dimension['group_a_available']}, "
                        f"B {item['group_b_count']}/{data_dimension['group_b_available']}"
                        for item in items)
                    if rendered:
                        parts.append(f"Distribución de {label}: {rendered}.")
            text = (" ".join(parts) + " No implica causalidad ni probabilidad de fraude. "
                    f"[evidencia {ref}]")
        elif tool == "get_rule_cooccurrence" and "RULE_COOCCURRENCE" in topics:
            pairs = data.get("pairs", [])
            eligible_cases = int(data.get("rule_evidence_coverage", {}).get(
                "available_cases", data["group_count"]))
            pair_lines = []
            for item in pairs[:5]:
                count = int(item["joint_case_count"])
                total = eligible_cases
                percent = 100 * count / total if total else 0
                aliases = item.get("case_refs", [])
                if len(aliases) == count:
                    case_note = f" Casos: {', '.join(aliases)}."
                elif aliases:
                    case_note = (f" Casos de ejemplo: {', '.join(aliases)}"
                        f" (se muestran {len(aliases)} de {count}).")
                else:
                    case_note = " Los alias de los casos no están disponibles."
                strength = item.get("lift")
                strength_note = (f" Esa coincidencia apareció {strength:.2f} veces más de lo esperado "
                    "si las reglas aparecieran de forma independiente." if isinstance(strength, (int, float))
                    else "")
                pair_lines.append(
                    f"{_investigator_rule_label(item['rule_a'])} y {_investigator_rule_label(item['rule_b'])}: "
                    f"aparecieron juntas en {count} de {total} casos ({percent:.0f}%).{case_note}{strength_note}")
            text = (" ".join(pair_lines) if pair_lines else
                f"Ningún par alcanzó el mínimo de {data.get('min_joint_case_count')} casos.")
            coverage_note = (f" con evidencia de reglas disponible, de {data['group_count']} seleccionados"
                if eligible_cases != data["group_count"] else " analizados")
            text = (f"En los {eligible_cases} casos{coverage_note}, estas reglas coincidieron: {text} "
                    "Es una comparación descriptiva de una muestra pequeña; no demuestra causalidad ni fraude. "
                    f"[evidencia {ref}]")
        elif tool == "get_score_distribution" and topics & {"SCORE_DISTRIBUTION", "SCORE_MAXIMUM"}:
            dist = data.get("distribution", {})
            if "SCORE_MAXIMUM" in topics:
                if dist.get("maximum") is None:
                    continue
                text = (f"El score máximo de {data['metric']} es {dist['maximum']} "
                    f"({dist.get('available')} scores disponibles; {dist.get('missing')} faltantes). "
                    f"No es una probabilidad calibrada. [evidencia {ref}]")
                tool_covered.add("SCORE_MAXIMUM")
            else:
                text = (f"{data['metric']}: disponible={dist.get('available')}, faltantes={dist.get('missing')}, "
                    f"mínimo={dist.get('minimum')}, máximo={dist.get('maximum')}, media={dist.get('mean')}, "
                    f"mediana={dist.get('median')}, P25={dist.get('quartiles', {}).get('p25')}, "
                    f"P75={dist.get('quartiles', {}).get('p75')}, IQR={dist.get('iqr')}. "
                    f"No es una probabilidad calibrada. [evidencia {ref}]")
                tool_covered.add("SCORE_DISTRIBUTION")
        else:
            continue
        finding = _finding_from_catalog(ref, catalog, investigation_id)
        if finding is not None:
            rendered_texts.append(text)
            findings.append(finding)
            covered.update(tool_covered)
    if not covered:
        return None
    status = "ANSWERED" if topics <= covered else "PARTIAL"
    if status == "PARTIAL":
        missing = ", ".join(_investigator_topic_label(topic) for topic in sorted(topics - covered))
        rendered_texts.append(f"No encontré evidencia suficiente para responder sobre: {missing}.")
    return status, _bounded_investigation_response(" ".join(rendered_texts)), findings


def _render_deterministic_focus(topics: set[str], tool_outputs: list[dict],
                                catalog: dict, context: dict, selected_refs: set[str], *,
                                investigation_id: str | None = None):
    """Narrow local rendering; it never substitutes a general run summary."""
    by_tool = {item.get("tool"): item.get("result", {}) for item in tool_outputs
               if isinstance(item, dict) and isinstance(item.get("result"), dict)}
    analytical = _render_deterministic_analytics(topics, by_tool, catalog, context,
                                                   selected_refs, investigation_id)
    if analytical is not None:
        return analytical
    if topics & {"RULE_FREQUENCY", "HITL_LOAD", "EXECUTION_SUMMARY"}:
        data = by_tool.get("get_execution_summary", {})
        ref = "RUN-EV-AGG-0001"
        entry = catalog.get(ref, {})
        try:
            catalog_rules = json.loads(entry.get("rule_frequency", "[]"))
            catalog_priorities = json.loads(entry.get("priority_distribution", "{}"))
        except (TypeError, json.JSONDecodeError):
            catalog_rules, catalog_priorities = None, None
        mcp_rules = [{key: item.get(key) for key in ("rule_id", "name", "count")}
                     for item in data.get("rule_frequency", [])]
        integrity_ok = (entry.get("case_count") == data.get("case_count")
            and entry.get("human_review_required") == data.get("human_review", {}).get("required")
            and entry.get("human_review_percentage") == data.get("human_review", {}).get("percentage")
            and catalog_rules == mcp_rules
            and catalog_priorities == data.get("priority_distribution"))
        if (data.get("status") == "AVAILABLE" and data.get("evidence_refs") == [ref]
                and ref in catalog and ref in selected_refs and integrity_ok):
            parts = []
            if "RULE_FREQUENCY" in topics:
                counts = data.get("rule_frequency")
                if not isinstance(counts, list): return None
                parts.append("Reglas más frecuentes: " + ", ".join(
                    f"{item['rule_id']} ({item['count']})" for item in counts[:5]))
            if "HITL_LOAD" in topics:
                hitl = data.get("human_review", {})
                if not isinstance(hitl.get("required"), int) or not isinstance(hitl.get("percentage"), (int, float)):
                    return None
                parts.append(f"Revisión humana: {hitl['required']} casos ({hitl['percentage']:.2f}%).")
            if "PRIORITY_DISTRIBUTION" in topics:
                priorities = data.get("priority_distribution")
                if not isinstance(priorities, dict): return None
                parts.append("Prioridades: " + ", ".join(f"{key}: {value}" for key, value in priorities.items()))
            if "EXECUTION_SUMMARY" in topics and not parts:
                top_rules = data.get("rule_frequency", [])[:5]
                parts.append(f"Ejecución de {data.get('case_count')} casos persistidos; "
                    f"categorías {data.get('category_distribution', {})}; "
                    f"reglas principales {[(item.get('rule_id'), item.get('count')) for item in top_rules]}; "
                    f"revisión humana {data.get('human_review', {}).get('required', 'no disponible')} casos.")
            finding = _finding_from_catalog(ref, catalog, investigation_id)
            return ("ANSWERED", " ".join(parts), [finding]) if finding else None
    if "PRIORITIZATION" in topics:
        data = by_tool.get("get_execution_priority_candidates", {})
        refs = data.get("evidence_refs", [])
        ref = refs[0] if len(refs) == 1 else None
        try:
            catalog_candidates = json.loads(catalog.get(ref, {}).get("candidates_json", "[]")) if ref else None
        except (TypeError, json.JSONDecodeError):
            catalog_candidates = None
        if (data.get("status") == "AVAILABLE" and ref in selected_refs and ref in catalog
                and catalog_candidates == data.get("candidates")):
            candidates = data.get("candidates", [])
            if not candidates: return None
            descriptions = []
            for item in candidates[:5]:
                reasons = []
                if item.get("priority") is not None: reasons.append(f"prioridad persistida {item['priority']}")
                if item.get("model_score") is not None: reasons.append(f"score persistido {item['model_score']}")
                if item.get("rule_ids"): reasons.append("reglas " + ", ".join(item["rule_ids"]))
                descriptions.append(f"{item.get('case_ref')} ({'; '.join(reasons) or 'sin detalle disponible'})")
            aliases = "; ".join(descriptions)
            response = (f"Candidatos según prioridad operativa y score ya persistidos: {aliases}. "
                        "Es una orientación para revisar evidencia, no una confirmación de fraude ni un score nuevo.")
            finding = _finding_from_catalog(refs[0], catalog, investigation_id)
            return ("ANSWERED", response, [finding]) if finding else None
    if "CASE_EVIDENCE" in topics:
        selected_data = by_tool.get("get_selected_case_evidence", {})
        selected_rows = selected_data.get("evidence", selected_data.get("cases", []))
        selected_refs_from_tool = selected_data.get("evidence_refs", [])
        authorized_aliases = set(context.get("case_aliases", []))
        row_refs = [row.get("evidence_ref") for row in selected_rows
                    if isinstance(row, dict) and isinstance(row.get("evidence_ref"), str)]
        row_aliases = {row.get("case_ref") for row in selected_rows
                       if isinstance(row, dict) and isinstance(row.get("case_ref"), str)}
        if (selected_data.get("status") == "AVAILABLE" and row_refs
                and row_refs == selected_refs_from_tool
                and len(row_refs) == len(set(row_refs))
                and row_aliases <= authorized_aliases
                and set(row_refs) <= selected_refs and set(row_refs) <= set(catalog)):
            findings = [_finding_from_catalog(ref, catalog, investigation_id) for ref in row_refs]
            if any(item is None for item in findings):
                return None
            summaries = [f"{item['facts'].get('case_ref', 'caso autorizado')}: {item['summary']}"
                         for item in findings]
            complete_scope = row_aliases == authorized_aliases and not selected_data.get("has_more", False)
            prefix = "Evidencia consultada" if complete_scope else "Evidencia parcial consultada"
            response = f"{prefix} para {len(row_aliases)} de {len(authorized_aliases)} casos seleccionados: " \
                + " ".join(summaries)
            return ("ANSWERED" if complete_scope else "PARTIAL"), \
                _bounded_investigation_response(response), findings
        data = by_tool.get("get_case_evidence", {})
        refs = data.get("evidence_refs", [])
        if data.get("status") == "AVAILABLE" and refs and set(refs) <= set(catalog):
            findings = [_finding_from_catalog(ref, catalog, investigation_id) for ref in refs]
            invalid_count = sum(item is None for item in findings)
            findings = [item for item in findings if item is not None]
            if not findings: return None
            lines = []
            for item in findings:
                facts = item["facts"]
                rule_id = facts.get("rule")
                meaning = facts.get("meaning") or item["summary"]
                value = facts.get("value")
                lines.append(f"{rule_id + ' — ' if isinstance(rule_id, str) else ''}{meaning}"
                             + (f". Evidencia: {value}." if value else "."))
            return ("PARTIAL" if invalid_count else "ANSWERED"), \
                "Evidencia registrada: " + " ".join(lines), findings
    if "CASE_STATUS" in topics:
        data = by_tool.get("get_case", {})
        refs = data.get("evidence_refs", [])
        ref = next((item for item in refs if item in selected_refs and item in catalog), None)
        if data.get("status") == "AVAILABLE" and ref:
            finding = _finding_from_catalog(ref, catalog, investigation_id)
            if finding is None: return None
            return "ANSWERED", (f"Caso {data.get('case_ref', 'autorizado')}: categoría "
                f"{data.get('category', 'no disponible')}; revisión humana "
                f"{'requerida' if data.get('human_review') else 'no indicada como requerida'}."), [finding]
    if topics & {"BEHAVIOR_PROFILE", "BEHAVIOR_CHANGE"}:
        tool_name = "get_behavior_profile" if "BEHAVIOR_PROFILE" in topics else "get_behavior_changes"
        data = by_tool.get(tool_name, {})
        refs = data.get("evidence_refs", [])
        if data.get("status") == "AVAILABLE" and refs and set(refs) <= selected_refs \
                and set(refs) <= set(catalog):
            findings = [_finding_from_catalog(ref, catalog, investigation_id) for ref in refs]
            if any(item is None for item in findings): return None
            values = {key: value for key, value in data.items()
                if key not in {"status", "evidence_refs", "reason"} and value is not None}
            response = ("Perfil conductual disponible: " if tool_name == "get_behavior_profile"
                        else "Cambios conductuales observados: ") + json.dumps(values, ensure_ascii=False, sort_keys=True)
            return "ANSWERED", _bounded_investigation_response(response), findings
    if "POLICY_DOCUMENTATION" in topics:
        refs = by_tool.get("search_fraud_memory", {}).get("evidence_refs", [])
        if refs and set(refs) <= selected_refs and set(refs) <= set(catalog):
            findings = [_finding_from_catalog(ref, catalog, investigation_id) for ref in refs]
            if any(item is None for item in findings): return None
            return "ANSWERED", "Documentación autorizada recuperada: " + " ".join(
                f"[{item['evidence_ref']}] {item['summary']}" for item in findings), findings
    comparison_topics = {"CASE_COMPARISON", "CASE_EVIDENCE", "RULE_FREQUENCY",
        "HITL_LOAD", "PRIORITY_DISTRIBUTION", "SCORE_DISTRIBUTION"}
    if topics & comparison_topics:
        data = by_tool.get("compare_selected_cases", {})
        expected_refs = list(data.get("evidence_refs", []))
        reference_group = context.get("analytical_reference_group")
        expected_aliases = {ref.removeprefix("CMP-EV-") for ref in expected_refs
                            if isinstance(ref, str) and ref.startswith("CMP-EV-CASE-")}
        required_aliases = (set(reference_group.get("case_aliases", []))
            if isinstance(reference_group, dict) else set(context.get("case_aliases", [])))
        if (data.get("status") == "AVAILABLE" and len(expected_refs) >= 2
                and len(expected_refs) == data.get("case_count")
                and set(expected_refs) <= selected_refs
                and expected_aliases == required_aliases
                and set(expected_refs) <= set(catalog)):
            from fraudguard.investigator_compare import comparison_facts
            facts = comparison_facts(data)
            rules = data.get("common_rules", [])
            rule_frequency = data.get("rule_frequency", [])
            frequency_by_rule = {item.get("rule_id"): item.get("count")
                                 for item in rule_frequency if isinstance(item, dict)}
            common_with_frequency = [f"{rule} ({frequency_by_rule[rule]}/{data['case_count']}, "
                f"{frequency_by_rule[rule] * 100 / data['case_count']:.1f}%)"
                for rule in rules if isinstance(frequency_by_rule.get(rule), int)
                and data.get("case_count", 0) > 0]
            human = data.get("human_review", {})
            parts = [f"Comparación de {data['case_count']} casos autorizados."]
            if topics & {"CASE_COMPARISON", "CASE_EVIDENCE"}:
                per_case = []
                for case in data.get("cases", []):
                    rule_ids = case.get("rules", [])
                    score = case.get("model_score")
                    score_text = f"score persistido {score}" if isinstance(score, (int, float)) else "score no disponible"
                    per_case.append(f"{case.get('case_ref')}: {len(rule_ids)} regla(s) "
                        f"[{', '.join(rule_ids) if rule_ids else 'ninguna registrada'}], "
                        f"prioridad {case.get('priority') or 'no disponible'}, {score_text}")
                parts.append("Por caso: " + "; ".join(per_case) + ".")
                parts.append(f"Categorías: {data.get('category_distribution', {})}.")
            if "RULE_FREQUENCY" in topics:
                frequency = ", ".join(f"{row.get('rule_id')} ({row.get('count')}/{data['case_count']})"
                    for row in rule_frequency[:10]) or "ninguna regla registrada"
                parts.append(f"Frecuencia de reglas: {frequency}.")
            if "SCORE_DISTRIBUTION" in topics:
                distribution = data.get("score_distribution", {})
                parts.append("Scores persistidos disponibles en "
                    f"{distribution.get('available', 0)} casos; mediana {distribution.get('median')}, "
                    f"mínimo {distribution.get('minimum')}, máximo {distribution.get('maximum')}. "
                    "No son probabilidades calibradas.")
            if "PRIORITY_DISTRIBUTION" in topics:
                parts.append(f"Distribución de prioridades: {data.get('priority_distribution', {})}.")
            if "HITL_LOAD" in topics:
                parts.append(f"Revisión humana: {human.get('required', 'no disponible')} casos "
                    f"({human.get('percentage', 0):.1f}%).")
            if "CASE_COMPARISON" in topics:
                parts.append("Reglas comunes: "
                    f"{', '.join(common_with_frequency or rules) if rules else 'ninguna registrada en todos los casos'}. "
                    f"Revisión humana: {human.get('required', 'no disponible')} casos "
                    f"({human.get('percentage', 0):.1f}%). "
                    "No se infieren relaciones entre clientes ni fraude.")
            response = " ".join(parts)
            findings = [_finding_from_catalog(ref, catalog, investigation_id) for ref in expected_refs]
            if any(item is None for item in findings): return None
            findings[0]["facts"].update(facts)
            return "ANSWERED", _bounded_investigation_response(response), findings
    if "NETWORK_RELATIONSHIPS" in topics:
        data = by_tool.get("get_shared_entities", {})
        try:
            shared = SharedEntitiesResult.model_validate(data)
        except Exception:
            shared = None
        observed_network_refs = {ref for item in tool_outputs if item.get("tool") == "get_shared_entities"
            for ref in item.get("result", {}).get("evidence_refs", [])}
        if (shared and shared.status == "AVAILABLE" and shared.source_complete and shared.relations
                and set(shared.evidence_refs) <= set(catalog)
                and set(shared.evidence_refs) <= observed_network_refs
                and bool(set(shared.evidence_refs) & selected_refs)
                and set(shared.evidence_refs) <= {
                    ref for item in tool_outputs if item.get("tool") == "get_shared_entities"
                    for ref in item.get("result", {}).get("evidence_refs", [])}):
            findings = []
            for relation in shared.relations:
                related = sorted({item.entity_alias for item in relation.related_entities})
                refs = sorted({ref for item in relation.related_entities for ref in item.evidence_refs})
                if not related or not refs or not set(refs) <= set(shared.evidence_refs): return None
                if any(catalog[ref].get("artifact_alias") != relation.artifact_alias
                       or catalog[ref].get("artifact_type") != relation.artifact_type for ref in refs):
                    return None
                findings.append(InvestigationFinding(evidence_ref=refs[0], source="fraud_network",
                    summary=f"{relation.artifact_type.lower()} compartido {relation.artifact_alias} "
                            f"con {len(related)} entidad(es) adicional(es).",
                    facts={"artifact_type": relation.artifact_type,
                        "artifact_alias": relation.artifact_alias,
                        "related_entity_aliases": ",".join(related),
                        "related_entity_count_for_artifact": len(related),
                        "related_entity_count_total": shared.related_entity_count,
                        "device_related_entity_count": shared.device_related_entity_count,
                        "card_related_entity_count": shared.card_related_entity_count,
                        "window_days": shared.window_days,
                        "as_of": shared.as_of.isoformat() if shared.as_of else None,
                        "supporting_evidence_refs": ",".join(refs),
                        "interpretation": "relación descriptiva; no concluye fraude"}).model_dump())
            answer = (f"La evidencia muestra {shared.related_entity_count} entidades adicionales únicas "
                f"(principal excluido): {shared.device_related_entity_count} por dispositivo y "
                f"{shared.card_related_entity_count} por tarjeta. Las relaciones compartidas no "
                "constituyen por sí solas una conclusión de fraude.")
            return "ANSWERED", answer, findings
    return None


def _normalized_numbers(text: str) -> set[str]:
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
    values = set()
    for raw in re.findall(r"(?<![A-Za-z])\d+(?:[.,]\d+)?", text):
        try:
            number = Decimal(raw.replace(",", "."))
        except InvalidOperation:
            continue
        values.add(str(number.normalize()))
        values.add(str(number.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP).normalize()))
    return values

async def investigate_case(req: InvestigationRequest | InvestigationCompareRequest | InvestigationUnifiedRequest, user: Principal,
                           audit: AuditLog | None = None) -> InvestigationResponse:
    from fraudguard.configuration_store import active_configuration, make_engine
    engine = make_engine(config.DB_URL)
    try:
        snapshot = active_configuration(engine)
    finally:
        engine.dispose()
    with runtime_configuration.use(snapshot["payload"], snapshot["version_id"]):
        return await _investigate_case_with_configuration(req, user, audit)


async def _investigate_case_with_configuration(req: InvestigationRequest | InvestigationCompareRequest | InvestigationUnifiedRequest,
                                                user: Principal, audit: AuditLog | None = None) -> InvestigationResponse:
    if not config.INVESTIGATOR_ENABLED:
        raise InvestigatorDisabled("investigator_disabled")
    if not config.OPENROUTER_API_KEY:
        raise InvestigatorCredentialsMissing("investigator_provider_not_configured")
    max_cost = runtime_configuration.get("investigator.max_cost_usd", config.INVESTIGATOR_MAX_COST_USD)
    estimated_cost = min(runtime_configuration.get("investigator.max_logical_calls", config.INVESTIGATOR_MAX_LOGICAL_CALLS), 6) * (
        runtime_configuration.get("investigator.max_input_bytes", config.INVESTIGATOR_MAX_INPUT_BYTES_UTF8)
        * runtime_configuration.get("prices.prompt_usd_per_million", config.OPENROUTER_MAX_PROMPT_PRICE)
        + runtime_configuration.get("investigator.max_output_tokens", config.INVESTIGATOR_MAX_OUTPUT_TOKENS)
        * runtime_configuration.get("prices.completion_usd_per_million", config.OPENROUTER_MAX_COMPLETION_PRICE)) / 1_000_000
    if estimated_cost > max_cost:
        raise InvestigatorBudgetExceeded("investigator_cost_preflight_exceeded")
    audit = audit or AuditLog()
    full_run_mode = isinstance(req, InvestigationUnifiedRequest) and req.all_cases
    unified_mode = isinstance(req, InvestigationUnifiedRequest)
    compare_mode = isinstance(req, InvestigationCompareRequest) or (
        unified_mode and not req.all_cases and len(req.case_refs) > 1)
    investigation_id = uuid.uuid4().hex
    set_investigation_id(investigation_id)
    with measure_performance("context_build"):
        if full_run_mode:
            case_refs = []
            context, case_alias, catalog = build_execution_context(audit, req.run_id, req.exclude_case_refs)
        elif unified_mode and len(req.case_refs) == 1:
            case_refs = list(req.case_refs)
            context, case_alias, catalog = build_case_context(audit, req.run_id, case_refs[0])
        elif compare_mode:
            case_refs = list(req.case_refs)
            context, case_alias, catalog = build_compare_case_context(audit, req.run_id, case_refs)
        else:
            case_refs = [req.case_ref]
            context, case_alias, catalog = build_case_context(audit, req.run_id, req.case_ref)
    with measure_performance("database_connect_and_schema_check"):
        engine = make_engine(config.DB_URL)
        if not schema_available(engine):
            engine.dispose()
            raise InvestigatorSchemaUnavailable("investigator_schema_unavailable")
    resolution_run_id = getattr(req, "resolution_run_id", None)
    context["operational_run_id"] = req.run_id
    context["resolution_run_id"] = resolution_run_id
    if resolution_run_id:
        # Resolution context is opt-in, owner-scoped and must describe the same operational run.
        from fraudguard.resolution_store import get_run as get_resolution_run, list_recommendations
        resolution_run = get_resolution_run(engine, resolution_run_id)
        if (resolution_run is None or resolution_run.operational_run_id != req.run_id
                or (user.role != "administrador" and resolution_run.owner_ref != user.subject)):
            engine.dispose()
            raise InvestigatorScopeNotFound("resolution_context_not_authorized")
        recs, _ = list_recommendations(engine, resolution_run_id, action=None, limit=10000, offset=0)
        scoped_aliases = set(context.get("case_aliases", [case_alias]))
        if full_run_mode:
            scoped_aliases = {row.get("case_ref") for row in context.get("case_records", [])}
        def resolution_tool_view(item):
            def evidence_view(evidence):
                return {key: evidence.get(key) for key in ("evidence_ref", "source", "summary", "case_ref",
                    "observed_at", "window", "metrics", "limitations", "provenance", "component_version")}
            row = item.model_dump(mode="json", exclude={"recommendation_id", "operational_run_id", "trace_id"})
            row["favorable_evidence"] = [evidence_view(x) for x in row.get("favorable_evidence", [])]
            row["contradictory_evidence"] = [evidence_view(x) for x in row.get("contradictory_evidence", [])]
            return row
        scoped_recommendations = [resolution_tool_view(item) for item in recs
                                  if item.case_ref in scoped_aliases]
        resolution_evidence_by_case, resolution_evidence_catalog = _resolution_evidence_context(
            scoped_recommendations)
        resolution_namespace = hashlib.sha256(resolution_run_id.encode("ascii")).hexdigest()[:10].upper()
        resolution_refs = {item["case_ref"]: f"RES-EV-{resolution_namespace}-{item['case_ref']}"
                           for item in scoped_recommendations}
        context["resolution_run_id"] = resolution_run_id
        context["resolution_recommendations"] = scoped_recommendations
        context["resolution_case_scope"] = sorted(scoped_aliases)
        context["resolution_evidence_by_case"] = resolution_evidence_by_case
        catalog.update(resolution_evidence_catalog)
        resolution_groups = getattr(req, "resolution_groups", None)
        if resolution_groups is not None:
            group_a, group_b = set(resolution_groups.group_a), set(resolution_groups.group_b)
            if not group_a | group_b <= scoped_aliases or group_a & group_b:
                engine.dispose()
                raise InvestigatorScopeNotFound("resolution_group_selection_not_authorized")
            context["resolution_groups"] = {"group_a": sorted(group_a), "group_b": sorted(group_b)}
        context["resolution_scope_case_count"] = len(scoped_aliases)
        context["resolution_ref_by_case"] = resolution_refs
        context["resolution_run_evidence_ref"] = f"RES-EV-{resolution_namespace}-RUN"
        from collections import Counter
        from statistics import median
        resolution_actions = Counter(item.get("action") for item in scoped_recommendations)
        resolution_origins = Counter(item.get("recommendation_origin") for item in scoped_recommendations)
        resolution_validation = Counter(item.get("proposal_validation_status") for item in scoped_recommendations)
        resolution_rules = Counter()
        resolution_categories = Counter()
        resolution_priorities = Counter()
        resolution_hitl = Counter()
        resolution_scores: dict[str, list[float]] = {key: [] for key in (
            "CLOSURE_CANDIDATE", "CONTINUE_INVESTIGATION", "PRIORITY_ESCALATION", "ABSTAIN")}
        for item in scoped_recommendations:
            metrics = {key: value for evidence in [*item.get("favorable_evidence", []),
                *item.get("contradictory_evidence", [])] for key, value in evidence.get("metrics", {}).items()}
            if metrics.get("category") is not None: resolution_categories[str(metrics["category"])] += 1
            if metrics.get("priority") is not None: resolution_priorities[str(metrics["priority"])] += 1
            if metrics.get("human_review_required") is not None:
                resolution_hitl["required" if metrics["human_review_required"] else "not_required"] += 1
            value = metrics.get("model_score")
            if isinstance(value, (int, float)): resolution_scores[item["action"]].append(float(value))
            resolution_rules.update({evidence.get("metrics", {}).get("rule_id")
                for evidence in [*item.get("favorable_evidence", []), *item.get("contradictory_evidence", [])]
                if evidence.get("source") == "operational_rules" and evidence.get("metrics", {}).get("rule_id")})
        resolution_catalog = {"source": "investigator_analytics",
            "summary": "Resumen autorizado de ejecución experimental Fraud Resolution; requiere confirmación humana.",
            "status": resolution_run.status, "policy_version": resolution_run.policy_version,
            "shadow_mode": True, "case_count": len(scoped_aliases),
            "recommendation_count": len(scoped_recommendations),
            "deterministic_coverage": sum(item.get("deterministic_action") is not None for item in scoped_recommendations),
            "generative_coverage": sum(item.get("recommendation_origin") != "DETERMINISTIC_ONLY"
                                        for item in scoped_recommendations)}
        for action in ("CLOSURE_CANDIDATE", "CONTINUE_INVESTIGATION", "PRIORITY_ESCALATION", "ABSTAIN"):
            resolution_catalog[f"action_{action.lower()}_count"] = resolution_actions[action]
            values = resolution_scores[action]
            resolution_catalog[f"model_score_{action.lower()}_available"] = len(values)
            resolution_catalog[f"model_score_{action.lower()}_median"] = median(values) if values else None
        for index, (rule, count) in enumerate(sorted(resolution_rules.items()), start=1):
            if index > 20: break
            resolution_catalog[f"rule_{index:02d}_id"] = rule
            resolution_catalog[f"rule_{index:02d}_case_count"] = count
        resolution_catalog["category_distribution_json"] = json.dumps(resolution_categories, ensure_ascii=False, sort_keys=True)
        resolution_catalog["priority_distribution_json"] = json.dumps(resolution_priorities, ensure_ascii=False, sort_keys=True)
        resolution_catalog["human_review_distribution_json"] = json.dumps(resolution_hitl, ensure_ascii=False, sort_keys=True)
        resolution_catalog["proposal_validation_json"] = json.dumps(resolution_validation, ensure_ascii=False, sort_keys=True)
        resolution_catalog["recommendation_origin_json"] = json.dumps(resolution_origins, ensure_ascii=False, sort_keys=True)
        catalog[context["resolution_run_evidence_ref"]] = {"source": "investigator_analytics",
            **resolution_catalog}
        for item in scoped_recommendations:
            ref = resolution_refs[item["case_ref"]]
            metrics = {key: value for evidence in [*item.get("favorable_evidence", []),
                *item.get("contradictory_evidence", [])] for key, value in evidence.get("metrics", {}).items()}
            catalog[ref] = {"source": "investigator_analytics",
                "summary": "Recomendación experimental de Resolution asociada al alias autorizado.",
                "case_ref": item["case_ref"], "action": item["action"],
                "operational_category": item.get("operational_category"),
                "deterministic_action": item.get("deterministic_action"),
                "generative_proposed_action": item.get("generative_proposed_action"),
                "recommendation_origin": item.get("recommendation_origin"),
                "proposal_validation_status": item.get("proposal_validation_status"),
                "operational_priority": metrics.get("priority"), "model_score": metrics.get("model_score"),
                "rule_score": metrics.get("rule_score"), "human_review_required": metrics.get("human_review_required"),
                "fact_count": len(item.get("facts", [])), "contradictory_evidence_count": len(item.get("contradictory_evidence", [])),
                "information_limitation_count": len(item.get("information_limitations", [])),
                "human_review_still_required": True, "shadow_mode": True}
        context["resolution_run_summary"] = {"status": resolution_run.status,
            "eligible_cases": resolution_run.eligible_cases, "processed_cases": resolution_run.processed_cases,
            "error_count": resolution_run.error_count, "policy_version": resolution_run.policy_version,
            "policy_profile": resolution_run.policy_snapshot.profile if resolution_run.policy_snapshot else None,
            "performance_metrics": resolution_run.performance_metrics}
        context["tools"]["get_resolution_summary"] = {"status": "AVAILABLE"}
        context["tools"]["get_resolution_candidates"] = {"status": "AVAILABLE"}
        context["tools"]["explain_resolution"] = {"status": "AVAILABLE"}
        context["tools"]["get_resolution_blockers"] = {"status": "AVAILABLE"}
        context["tools"]["get_resolution_distribution"] = {"status": "AVAILABLE"}
        context["tools"]["compare_resolution_groups"] = {"status": "AVAILABLE"}
        context["tools"]["get_resolution_generative_impact"] = {"status": "AVAILABLE"}
        context["tools"]["get_resolution_performance"] = {"status": "AVAILABLE"}
        # Policy simulation uses the same authorized run and is read-only; compute once before MCP.
        from fraudguard.resolution_analytics import policy_comparison
        try:
            comparison = policy_comparison(engine, resolution_run, compact=False)
            profiles = comparison.get("profiles", {})
            actions = ("CLOSURE_CANDIDATE", "CONTINUE_INVESTIGATION", "PRIORITY_ESCALATION", "ABSTAIN")
            scope_cases = set(scoped_aliases)
            compact_profiles = {}
            for profile, value in profiles.items():
                scoped_decisions = {case: action for case, action in value.get("decisions", {}).items()
                                    if case in scope_cases}
                scoped_blockers = {case: codes for case, codes in value.get("closure_blockers_by_case", {}).items()
                                   if case in scope_cases}
                compact_profiles[profile] = {
                    "decision_reason_counts": {reason: sum(value.get("decision_reasons", {}).get(case) == reason
                        for case in scope_cases) for reason in sorted(set(value.get("decision_reasons", {}).values()))},
                    "closure_blocker_counts": {code: sum(code in codes for codes in scoped_blockers.values())
                        for code in sorted({code for codes in scoped_blockers.values() for code in codes})},
                    "scoped_case_count": len(scoped_decisions),
                    "counts": {action: sum(item == action for item in scoped_decisions.values()) for action in actions},
                    "changed_cases_count": sum(case in scope_cases for case in value.get("changed_vs_first_profile", {})),
                    "changed_cases_examples": [(case, change) for case, change in value.get(
                        "changed_vs_first_profile", {}).items() if case in scope_cases][:20],
                    "human_confirmation_still_required": len(scoped_decisions)}
            transitions = {}
            if profiles:
                baseline_name = next(iter(profiles))
                baseline = {case: action for case, action in profiles[baseline_name].get("decisions", {}).items()
                            if case in scope_cases}
                for profile, value in profiles.items():
                    transitions[profile] = {f"{source}->{target}": sum(
                        old == source and value.get("decisions", {}).get(case) == target
                        for case, old in baseline.items()) for source in actions for target in actions
                        if any(old == source and value.get("decisions", {}).get(case) == target
                               for case, old in baseline.items())}
            context["resolution_policy_comparison"] = {"status": "AVAILABLE",
                "case_count": comparison.get("case_count"), "profiles": compact_profiles,
                "transition_matrix": transitions, "deterministic_only": True,
                "interpretation": comparison.get("interpretation")}
        except (ValueError, KeyError):
            context["resolution_policy_comparison"] = {"status": "UNAVAILABLE",
                "reason": "authorized_snapshot_not_reconstructable"}
    audit_store = InvestigatorAuditStore(engine)
    try:
        with measure_performance("budget_reservation"):
            session_state = audit_store.reserve_session_budget(config.INVESTIGATOR_SESSION_ID,
                config.INVESTIGATOR_SESSION_BUDGET_USD, investigation_id, max_cost)
    except ValueError as exc:
        engine.dispose()
        reason = str(exc) if str(exc).startswith("investigator_session_") else "investigator_budget_rejected"
        raise InvestigatorBudgetExceeded(reason) from exc
    digest = lambda value: hmac.new((config.HASH_SALT or investigation_id).encode(),
                                    str(value).encode(), hashlib.sha256).hexdigest()[:32]
    analyst_ref = digest(user.subject)
    groups_binding = ""
    resolution_groups = getattr(req, "resolution_groups", None)
    if resolution_groups is not None:
        groups_binding = json.dumps({"group_a": sorted(resolution_groups.group_a),
            "group_b": sorted(resolution_groups.group_b)}, sort_keys=True, separators=(",", ":"))
    case_scope_ref = digest(f"{req.run_id}:{','.join(case_refs) if case_refs else 'FULL_RUN'}:{resolution_run_id or ''}:{groups_binding}")
    from fraudguard.investigator_conversation import (new_conversation_id,
        bounded_history, issue_continuity_token, scope_fingerprint, verify_continuity_token)
    from fraudguard.investigator_context import (AnalyticalContext, context_digest,
        conversation_ref as analytical_conversation_ref, derive_analytical_groups,
        empty_context, resolve_referent)
    supplied_history = [item.model_dump() for item in getattr(req, "conversation", [])]
    conversation_id = getattr(req, "conversation_id", None) or new_conversation_id()
    turn_count = 0
    state_ref = analytical_conversation_ref(conversation_id)
    analytical_state = empty_context()
    prior_state_digest = context_digest(analytical_state)
    referent_resolution = {"status": "none", "group": None}
    try:
        with measure_performance("continuity_validation"):
            scope_refs = [*case_refs, *([f"RESOLUTION-{resolution_run_id}"] if resolution_run_id else [])]
            analyst_scope, scope_hash = scope_fingerprint(req.run_id, scope_refs,
                all_cases=full_run_mode,
                excluded=list(getattr(req, "exclude_case_refs", [])), analyst_subject=user.subject)
            if getattr(req, "continuity_token", None):
                persisted_state = audit_store.load_analytical_context(
                    state_ref, analyst_ref, scope_hash)
                if persisted_state is not None:
                    analytical_state = persisted_state["state"]
                    prior_state_digest = persisted_state["digest"]
                turn_count = verify_continuity_token(req.continuity_token,
                    conversation_id=conversation_id, analyst=analyst_scope, scope=scope_hash,
                    history=supplied_history, analytical_context_digest=prior_state_digest)
                # Rehydrate references only from the same canonical bounded
                # transcript whose digest was verified by the token.
                signed_history = bounded_history(supplied_history)
                historical_refs = sorted({ref for item in signed_history
                    for ref in item.get("evidence_refs", []) if isinstance(ref, str)})
                missing_refs = [ref for ref in historical_refs if ref not in catalog]
                recovered: dict[str, dict] = {}
                if missing_refs:
                    recovered = audit_store.load_authorized_historical_findings(
                        analyst_ref, case_scope_ref, missing_refs)
                    if set(missing_refs) != set(recovered):
                        raise ValueError("conversation_evidence_scope_mismatch")
                    catalog.update(recovered)
                context["historical_evidence_refs"] = sorted(recovered)
            elif supplied_history or getattr(req, "conversation_id", None):
                raise ValueError("conversation_context_signature_required")
            if turn_count >= 12:
                raise ValueError("conversation_turn_limit_exceeded")
            authorized_aliases = ({row.get("case_ref") for row in context.get("case_records", [])
                                   if isinstance(row, dict)} if full_run_mode else set(case_refs))
            referent_resolution = resolve_referent(req.question, analytical_state,
                scope_ref=scope_hash, authorized_aliases=authorized_aliases,
                previous_turn=turn_count)
            context["conversation_analytical_context"] = analytical_state
            context["referent_resolution"] = {"status": referent_resolution["status"]}
            if referent_resolution.get("group") is not None:
                context["analytical_reference_group"] = referent_resolution["group"]
    except ValueError as exc:
        _log_delivery_failure("continuity_validation", exc, investigation_id)
        try:
            audit_store.settle_session_budget(investigation_id, None, 0)
        finally:
            engine.dispose()
        if "turn_limit" in str(exc):
            raise InvestigatorConversationContextInvalid("conversation_turn_limit_exceeded") from exc
        raise InvestigatorConversationContextInvalid("conversation_context_invalid") from exc
    investigator = Investigator(planner=OpenRouterToolPlanner(
                                runtime_configuration.get("models.investigator", config.INVESTIGATOR_MODEL)),
                                audit=audit_store)
    result = None
    delivery_stage = "investigator_execution"
    try:
        context["evidence_catalog"] = catalog
        with measure_performance("investigator_execution"):
            result = await investigator.investigate(question=req.question, context=context, role=user.role,
                analyst_ref=analyst_ref, case_scope_ref=case_scope_ref,
                investigation_id=investigation_id, conversation=supplied_history)
        delivery_stage = "intent_observability"
        with observabilidad.span("investigator_intent", observabilidad.activo(),
                investigation_id=investigation_id, intent=result.get("intent"),
                topic_count=len(result.get("topics", []))) as intent_span:
            observabilidad.salidas(intent_span, intent=result.get("intent"),
                topic_count=len(result.get("topics", [])), has_prior_context=bool(supplied_history))
        delivery_stage = "evidence_render"
        with observabilidad.span("investigator_evidence_validation", observabilidad.activo(),
                investigation_id=investigation_id, intent=result.get("intent")) as evidence_span:
            with measure_performance("evidence_render_and_validation"):
                rendered_status, response_text, findings = render_investigation_result(
                    result, context, catalog, question=req.question)
                response_text = _bounded_investigation_response(response_text)
            if rendered_status not in {"ANSWERED", "PARTIAL"} and result.get("fallback_cause") == "none":
                result["fallback_cause"] = "evidence_insufficient"
            observabilidad.salidas(evidence_span, status=rendered_status,
                selected_refs=len(result.get("findings", [])), rendered_findings=len(findings))
        with observabilidad.span("investigator_context_resolution", observabilidad.activo(),
                investigation_id=investigation_id) as context_span:
            group = referent_resolution.get("group") or {}
            observabilidad.salidas(context_span,
                referent_status=referent_resolution["status"],
                group_id=group.get("group_id"), group_case_count=len(group.get("case_aliases", [])),
                source_turn=group.get("source_turn"),
                selected_tool=(result.get("consulted_tools", [{}])[-1].get("tool")
                    if result.get("consulted_tools") else None),
                parse_status=result.get("synthesis_parse_status", "not_attempted"),
                finish_reason=result.get("finish_reason"),
                fallback_cause=result.get("fallback_cause", "none"))
        delivery_stage = "response_observability"
        with observabilidad.span("investigator_response_validation", observabilidad.activo(),
                investigation_id=investigation_id, intent=result.get("intent")) as response_span:
            observabilidad.salidas(response_span, status=rendered_status,
                response_mode=result.get("response_mode", "DETERMINISTIC_VERIFIED"),
                has_claims=bool(result.get("claims")))
        audit_store = investigator.audit
        response_mode = ("CONVERSATIONAL" if rendered_status == "CONVERSATIONAL" else
                         "OUT_OF_SCOPE" if rendered_status == "OUT_OF_SCOPE" else
                         "UNAUTHORIZED_ACTION" if rendered_status == "UNAUTHORIZED_ACTION" else
                         "CLARIFICATION" if rendered_status == "CLARIFICATION" else
                         result.get("rendered_response_mode", result.get("response_mode", "DETERMINISTIC_VERIFIED"))
                         if rendered_status in {"ANSWERED", "PARTIAL"} else "INSUFFICIENT")
        if rendered_status in {"ANSWERED", "PARTIAL"}:
            delivery_stage = "persist_findings"
            with measure_performance("postgres_persist_findings"):
                audit_store.persist_findings(investigation_id, findings)
        delivery_stage = "persist_rendered_status"
        with measure_performance("postgres_persist_rendered_status"):
            audit_store.update_rendered_result(investigation_id, rendered_status, response_mode)
        budget = result.get("budget", {})
        delivery_stage = "settle_budget"
        with measure_performance("budget_reconciliation"):
            session_state = audit_store.settle_session_budget(investigation_id,
                budget.get("cost_actual_usd"), int(budget.get("http_requests", 0)))
    except Exception as exc:
        _log_delivery_failure(delivery_stage, exc, investigation_id)
        # Release only when no HTTP request was emitted; unknown spend is charged at the reservation cap.
        try:
            emitted, reported_cost = audit_store.http_request_summary(investigation_id)
            if result is not None:
                budget = result.get("budget", {})
                emitted = max(emitted, int(budget.get("http_requests", 0)))
                if budget.get("cost_complete") and budget.get("cost_reported_sum_usd") is not None:
                    reported_cost = float(budget["cost_reported_sum_usd"])
            audit_store.settle_session_budget(investigation_id, reported_cost, emitted)
        except Exception:
            pass
        raise
    finally:
        engine.dispose()
    availability = context["tools"].get("get_data_availability", {})
    no_data_intents = {"CONVERSATIONAL", "OUT_OF_SCOPE", "UNAUTHORIZED_ACTION", "CLARIFICATION"}
    data_gaps = ([] if result.get("intent") in no_data_intents else
                 [name for name, state in (("fraud_dna_unavailable", availability.get("fraud_dna")),
                                           ("fraud_network_unavailable", availability.get("fraud_network")),
                                           ("fraud_memory_unavailable", availability.get("fraud_memory")))
                  if state != "AVAILABLE"] if not compare_mode and not full_run_mode else
                 ([f"missing_{field}" for field in context["comparison"].get("missing_fields", [])]
                  if compare_mode else [f"missing_{field}" for field in context["execution_summary"].get("missing_fields", {})]))
    response_limitations = list(result.get("limitations", []))
    response_limitations.extend(result.get("synthesis_limitations", []))
    if compare_mode:
        response_limitations.extend(context["comparison"].get("limitations", []))
    if full_run_mode:
        response_limitations.extend(context["execution_summary"].get("limitations", []))
    current_refs = [finding.get("evidence_ref") for finding in findings
                    if isinstance(finding, dict) and isinstance(finding.get("evidence_ref"), str)]
    source_turn = turn_count + 1
    new_groups = derive_analytical_groups(result=result, rendered_findings=findings,
        context=context, parent_scope_ref=scope_hash, source_turn=source_turn)
    prior_context = AnalyticalContext.model_validate(analytical_state)
    all_groups = [group.model_dump(mode="json") for group in prior_context.groups]
    all_groups = [*all_groups, *new_groups][-8:]
    active_group_id = prior_context.active_group_id
    if len(new_groups) == 1:
        active_group_id = new_groups[0]["group_id"]
    elif len(new_groups) > 1:
        specific = [group for group in new_groups if all(
            set(group["case_aliases"]) < set(other["case_aliases"])
            for other in new_groups if other["group_id"] != group["group_id"])]
        active_group_id = specific[0]["group_id"] if len(specific) == 1 else None
    if active_group_id not in {group["group_id"] for group in all_groups}:
        active_group_id = None
    next_state = AnalyticalContext(version=1, turn_count=source_turn,
        groups=all_groups, active_group_id=active_group_id).model_dump(mode="json")
    try:
        with measure_performance("analytical_context_persist"):
            state_record = audit_store.append_analytical_context(state_ref, analyst_ref,
                scope_hash, next_state, prior_state_digest, investigation_id)
            audit_store.record_context_event(investigation_id,
                referent_status=referent_resolution["status"],
                group_id=(referent_resolution.get("group") or {}).get("group_id"),
                group_case_count=(len((referent_resolution.get("group") or {}).get("case_aliases", []))
                    if referent_resolution.get("group") else None),
                source_turn=(referent_resolution.get("group") or {}).get("source_turn"),
                selected_tool=(result.get("consulted_tools", [{}])[-1].get("tool")
                    if result.get("consulted_tools") else None),
                parse_status=result.get("synthesis_parse_status", "not_attempted"),
                finish_reason=result.get("finish_reason"),
                fallback_cause=result.get("fallback_cause", "none"))
    except Exception as exc:
        _log_delivery_failure("analytical_context_persist", exc, investigation_id)
        raise InvestigatorConversationContextInvalid("conversation_context_invalid") from exc
    transcript = [*supplied_history,
        {"role": "user", "content": req.question[:1200],
         "evidence_refs": []},
        {"role": "assistant", "content": response_text[:1200],
         "evidence_refs": current_refs[:20]}]
    try:
        with measure_performance("continuity_token_generation"):
            next_token = issue_continuity_token(conversation_id=conversation_id,
                analyst=analyst_scope, scope=scope_hash, history=transcript[-10:], turn_count=turn_count + 1,
                analytical_context_digest=state_record["digest"])
    except Exception as exc:
        _log_delivery_failure("continuity_token", exc, investigation_id)
        raise
    intent = result.get("intent", "ANALYSIS")
    try:
        with measure_performance("response_model_validation"):
            response = InvestigationResponse(
            investigation_id=result["investigation_id"], case_ref=case_alias,
            mode="FULL_RUN" if full_run_mode else ("COMPARE_CASES" if compare_mode else "SINGLE_CASE"),
            case_refs=case_refs,
            status=rendered_status,
            response_mode=response_mode,
            intent=intent,
            response=response_text, tools_used=list(dict.fromkeys(
                item.get("tool") for item in result.get("consulted_tools", []) if item.get("tool"))),
            findings=findings,
            claims=result.get("validated_claims", []),
            data_gaps=data_gaps,
            limitations=(list(dict.fromkeys(response_limitations)) or
                         (["no_sufficient_verified_rendered_evidence"] if rendered_status != "ANSWERED" else [])),
            budget={**result["budget"],
                "deadline_seconds": runtime_configuration.get("investigator.deadline_seconds", config.INVESTIGATOR_DEADLINE_SECONDS), **session_state},
                conversation_id=conversation_id, continuity_token=next_token)
        collector = current_performance()
        if collector is not None:
            collector.mark("response_model_ready")
        return response
    except Exception as exc:
        _log_delivery_failure("response_schema", exc, investigation_id)
        raise


def case_availability(run_id: str, case_ref: str, user: Principal,
                      audit: AuditLog | None = None) -> dict:
    if user.role not in {"analista", "administrador"}:
        raise PermissionError("investigator_role_denied")
    context, _, _ = build_case_context(audit or AuditLog(), run_id, case_ref)
    availability = context["tools"]["get_data_availability"]
    enabled = config.INVESTIGATOR_ENABLED
    provider_ready = bool(config.OPENROUTER_API_KEY)
    return {"run_id": run_id, "case_ref": case_ref,
        "investigator_status": "READY" if enabled and provider_ready else
            ("DISABLED" if not enabled else "PROVIDER_UNCONFIGURED"),
        "sources": availability,
        "source_reasons": context.get("availability_reasons", {}),
        "suggested_questions": [
            *(["Summarize this case and its recorded evidence."] if availability["case_evidence"] in {"AVAILABLE", "NO_FINDINGS"} else []),
            *(["What behavioral changes are present in this profile?"] if availability["fraud_dna"] == "AVAILABLE" else []),
            *(["What devices or cards are shared with other entities?"] if availability["fraud_network"] == "AVAILABLE" else []),
            *(["Which authorized policy or rule documentation applies?"] if availability["fraud_memory"] == "AVAILABLE" else []),
        ]}
