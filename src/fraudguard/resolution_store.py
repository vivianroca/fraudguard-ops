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
import json
import re
import uuid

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
resolution_execution_events = Table(
    "resolution_execution_events", RESOLUTION_METADATA,
    Column("event_id", String(32), primary_key=True),
    Column("resolution_run_id", String(32), ForeignKey("resolution_runs.resolution_run_id"),
           nullable=False, index=True),
    Column("operational_run_id", String(32), nullable=False, index=True),
    Column("event_name", String(48), nullable=False, index=True),
    Column("occurred_at", String(40), nullable=False, index=True),
    Column("payload_json", Text, nullable=False),
)


class ResolutionConflict(RuntimeError):
    """An immutable ID was reused with different content or scope."""


class ResolutionScopeError(PermissionError):
    """Recommendation does not match its parent run or authorized evidence catalog."""


def create_schema(engine) -> None:
    """Create only the two additive resolution tables; safe to call repeatedly."""
    RESOLUTION_METADATA.create_all(engine, checkfirst=True)


_EXECUTION_EVENT_FIELDS = {
    "event", "timestamp", "stage", "batch_id", "iteration", "case_count",
    "error_type", "reason_code", "technical_reason", "finish_reason", "status",
    "parsing_status", "schema_validation_status", "tool_status", "tool",
    "request_sequence", "status_code", "model_effective", "provider_effective",
    "model", "provider", "trace_id", "limits", "resources", "budget",
    "reported_input_tokens", "reported_output_tokens", "input_size_bytes", "limit_bytes",
    "context_bytes", "max_tokens", "latency_ms", "selected_count", "count",
    "retry_count", "provider_error_code", "request_id", "openrouter_request_id",
    "metadata", "transport_event", "original_exception_type", "contract_error_locations",
    "error_code", "failure_stage", "failure_file", "failure_function", "failure_line",
    "failure_location", "undefined_symbol", "output_limit_reached", "arguments",
    "case_refs", "selected_case_refs", "eligible_case_refs", "tool_call_id", "source", "offset", "limit", "top_k", "metric",
    "dimensions", "complement",
    "loc", "type",
    "http_requests", "logical_calls", "tool_calls", "prompt_tokens", "completion_tokens",
    "reasoning_tokens", "reserved_cost_usd", "actual_cost_usd", "reported_cost_subtotal_usd",
    "confirmed_cost_usd", "pending_reservations_usd", "unknown_cost_exposure_usd",
    "protected_synthesis_reserve_usd", "available_budget_usd", "reservation_id",
    "reservation_state", "quote_usd", "budget_event",
    "request_bytes_total", "max_request_bytes", "max_input_bytes", "max_output_tokens",
    "max_iterations", "max_tools", "max_http_requests", "mcp_context_bytes",
    "input_bytes", "output_bytes", "cost_complete", "http_429_retries", "timeouts",
    "guardrail_events", "tool_errors", "scope_rejections", "proposal_count",
    "emitted", "available_tool_count", "proposal_count", "omitted_context_bytes",
}
_EXECUTION_EVENT_NAMES = {
    "planner_iteration_started", "planner_response", "planner_parse_completed", "planner_cases_selected",
    "planner_failed", "final_synthesis_failed", "final_synthesis_completed",
    "proposal_validation", "mcp_tool_result", "http_transport",
    "resolution_completed", "resolution_background_failed", "mcp_tool_requested",
}


def persist_execution_event(engine, event: dict) -> bool:
    """Append privacy-minimized events; only allowlisted, bounded MCP arguments are retained."""
    if not schema_available(engine):
        raise RuntimeError("resolution_schema_unavailable")
    name = event.get("event")
    run_id, operational_id = event.get("resolution_run_id"), event.get("operational_run_id")
    if name not in _EXECUTION_EVENT_NAMES:
        return False
    if not (isinstance(run_id, str) and len(run_id) == 32
            and isinstance(operational_id, str) and 12 <= len(operational_id) <= 32):
        return False

    def sanitize(value, depth=0):
        if depth > 3:
            return None
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            return value[:160]
        if isinstance(value, dict):
            return {str(key)[:48]: sanitize(item, depth + 1) for key, item in value.items()
                    if str(key)[:48] in _EXECUTION_EVENT_FIELDS}
        if isinstance(value, (list, tuple)):
            return [sanitize(item, depth + 1) for item in value[:32]]
        return None

    def sanitize_arguments(value):
        if not isinstance(value, dict):
            return None
        safe = {}
        refs = value.get("case_refs")
        if isinstance(refs, list):
            authorized_refs = {item for item in event.get("case_refs", [])
                if isinstance(item, str) and re.fullmatch(r"CASE-\d{4}", item)}
            safe["case_refs"] = sorted({item for item in refs[:50]
                if isinstance(item, str) and item in authorized_refs})
        sources = {"operational_case", "risk_model", "operational_rules", "human_review",
                   "fraud_dna", "fraud_network"}
        if value.get("source") in sources:
            safe["source"] = value["source"]
        for key, maximum in (("offset", 1000), ("limit", 4)):
            item = value.get(key)
            if type(item) is int and 0 <= item <= maximum:
                safe[key] = item
        return safe

    def sanitize_case_refs(value):
        if not isinstance(value, (list, tuple)):
            return None
        return sorted({item for item in value[:200]
            if isinstance(item, str) and re.fullmatch(r"CASE-\d{4}", item)})

    payload = {key: (sanitize_arguments(value) if key == "arguments" else
                     sanitize_case_refs(value) if key in {"case_refs", "selected_case_refs",
                                                           "eligible_case_refs"} else sanitize(value))
               for key, value in event.items()
               if key in _EXECUTION_EVENT_FIELDS and key != "event"}
    payload["event"] = name
    if payload.get("arguments") == {}:
        payload.pop("arguments", None)
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    if len(raw.encode("utf-8")) > 8192:
        raise ValueError("resolution_execution_event_size_limit")
    with engine.begin() as conn:
        conn.execute(insert(resolution_execution_events).values(
            event_id=uuid.uuid4().hex, resolution_run_id=run_id,
            operational_run_id=operational_id, event_name=name,
            occurred_at=str(event.get("timestamp") or datetime.now(timezone.utc).isoformat())[:40],
            payload_json=raw))
    return True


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


def active_run_exists(engine, *, owner_ref: str | None, operational_run_id: str) -> bool:
    clauses = [resolution_runs.c.operational_run_id == operational_run_id,
               resolution_runs.c.status.in_(("CREATED", "RUNNING"))]
    if owner_ref is not None:
        clauses.append(resolution_runs.c.owner_ref == owner_ref)
    with engine.connect() as conn:
        return conn.execute(select(resolution_runs.c.resolution_run_id).where(*clauses).limit(1)).first() is not None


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


def get_recommendations_by_case_refs(engine, resolution_run_id: str,
                                     case_refs: list[str]) -> dict[str, ResolutionRecommendation]:
    """Fetch only explicitly selected case recommendations from one immutable run."""
    if not 1 <= len(case_refs) <= 50 or len(case_refs) != len(set(case_refs)):
        raise ValueError("resolution_review_preview_scope_invalid")
    with engine.connect() as conn:
        rows = conn.execute(select(resolution_recommendations).where(
            resolution_recommendations.c.resolution_run_id == resolution_run_id,
            resolution_recommendations.c.case_ref.in_(case_refs))).mappings().all()
    return {row["case_ref"]: _model(resolution_recommendations, row, ResolutionRecommendation)
            for row in rows}


def action_counts(engine, resolution_run_id: str) -> dict[str, int]:
    from sqlalchemy import func
    with engine.connect() as conn:
        rows = conn.execute(select(resolution_recommendations.c.action, func.count()).where(
            resolution_recommendations.c.resolution_run_id == resolution_run_id).group_by(
                resolution_recommendations.c.action)).all()
    return {str(action): int(count) for action, count in rows}
