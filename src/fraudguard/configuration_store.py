"""Append-only, validated configuration versions for new Investigator/Resolution runs."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation

from pydantic import ValidationError
from sqlalchemy import (Column, Integer, MetaData, String, Table, Text, and_, create_engine,
                        insert, select, update)

from fraudguard import config

METADATA = MetaData()
configuration_versions = Table(
    "configuration_versions", METADATA,
    Column("version_id", String(32), primary_key=True),
    Column("previous_version_id", String(32)),
    Column("created_at", String(40), nullable=False),
    Column("actor_ref", String(80), nullable=False),
    Column("change_reason", String(500), nullable=False),
    Column("validation_status", String(24), nullable=False),
    Column("activation_status", String(24), nullable=False),
    Column("restart_required", Integer, nullable=False),
    Column("applied_at", String(40)),
    Column("payload_json", Text, nullable=False),
    Column("payload_sha256", String(64), nullable=False),
)
configuration_state = Table(
    "configuration_state", METADATA,
    Column("state_id", Integer, primary_key=True),
    Column("active_version_id", String(32), nullable=False),
    Column("generation", Integer, nullable=False),
)
configuration_metadata_cache = Table(
    "configuration_metadata_cache", METADATA,
    Column("cache_key", String(180), primary_key=True),
    Column("updated_at", String(40), nullable=False),
    Column("payload_json", Text, nullable=False),
)


HARD_LIMITS = {
    "investigator.max_logical_calls": (2, 6),
    "investigator.max_http_requests": (2, 6),
    "investigator.max_tool_calls": (1, 12),
    "investigator.max_iterations": (1, 15),
    "investigator.max_output_tokens": (128, 8000),
    "investigator.max_input_bytes": (1024, 64000),
    "investigator.deadline_seconds": (10, 180),
    "investigator.max_cost_usd": (Decimal("0.001"), Decimal("0.25")),
    "resolution.max_logical_calls": (2, 200),
    "resolution.max_http_requests": (2, 200),
    "resolution.max_tool_calls": (1, 300),
    "resolution.max_iterations": (1, 200),
    "resolution.max_output_tokens": (128, 16000),
    "resolution.max_input_bytes": (1024, 131072),
    "resolution.deadline_seconds": (10, 3600),
    "resolution.max_cost_usd": (Decimal("0.001"), Decimal("1.00")),
    "resolution.max_mcp_context_bytes": (1024, 65536),
    "resolution.max_cases_per_batch": (1, 12),
    "resolution.max_selected_cases": (1, 200),
    "prices.prompt_usd_per_million": (Decimal("0.001"), Decimal(str(config.OPENROUTER_MAX_PROMPT_PRICE))),
    "prices.completion_usd_per_million": (Decimal("0.001"), Decimal(str(config.OPENROUTER_MAX_COMPLETION_PRICE))),
    "policy.custom_thresholds.model_score_ceiling": (Decimal("0"), Decimal("0.30")),
    "policy.custom_thresholds.rule_score_ceiling": (Decimal("0"), Decimal("0.30")),
    "policy.custom_thresholds.score_disagreement_delta": (Decimal("0.05"), Decimal("0.45")),
    "policy.custom_thresholds.minimum_history_observations": (1, 10000),
    "policy.custom_thresholds.minimum_evidence_count": (1, 12),
    "policy.custom_thresholds.behavioral_snapshot_max_age_days": (1, 180),
}
MODEL_KEYS = {"models.investigator": "investigator", "models.resolution": "resolution"}
PROFILE_VALUES = {"STRICT", "BALANCED", "FLEXIBLE", "CUSTOM"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _normalize_selection_controls(payload: dict) -> dict:
    result = copy.deepcopy(payload)
    resolution = result.get("resolution", {})
    if isinstance(resolution, dict):
        resolution.setdefault("generative_selection_mode", "LIMITED")
        resolution.setdefault("max_selected_cases", resolution.get("max_cases_per_batch", 6))
    return result


def make_engine(database_url: str):
    return create_engine(database_url, future=True, pool_pre_ping=True)


def create_schema(engine) -> None:
    METADATA.create_all(engine, checkfirst=True)


def environment_defaults() -> dict:
    """The current effective values become a versioned baseline; existing limits are clamped by hard ceilings."""
    payload = {
        "models": {"investigator": config.INVESTIGATOR_MODEL, "resolution": config.RESOLUTION_MODEL},
        "prices": {"prompt_usd_per_million": config.OPENROUTER_MAX_PROMPT_PRICE,
                   "completion_usd_per_million": config.OPENROUTER_MAX_COMPLETION_PRICE},
        "investigator": {
            "max_logical_calls": min(config.INVESTIGATOR_MAX_LOGICAL_CALLS, 6),
            "max_http_requests": min(config.INVESTIGATOR_MAX_HTTP_REQUESTS, 6),
            "max_tool_calls": config.INVESTIGATOR_MAX_TOOL_CALLS,
            "max_iterations": config.INVESTIGATOR_MAX_ITERATIONS,
            "max_output_tokens": config.INVESTIGATOR_MAX_OUTPUT_TOKENS,
            "max_input_bytes": config.INVESTIGATOR_MAX_INPUT_BYTES_UTF8,
            "deadline_seconds": config.INVESTIGATOR_DEADLINE_SECONDS,
            "max_cost_usd": config.INVESTIGATOR_MAX_COST_USD,
        },
        "resolution": {
            "max_logical_calls": config.RESOLUTION_MAX_LOGICAL_CALLS,
            "max_http_requests": config.RESOLUTION_MAX_HTTP_REQUESTS,
            "max_tool_calls": config.RESOLUTION_MAX_TOOL_CALLS,
            "max_iterations": config.RESOLUTION_MAX_ITERATIONS,
            "max_output_tokens": config.RESOLUTION_MAX_OUTPUT_TOKENS,
            "max_input_bytes": config.RESOLUTION_MAX_INPUT_BYTES_UTF8,
            "deadline_seconds": config.RESOLUTION_DEADLINE_SECONDS,
            "max_cost_usd": config.RESOLUTION_MAX_COST_USD,
            "max_mcp_context_bytes": config.RESOLUTION_MAX_MCP_CONTEXT_BYTES,
            "max_cases_per_batch": config.RESOLUTION_MAX_CASES_PER_LLM_BATCH,
            "generative_selection_mode": config.RESOLUTION_GENERATIVE_SELECTION_MODE,
            "max_selected_cases": config.RESOLUTION_MAX_SELECTED_CASES,
        },
        "policy": {"default_profile": config.RESOLUTION_POLICY_PROFILE,
                   "custom_thresholds": {}},
    }
    return validate_payload(payload, allow_models=True)


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False)


def payload_hash(payload: dict) -> str:
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def ensure_bootstrap(engine) -> dict:
    create_schema(engine)
    with engine.begin() as conn:
        state = conn.execute(select(configuration_state).where(
            configuration_state.c.state_id == 1).with_for_update()).mappings().first()
        if state:
            return _active_in_connection(conn, state)
        payload = environment_defaults()
        version_id, now = uuid.uuid4().hex, _now()
        conn.execute(insert(configuration_versions).values(version_id=version_id,
            previous_version_id=None, created_at=now, actor_ref="system:environment-bootstrap",
            change_reason="Initial version captured from validated effective environment defaults.",
            validation_status="VALID", activation_status="ACTIVE", restart_required=0,
            applied_at=now, payload_json=_canonical(payload), payload_sha256=payload_hash(payload)))
        conn.execute(insert(configuration_state).values(state_id=1, active_version_id=version_id,
                                                        generation=1))
        return {"version_id": version_id, "generation": 1, "payload": payload}


def _active_in_connection(conn, state) -> dict:
    row = conn.execute(select(configuration_versions).where(
        configuration_versions.c.version_id == state["active_version_id"])).mappings().one()
    payload = _normalize_selection_controls(json.loads(row["payload_json"]))
    # Additive compatibility for versions created before independent selection controls.
    return {"version_id": row["version_id"], "generation": state["generation"],
            "payload": payload, "created_at": row["created_at"],
            "actor_ref": row["actor_ref"], "change_reason": row["change_reason"],
            "activation_status": row["activation_status"],
            "restart_required": bool(row["restart_required"])}


def active_configuration(engine) -> dict:
    ensure_bootstrap(engine)
    with engine.connect() as conn:
        state = conn.execute(select(configuration_state).where(
            configuration_state.c.state_id == 1)).mappings().one()
        return _active_in_connection(conn, state)


def validate_payload(payload: dict, *, allow_models: bool = False, compatible_models: set[str] | None = None) -> dict:
    if not isinstance(payload, dict) or set(payload) != {"models", "prices", "investigator", "resolution", "policy"}:
        raise ValueError("configuration_shape_invalid")
    payload = _normalize_selection_controls(payload)
    # Old immutable versions remain readable and roll-backable with their former semantics.
    expected = {
        "models": {"investigator", "resolution"},
        "prices": {"prompt_usd_per_million", "completion_usd_per_million"},
        "investigator": {"max_logical_calls", "max_http_requests", "max_tool_calls", "max_iterations",
            "max_output_tokens", "max_input_bytes", "deadline_seconds", "max_cost_usd"},
        "resolution": {"max_logical_calls", "max_http_requests", "max_tool_calls", "max_iterations",
            "max_output_tokens", "max_input_bytes", "deadline_seconds", "max_cost_usd",
            "max_mcp_context_bytes", "max_cases_per_batch", "generative_selection_mode",
            "max_selected_cases"},
        "policy": {"default_profile", "custom_thresholds"}}
    if any(not isinstance(payload.get(k), dict) or set(payload[k]) != fields for k, fields in expected.items()):
        raise ValueError("configuration_fields_invalid")
    clean = copy.deepcopy(payload)
    if clean["resolution"].get("generative_selection_mode") not in {"ALL_ELIGIBLE", "LIMITED"}:
        raise ValueError("resolution_generative_selection_mode_invalid")
    for path, key in MODEL_KEYS.items():
        value = clean["models"][key]
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{1,127}", value):
            raise ValueError("model_id_invalid")
    for path, (minimum, maximum) in HARD_LIMITS.items():
        parts = path.split(".")
        target = clean
        for key in parts[:-1]: target = target[key]
        name = parts[-1]
        if path.startswith("policy.custom_thresholds.") and name not in target:
            continue
        value = target[name]
        if isinstance(minimum, Decimal):
            try: number = Decimal(str(value))
            except (InvalidOperation, ValueError): raise ValueError("configuration_number_invalid")
            if not number.is_finite() or not minimum <= number <= maximum:
                raise ValueError("configuration_value_out_of_range")
            target[name] = float(number.quantize(Decimal("0.000001")))
        else:
            if isinstance(value, bool) or not isinstance(value, (int, float)) or int(value) != value:
                raise ValueError("configuration_integer_required")
            if not minimum <= int(value) <= maximum:
                raise ValueError("configuration_value_out_of_range")
            target[name] = int(value)
    from fraudguard.schemas import ResolutionAdministrativeLimits
    try:
        ResolutionAdministrativeLimits.model_validate({
            name: clean["resolution"][name] for name in ResolutionAdministrativeLimits.model_fields
        })
    except ValidationError as exc:
        raise ValueError("resolution_admin_limit_schema_invalid") from exc
    profile = clean["policy"]["default_profile"]
    if profile not in PROFILE_VALUES:
        raise ValueError("resolution_policy_profile_invalid")
    thresholds = clean["policy"]["custom_thresholds"]
    if not isinstance(thresholds, dict) or set(thresholds) - {
        "model_score_ceiling", "rule_score_ceiling", "score_disagreement_delta",
        "minimum_history_observations", "minimum_evidence_count", "behavioral_snapshot_max_age_days"}:
        raise ValueError("resolution_policy_thresholds_invalid")
    if thresholds:
        from fraudguard.resolution_policy import build_policy_snapshot
        base = {"model_score_ceiling": 0.20, "rule_score_ceiling": 0.20,
                "score_disagreement_delta": 0.30, "minimum_history_observations": 20,
                "minimum_evidence_count": 2, "behavioral_snapshot_max_age_days": config.RESOLUTION_DNA_MAX_AGE_DAYS}
        base.update(thresholds)
        build_policy_snapshot(actor_ref="configuration-validation", profile="CUSTOM", overrides=base)
        clean["policy"]["custom_thresholds"] = base
    if clean["policy"]["default_profile"] != "CUSTOM" and thresholds:
        raise ValueError("custom_thresholds_require_custom_policy")
    investigator_quote = min(clean["investigator"]["max_logical_calls"], 6) * (
        clean["investigator"]["max_input_bytes"] * clean["prices"]["prompt_usd_per_million"]
        + clean["investigator"]["max_output_tokens"] * clean["prices"]["completion_usd_per_million"]) / 1_000_000
    if investigator_quote > clean["investigator"]["max_cost_usd"]:
        raise ValueError("investigator_budget_below_conservative_reservation")
    resolution_quote = (clean["resolution"]["max_input_bytes"] * clean["prices"]["prompt_usd_per_million"]
        + clean["resolution"]["max_output_tokens"] * clean["prices"]["completion_usd_per_million"]) / 1_000_000
    if resolution_quote > clean["resolution"]["max_cost_usd"]:
        raise ValueError("resolution_budget_below_synthesis_reservation")
    return clean


def apply_changes(engine, *, expected_version_id: str, changes: dict, actor_ref: str,
                  reason: str, compatible_models: set[str] | None = None,
                  rollback_payload: dict | None = None) -> dict:
    if not re.fullmatch(r"[a-f0-9]{32}", expected_version_id or ""):
        raise ValueError("expected_configuration_version_invalid")
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 500:
        raise ValueError("configuration_change_reason_required")
    if (re.search(r"(?i)(?:sk-or-v1-[A-Za-z0-9_-]{12,}|Bearer\s+\S+|"
                  r"(?:api[_-]?key|password|secret|token)\s*[:=]\s*\S+)", reason)
            or re.search(r"(?i)\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b", reason)
            or re.search(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", reason)):
        raise ValueError("configuration_change_reason_contains_sensitive_value")
    with engine.begin() as conn:
        state = conn.execute(select(configuration_state).where(
            configuration_state.c.state_id == 1).with_for_update()).mappings().one()
        if state["active_version_id"] != expected_version_id:
            raise ConfigurationConflict("configuration_version_conflict")
        current_row = conn.execute(select(configuration_versions.c.payload_json).where(
            configuration_versions.c.version_id == expected_version_id)).first()
        current = _normalize_selection_controls(json.loads(current_row[0]))
        candidate = rollback_payload if rollback_payload is not None else merge_changes(current, changes)
        clean = validate_payload(candidate, compatible_models=compatible_models)
        changed_models = [clean[section] for section in ("models",)
                          if clean[section] != current[section]]
        if changed_models:
            if compatible_models is None:
                raise ValueError("model_catalog_must_be_refreshed")
            for key in MODEL_KEYS.values():
                if clean["models"][key] != current["models"][key] and clean["models"][key] not in compatible_models:
                    raise ValueError("model_not_verified_compatible")
        version_id, now = uuid.uuid4().hex, _now()
        conn.execute(insert(configuration_versions).values(version_id=version_id,
            previous_version_id=expected_version_id, created_at=now, actor_ref=actor_ref[:80],
            change_reason=reason.strip(), validation_status="VALID", activation_status="ACTIVE",
            restart_required=0, applied_at=now, payload_json=_canonical(clean),
            payload_sha256=payload_hash(clean)))
        result = conn.execute(update(configuration_state).where(and_(
            configuration_state.c.state_id == 1,
            configuration_state.c.active_version_id == expected_version_id,
            configuration_state.c.generation == state["generation"])).values(
                active_version_id=version_id, generation=state["generation"] + 1))
        if result.rowcount != 1:
            raise ConfigurationConflict("configuration_version_conflict")
        return {"version_id": version_id, "previous_version_id": expected_version_id,
                "generation": state["generation"] + 1, "activation_status": "ACTIVE",
                "restart_required": False, "applied_at": now, "payload": clean,
                "changes": diff_payload(current, clean)}


class ConfigurationConflict(RuntimeError):
    pass


def merge_changes(current: dict, changes: dict) -> dict:
    if not isinstance(changes, dict) or not changes:
        raise ValueError("configuration_changes_required")
    result = copy.deepcopy(current)
    for path, value in changes.items():
        if not isinstance(path, str) or path.startswith("security.") or path.startswith("features."):
            raise ValueError("configuration_parameter_protected")
        parts = path.split(".")
        if len(parts) == 3 and parts[:2] == ["policy", "custom_thresholds"]:
            allowed = {key for key in HARD_LIMITS if key.startswith("policy.custom_thresholds.")}
            if path not in allowed:
                raise ValueError("configuration_parameter_unknown")
            result["policy"]["custom_thresholds"][parts[2]] = value
            continue
        if len(parts) != 2 or parts[0] not in result or parts[1] not in result[parts[0]]:
            raise ValueError("configuration_parameter_unknown")
        result[parts[0]][parts[1]] = value
    return result


def diff_payload(old: dict, new: dict, prefix="") -> list[dict]:
    changes = []
    for key in sorted(set(old) | set(new)):
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(old.get(key), dict) and isinstance(new.get(key), dict):
            changes.extend(diff_payload(old[key], new[key], path))
        elif old.get(key) != new.get(key):
            changes.append({"parameter": path, "previous": old.get(key), "new": new.get(key)})
    return changes


def list_versions(engine, limit=50):
    with engine.connect() as conn:
        rows = conn.execute(select(configuration_versions).order_by(
            configuration_versions.c.created_at.desc()).limit(limit)).mappings()
        return [{key: row[key] for key in ("version_id", "previous_version_id", "created_at", "actor_ref",
            "change_reason", "validation_status", "activation_status", "restart_required", "applied_at",
            "payload_sha256")} | {"payload": _normalize_selection_controls(json.loads(row["payload_json"]))} for row in rows]


def get_version(engine, version_id: str):
    with engine.connect() as conn:
        row = conn.execute(select(configuration_versions).where(
            configuration_versions.c.version_id == version_id)).mappings().first()
    if not row: return None
    return {"version_id": row["version_id"], "payload": _normalize_selection_controls(json.loads(row["payload_json"])),
            "payload_sha256": row["payload_sha256"], "activation_status": row["activation_status"]}


def cache_metadata(engine, cache_key: str, payload: dict) -> None:
    raw = _canonical(payload)
    with engine.begin() as conn:
        exists = conn.execute(select(configuration_metadata_cache.c.cache_key).where(
            configuration_metadata_cache.c.cache_key == cache_key)).first()
        if exists:
            conn.execute(update(configuration_metadata_cache).where(
                configuration_metadata_cache.c.cache_key == cache_key).values(updated_at=_now(), payload_json=raw))
        else:
            conn.execute(insert(configuration_metadata_cache).values(cache_key=cache_key,
                updated_at=_now(), payload_json=raw))


def read_metadata(engine, cache_key: str):
    with engine.connect() as conn:
        row = conn.execute(select(configuration_metadata_cache).where(
            configuration_metadata_cache.c.cache_key == cache_key)).mappings().first()
    return ({"updated_at": row["updated_at"], "payload": json.loads(row["payload_json"])} if row else None)


def controls_catalog(payload: dict | None = None) -> list[dict]:
    defaults = environment_defaults()
    editable = [
        ("models.investigator", "Investigator model", "Shared model for Investigator Planner and Synthesizer; separation is not implemented by the adapter.", "models.investigator", "Model ID", "OpenRouter catalog compatibility required", "FRAUDGUARD_INVESTIGATOR_MODEL", "OpenRouterToolPlanner and async Investigator planner/synthesizer", "MODEL_ID"),
        ("models.resolution", "Resolution model", "Shared model for Resolution Planner and Synthesizer.", "models.resolution", "Model ID", "OpenRouter catalog compatibility required", "FRAUDGUARD_RESOLUTION_MODEL", "ResolutionPlanner and ResolutionSynthesizer", "MODEL_ID"),
        ("investigator.max_logical_calls", "Investigator logical call limit", "Maximum model planning/synthesis calls in one investigation turn.", "investigator.max_logical_calls", "Integer", "1–6 logical calls", "FRAUDGUARD_INVESTIGATOR_MAX_LOGICAL_CALLS", "Investigator QueryBudget", "RESOURCE_LIMIT"),
        ("investigator.max_http_requests", "Investigator HTTP request limit", "Maximum provider HTTP requests in one investigation turn; distinct from logical calls.", "investigator.max_http_requests", "Integer", "1–6 requests", "FRAUDGUARD_INVESTIGATOR_MAX_HTTP_REQUESTS", "Investigator HttpRequestBudget", "RESOURCE_LIMIT"),
        ("investigator.max_tool_calls", "Investigator MCP tool limit", "Maximum MCP tool calls in one investigation turn.", "investigator.max_tool_calls", "Integer", "1–12 tool calls", "FRAUDGUARD_INVESTIGATOR_MAX_TOOL_CALLS", "Investigator QueryBudget", "RESOURCE_LIMIT"),
        ("investigator.max_iterations", "Investigator iteration limit", "Maximum Planner loop iterations per investigation turn.", "investigator.max_iterations", "Integer", "1–15 iterations", "FRAUDGUARD_INVESTIGATOR_MAX_ITERATIONS", "Investigator QueryBudget", "RESOURCE_LIMIT"),
        ("investigator.max_output_tokens", "Investigator output tokens", "Maximum output tokens passed to Investigator model requests.", "investigator.max_output_tokens", "Integer", "128–8,000 tokens", "FRAUDGUARD_INVESTIGATOR_MAX_OUTPUT_TOKENS", "OpenRouterToolPlanner; request max_tokens", "RESOURCE_LIMIT"),
        ("investigator.max_input_bytes", "Investigator input context", "Maximum serialized UTF-8 request bytes; not a tokenizer token count.", "investigator.max_input_bytes", "Integer", "1,024–64,000 bytes", "FRAUDGUARD_INVESTIGATOR_MAX_INPUT_BYTES_UTF8", "Investigator request preflight and transport guard", "RESOURCE_LIMIT"),
        ("investigator.deadline_seconds", "Investigator deadline", "Maximum duration for the full Investigator turn.", "investigator.deadline_seconds", "Number", "10–180 seconds", "FRAUDGUARD_INVESTIGATOR_DEADLINE_SECONDS", "Investigator QueryBudget deadline", "RESOURCE_LIMIT"),
        ("investigator.max_cost_usd", "Investigator per-turn budget cap", "Maximum conservative cost reservation per Investigator turn.", "investigator.max_cost_usd", "Decimal", "USD 0.001–0.25", "FRAUDGUARD_INVESTIGATOR_MAX_COST_USD", "Investigator preflight and persistent session reservation", "BUDGET"),
        ("resolution.max_logical_calls", "Resolution logical call limit", "Maximum logical Planner and Synthesizer calls for one Resolution run.", "resolution.max_logical_calls", "Integer", "2–200 calls", "FRAUDGUARD_RESOLUTION_MAX_LOGICAL_CALLS", "ResolutionBudget", "RESOURCE_LIMIT"),
        ("resolution.max_http_requests", "Resolution HTTP request limit", "Maximum provider HTTP requests; each request consumes an HTTP slot independently of logical calls.", "resolution.max_http_requests", "Integer", "2–200 requests", "FRAUDGUARD_RESOLUTION_MAX_HTTP_REQUESTS", "ResolutionBudget and HttpRequestBudget", "RESOURCE_LIMIT"),
        ("resolution.max_tool_calls", "Resolution MCP tool limit", "Maximum provider/MCP tool calls for one run.", "resolution.max_tool_calls", "Integer", "1–300 calls", "FRAUDGUARD_RESOLUTION_MAX_TOOL_CALLS", "ResolutionBudget", "RESOURCE_LIMIT"),
        ("resolution.max_iterations", "Resolution iteration limit", "Maximum Planner iterations across the run.", "resolution.max_iterations", "Integer", "1–200 iterations", "FRAUDGUARD_RESOLUTION_MAX_ITERATIONS", "ResolutionBudget loop", "RESOURCE_LIMIT"),
        ("resolution.max_output_tokens", "Resolution output tokens", "Maximum output tokens per Planner or Synthesizer request.", "resolution.max_output_tokens", "Integer", "128–16,000 tokens", "FRAUDGUARD_RESOLUTION_MAX_OUTPUT_TOKENS", "ResolutionBudget and provider request", "RESOURCE_LIMIT"),
        ("resolution.max_input_bytes", "Resolution input context", "Maximum UTF-8 request bytes; not a tokenizer token count.", "resolution.max_input_bytes", "Integer", "1,024–131,072 bytes", "FRAUDGUARD_RESOLUTION_MAX_INPUT_BYTES_UTF8", "Resolution request preflight and transport guard", "RESOURCE_LIMIT"),
        ("resolution.deadline_seconds", "Resolution deadline", "Maximum total duration allowed for a Resolution run.", "resolution.deadline_seconds", "Number", "10–3,600 seconds", "FRAUDGUARD_RESOLUTION_DEADLINE_SECONDS", "ResolutionBudget", "RESOURCE_LIMIT"),
        ("resolution.max_cost_usd", "Resolution per-run budget cap", "Maximum conservative cost reservation for one Resolution run.", "resolution.max_cost_usd", "Decimal", "USD 0.001–1.00", "FRAUDGUARD_RESOLUTION_MAX_COST_USD", "ResolutionBudget reservations", "BUDGET"),
        ("resolution.max_mcp_context_bytes", "Resolution MCP context limit", "Maximum accumulated MCP observations in UTF-8 bytes.", "resolution.max_mcp_context_bytes", "Integer", "1,024–65,536 bytes", "FRAUDGUARD_RESOLUTION_MAX_MCP_CONTEXT_BYTES", "Resolution tool observation collection", "RESOURCE_LIMIT"),
        ("resolution.max_cases_per_batch", "Resolution batch size", "Maximum cases evaluated together by the Resolution Planner.", "resolution.max_cases_per_batch", "Integer", "1–12 cases", "FRAUDGUARD_RESOLUTION_MAX_CASES_PER_LLM_BATCH", "Resolution Planner batch selection", "RESOURCE_LIMIT"),
        ("resolution.generative_selection_mode", "Resolution generative selection mode", "ALL_ELIGIBLE selects the full policy-eligible population; LIMITED applies the independent maximum selected cases.", "resolution.generative_selection_mode", "Enum", "ALL_ELIGIBLE or LIMITED", "Versioned runtime configuration", "ResolutionAgent selection policy", "SELECTION"),
        ("resolution.max_selected_cases", "Resolution maximum selected cases", "Maximum policy-eligible cases selected when mode is LIMITED; batch size remains independent.", "resolution.max_selected_cases", "Integer", "1–200 cases", "Versioned runtime configuration", "ResolutionAgent selection cap", "RESOURCE_LIMIT"),
        ("prices.prompt_usd_per_million", "Input price ceiling", "Maximum accepted input price used for request cost reservations.", "prices.prompt_usd_per_million", "Decimal", f"USD 0.001–{config.OPENROUTER_MAX_PROMPT_PRICE:g} / million tokens", "FRAUDGUARD_OPENROUTER_MAX_PROMPT_PRICE", "Investigator/Resolution cost reservation and OpenRouter provider max_price", "BUDGET"),
        ("prices.completion_usd_per_million", "Output price ceiling", "Maximum accepted output price used for request cost reservations.", "prices.completion_usd_per_million", "Decimal", f"USD 0.001–{config.OPENROUTER_MAX_COMPLETION_PRICE:g} / million tokens", "FRAUDGUARD_OPENROUTER_MAX_COMPLETION_PRICE", "Investigator/Resolution cost reservation and OpenRouter provider max_price", "BUDGET"),
        ("policy.default_profile", "Default Resolution policy", "Policy profile used for new Resolution runs that do not specify a per-run profile.", "policy.default_profile", "Enum", "STRICT, BALANCED, FLEXIBLE, CUSTOM", "FRAUDGUARD_RESOLUTION_POLICY_PROFILE", "ResolutionAgent policy snapshot creation", "POLICY"),
        ("policy.custom_thresholds", "CUSTOM Resolution thresholds", "Editable numeric thresholds; hard evidence, contradiction, critical-rule and Shadow Mode gates remain mandatory.", "policy.custom_thresholds", "Object", "Per threshold schema and catalog bounds", "FRAUDGUARD_RESOLUTION_POLICY_PROFILE bootstrap", "build_policy_snapshot → immutable per-run policy snapshot", "POLICY"),
    ]
    result = []
    for name, display, description, path, data_type, allowed, env, consumer, classification in editable:
        value = payload
        for part in path.split("."): value = value[part]
        default = defaults
        for part in path.split("."): default = default[part]
        bounds = HARD_LIMITS.get(name)
        result.append({"parameter_name": name, "display_name": display, "functional_description": description,
            "component": path.split(".")[0], "data_type": data_type, "default_value": default,
            "current_value": value, "allowed_range": allowed,
            **({"minimum": float(bounds[0]) if isinstance(bounds[0], Decimal) else bounds[0],
                "maximum": float(bounds[1]) if isinstance(bounds[1], Decimal) else bounds[1]}
               if bounds else {}),
            "configuration_source": f"persisted configuration; initial value from {env}",
            "runtime_consumer": consumer, "mutable": True, "restart_required": False,
            "security_classification": classification, "validation_rules": "Server-side allowlist, type, range, relationship and compatibility validation.",
            "implementation_status": "IMPLEMENTED"})
    readonly = [
        ("investigator.session_budget_usd", "Investigator session budget", "Persistent session budget is enforced with row-locked reservations; only the per-turn cap is adjustable here.", "InvestigatorAuditStore session ledger", "BUDGET"),
        ("resolution.shadow_mode", "Resolution Shadow Mode", "Mandatory: Resolution cannot write operational case decisions or bypass human review.", "ResolutionAgent and start endpoint", "GUARDRAIL"),
        ("provider.privacy", "Provider privacy routing", "Mandatory provider parameters require data_collection=deny, ZDR and no provider fallback.", "Investigator/Resolution transport requests", "GUARDRAIL"),
        ("structured_outputs", "Structured response validation", "Required structured response schemas and validation remain enforced.", "Investigator renderer and Resolution contracts", "GUARDRAIL"),
        ("security.tool_scope", "MCP scope enforcement", "Server-side tool scope and argument validation remain mandatory.", "MCP server and Investigator planner", "GUARDRAIL"),
        ("security.admin_authorization", "Administrative authorization", "Configuration writes require the authenticated administrator role.", "FastAPI allow('administrador') dependencies", "GUARDRAIL"),
        ("features.investigator", "Investigator Copilot", "Feature state is currently process/environment controlled; this page does not simulate a live switch.", "FRAUDGUARD_INVESTIGATOR_ENABLED", "FEATURE_FLAG"),
        ("features.resolution", "Fraud Resolution", "Feature state is currently process/environment controlled; runs remain Shadow Mode.", "FRAUDGUARD_RESOLUTION_ENABLED", "FEATURE_FLAG"),
        ("features.generative_resolution", "Generative Resolution", "Enabled only when the global LLM mode permits calls and OpenRouter credentials are configured; generation remains explicit and administrator-authorized. This feature flag is process-controlled and is not editable at runtime in Configuration.", "FRAUDGUARD_LLM + OPENROUTER_API_KEY (FRAUDGUARD_RESOLUTION_LLM_ENABLED is deprecated)", "FEATURE_FLAG"),
        ("features.fraud_dna", "Fraud DNA evidence", "Feature state is currently controlled by existing environment settings.", "FRAUDGUARD_DNA_ENABLED", "FEATURE_FLAG"),
        ("features.network", "Network Intelligence", "Feature state is currently controlled by existing environment settings.", "FRAUDGUARD_NETWORK_ENABLED", "FEATURE_FLAG"),
        ("features.fraud_memory", "Fraud Memory retrieval", "Feature state and allowlist remain controlled by existing environment settings.", "FRAUDGUARD_RAG_ENABLED and RAG allowlist", "FEATURE_FLAG"),
        ("provider.secret", "OpenRouter API key", "Presence only; secret value is never returned or versioned.", "OPENROUTER_API_KEY environment secret", "SECRET")]
    for name, display, description, consumer, classification in readonly:
        result.append({"parameter_name": name, "display_name": display, "functional_description": description,
            "component": name.split(".")[0], "data_type": "Read-only status", "default_value": None,
            "current_value": "Protected" if classification == "GUARDRAIL" else None,
            "allowed_range": "Not editable", "configuration_source": "process environment or enforced code contract",
            "runtime_consumer": consumer, "mutable": False, "restart_required": True,
            "security_classification": classification, "validation_rules": "Not administratively editable.",
            "implementation_status": "READ_ONLY"})
    return result


def numeric_constraints_catalog() -> dict[str, dict[str, int | float]]:
    """Machine-readable bounds for every numeric value accepted by validate_payload."""
    return {path: {
        "minimum": float(bounds[0]) if isinstance(bounds[0], Decimal) else bounds[0],
        "maximum": float(bounds[1]) if isinstance(bounds[1], Decimal) else bounds[1],
    } for path, bounds in HARD_LIMITS.items()}
