"""Typed, scope-bound analytical context derived only from validated MCP evidence."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_ANALYTICAL_GROUPS = 8
MAX_GROUP_ALIASES = 200
MAX_ANALYTICAL_CONTEXT_BYTES = 256_000
_FILTER_KEYS = {"priority", "category", "human_review", "model_score_min", "model_score_max",
                "rule_score_min", "rule_score_max", "top_n", "top_percentile", "top_by"}
_METRICS = {"model_score", "rule_score", "rules", "category", "priority", "human_review",
            "transaction_count", "risk_group_profile", "score_distribution", "rule_frequency",
            "rule_cooccurrence", "resolution_recommendations"}


class AnalyticalGroup(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    group_id: str = Field(min_length=16, max_length=32, pattern=r"^[a-f0-9]+$")
    name: str = Field(min_length=1, max_length=80)
    definition: str = Field(min_length=1, max_length=240)
    case_aliases: list[str] = Field(min_length=1, max_length=MAX_GROUP_ALIASES)
    filters: dict[str, Any] = Field(default_factory=dict, max_length=10)
    parent_population_count: int = Field(ge=1, le=5000)
    parent_scope_ref: str = Field(min_length=32, max_length=64, pattern=r"^[a-f0-9]+$")
    metrics_discussed: list[str] = Field(default_factory=list, max_length=12)
    evidence_refs: list[str] = Field(min_length=1, max_length=20)
    source_investigation_id: str = Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")
    source_turn: int = Field(ge=1, le=12)
    provenance: Literal["validated_analytical_filter", "validated_case_selection"]

    @field_validator("case_aliases")
    @classmethod
    def aliases_are_unique(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)) or any(not re.fullmatch(r"CASE-\d{4}", item) for item in value):
            raise ValueError("analytical_group_aliases_invalid")
        return value

    @field_validator("filters")
    @classmethod
    def filters_are_allowlisted(cls, value: dict[str, Any]) -> dict[str, Any]:
        if set(value) - _FILTER_KEYS:
            raise ValueError("analytical_group_filter_invalid")
        from fraudguard.investigator_analytics import RiskGroupSelector
        try:
            return RiskGroupSelector.model_validate(value).model_dump(exclude_none=True)
        except (ValueError, TypeError):
            raise ValueError("analytical_group_filter_invalid") from None

    @field_validator("metrics_discussed")
    @classmethod
    def metrics_are_allowlisted(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)) or set(value) - _METRICS:
            raise ValueError("analytical_group_metrics_invalid")
        return value

    @model_validator(mode="after")
    def refs_are_safe(self):
        if len(self.evidence_refs) != len(set(self.evidence_refs)) or any(
                not re.fullmatch(r"[A-Z0-9-]{8,64}", ref) for ref in self.evidence_refs):
            raise ValueError("analytical_group_evidence_refs_invalid")
        return self


class AnalyticalContext(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: Literal[1] = 1
    turn_count: int = Field(default=0, ge=0, le=12)
    groups: list[AnalyticalGroup] = Field(default_factory=list, max_length=MAX_ANALYTICAL_GROUPS)
    active_group_id: str | None = Field(default=None, min_length=16, max_length=32)

    @model_validator(mode="after")
    def active_group_exists(self):
        if self.active_group_id and self.active_group_id not in {group.group_id for group in self.groups}:
            raise ValueError("analytical_context_active_group_missing")
        return self


def empty_context() -> dict[str, Any]:
    return AnalyticalContext().model_dump(mode="json")


def context_digest(value: dict[str, Any] | AnalyticalContext) -> str:
    context = value if isinstance(value, AnalyticalContext) else AnalyticalContext.model_validate(value)
    canonical = json.dumps(context.model_dump(mode="json"), ensure_ascii=False,
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def conversation_ref(conversation_id: str) -> str:
    """Keep only a keyed opaque reference to the client-visible UUID in persistence."""
    from fraudguard import config
    if not config.HASH_SALT:
        raise ValueError("conversation_signing_secret_unavailable")
    key = hmac.new(config.HASH_SALT.encode(), b"investigator-analytical-context-v1",
                  hashlib.sha256).digest()
    return hmac.new(key, conversation_id.encode(), hashlib.sha256).hexdigest()


_REFERENTIAL_PATTERNS = (
    re.compile(r"\b(?:estos|esos) casos\b", re.I),
    re.compile(r"\b(?:este|ese) grupo\b", re.I),
    re.compile(r"\b(?:los casos anteriores|los anteriores|casos previos)\b", re.I),
    re.compile(r"\b(?:los casos que acabamos de analizar|casos recién analizados)\b", re.I),
    re.compile(r"\b(?:realiza|haz|contin[uú]a|repite|ejecuta) (?:el )?an[aá]lisis que (?:sugeriste|recomendaste)\b", re.I),
    re.compile(r"\b(?:those cases|these cases|that group|the previous cases|the cases we just analyzed)\b", re.I),
    re.compile(r"\b(?:do|run|perform) the analysis you suggested\b", re.I),
)


def is_referential_request(question: str) -> bool:
    return any(pattern.search(question) for pattern in _REFERENTIAL_PATTERNS)


def resolve_referent(question: str, state: dict[str, Any], *, scope_ref: str,
                     authorized_aliases: set[str], previous_turn: int) -> dict[str, Any]:
    """Resolve only to an exactly one recent persisted group; never widen to parent scope."""
    if not is_referential_request(question):
        return {"status": "none", "group": None}
    context = AnalyticalContext.model_validate(state)
    candidates = [group for group in context.groups
        if group.parent_scope_ref == scope_ref
        and set(group.case_aliases) <= authorized_aliases
        and len(group.case_aliases) <= MAX_GROUP_ALIASES]
    recent = [group for group in candidates if group.source_turn == previous_turn]
    if len(recent) == 1:
        selected = recent[0]
        return {"status": "resolved", "group": selected.model_dump(mode="json")}
    if len(recent) > 1:
        return {"status": "ambiguous", "group": None}
    if len(candidates) == 1:
        return {"status": "resolved", "group": candidates[0].model_dump(mode="json")}
    return {"status": "ambiguous", "group": None}


def derive_analytical_groups(*, result: dict[str, Any], rendered_findings: list[dict[str, Any]],
                             context: dict[str, Any], parent_scope_ref: str,
                             source_turn: int) -> list[dict[str, Any]]:
    """Derive group membership from signed analytics results and persisted server records."""
    from fraudguard.investigator_analytics import RiskGroupSelector, select_group, verify_analytical_result

    records = context.get("case_records", [])
    reference_group = context.get("analytical_reference_group")
    if isinstance(reference_group, dict):
        reference_aliases = set(reference_group.get("case_aliases", []))
        records = [row for row in records if isinstance(row, dict)
                   and row.get("case_ref") in reference_aliases]
    if not isinstance(records, list) or not records:
        return []
    allowed_aliases = {row.get("case_ref") for row in records if isinstance(row, dict)}
    rendered_refs = {row.get("evidence_ref") for row in rendered_findings if isinstance(row, dict)}
    catalog = context.get("evidence_catalog", {})
    if not isinstance(catalog, dict):
        catalog = {}
    namespace = context.get("evidence_namespace", "")
    topics = set(result.get("topics", []))
    topic_metrics = {
        "SCORE_DISTRIBUTION": {"model_score", "rule_score"}, "CASE_COMPARISON": {"model_score", "rule_score", "rules", "category"},
        "CASE_EVIDENCE": {"model_score", "rule_score", "rules"}, "RULE_FREQUENCY": {"rules"},
        "RISK_GROUP_PROFILE": {"model_score", "rule_score", "rules", "category", "priority", "human_review", "transaction_count"},
        "RISK_GROUP_COMPARISON": {"model_score", "rule_score", "rules", "category", "priority", "human_review"},
        "RULE_COOCCURRENCE": {"rule_cooccurrence", "rules"}, "HITL_LOAD": {"human_review"},
    }
    discussed = sorted(set().union(*(topic_metrics.get(topic, set()) for topic in topics)))
    groups: list[dict[str, Any]] = []
    seen: set[str] = set()
    for tool in result.get("consulted_tools", []):
        if not isinstance(tool, dict) or not isinstance(tool.get("result"), dict):
            continue
        tool_name, data = tool.get("tool"), tool["result"]
        if tool_name not in {"get_risk_group_profile", "get_score_distribution", "get_common_rule_patterns",
                        "get_rule_cooccurrence"} or not verify_analytical_result(tool_name, data, namespace):
            continue
        evidence_ref = data.get("evidence_ref")
        if evidence_ref not in rendered_refs:
            continue
        selection = data.get("selection")
        selector = selection.get("selector") if isinstance(selection, dict) else None
        if not isinstance(selector, dict):
            continue
        try:
            spec = RiskGroupSelector.model_validate(selector)
            rows, _ = select_group(records, spec)
        except (ValueError, TypeError):
            continue
        aliases = [row.get("case_ref") for row in rows if isinstance(row, dict)]
        if (not aliases or len(aliases) > MAX_GROUP_ALIASES or len(aliases) != data.get("group_count")
                or len(set(aliases)) != len(aliases) or not set(aliases) <= allowed_aliases):
            continue
        group_id = hashlib.sha256((parent_scope_ref + "|" + evidence_ref).encode()).hexdigest()[:24]
        if group_id in seen:
            continue
        seen.add(group_id)
        category = selector.get("category")
        priority = selector.get("priority")
        name = (str(category[0]) if isinstance(category, list) and len(category) == 1 else
                str(priority[0]) if isinstance(priority, list) and len(priority) == 1 else
                f"Grupo analítico ({len(aliases)} casos)")
        default_metric = {"get_risk_group_profile": "risk_group_profile",
            "get_score_distribution": "score_distribution", "get_common_rule_patterns": "rule_frequency",
            "get_rule_cooccurrence": "rule_cooccurrence"}.get(tool_name, "risk_group_profile")
        groups.append(AnalyticalGroup(group_id=group_id, name=name,
            definition="Subgrupo calculado con filtros allowlisted sobre registros persistidos.",
            case_aliases=aliases, filters=selector, parent_population_count=len(records),
            parent_scope_ref=parent_scope_ref, metrics_discussed=discussed or [default_metric],
            evidence_refs=[evidence_ref], source_investigation_id=result["investigation_id"],
            source_turn=source_turn, provenance="validated_analytical_filter").model_dump(mode="json"))
    # Exact aliases returned by the validated case-summary/comparison tools are also
    # useful context even when the subset did not originate from a filter.
    for item in result.get("consulted_tools", []):
        if not isinstance(item, dict) or item.get("tool") not in {
                "get_selected_case_summaries", "compare_selected_cases"}:
            continue
        data = item.get("result")
        if not isinstance(data, dict) or data.get("status") != "AVAILABLE":
            continue
        cases = data.get("cases")
        if not isinstance(cases, list) or not cases:
            continue
        aliases = [row.get("case_ref") for row in cases if isinstance(row, dict)]
        refs = [row.get("evidence_ref") for row in cases if isinstance(row, dict)]
        if (not aliases or len(aliases) > MAX_GROUP_ALIASES or len(aliases) != len(cases)
                or len(set(aliases)) != len(aliases) or not set(aliases) <= allowed_aliases
                or not set(refs) <= rendered_refs or not refs
                or refs != data.get("evidence_refs")):
            continue
        group_id = hashlib.sha256((parent_scope_ref + "|" + "|".join(sorted(aliases))).encode()).hexdigest()[:24]
        groups.append(AnalyticalGroup(group_id=group_id,
            name=(f"Selección analizada ({len(aliases)} casos)"),
            definition="Alias devueltos por una consulta MCP de casos validada.",
            case_aliases=aliases, filters={}, parent_population_count=len(records),
            parent_scope_ref=parent_scope_ref, metrics_discussed=discussed or ["model_score", "rules"],
            evidence_refs=refs[:20], source_investigation_id=result["investigation_id"],
            source_turn=source_turn, provenance="validated_case_selection").model_dump(mode="json"))
    # Priority candidates are also a validated, bounded case group. Bind the
    # conversational referent only when the MCP result exactly matches the
    # server-side evidence catalog and remains inside the authorized run scope.
    for item in result.get("consulted_tools", []):
        if not isinstance(item, dict) or item.get("tool") != "get_execution_priority_candidates":
            continue
        data = item.get("result")
        if not isinstance(data, dict) or data.get("status") != "AVAILABLE":
            continue
        refs = data.get("evidence_refs")
        ref = refs[0] if isinstance(refs, list) and len(refs) == 1 else None
        entry = catalog.get(ref, {}) if isinstance(ref, str) else {}
        try:
            catalog_candidates = json.loads(entry.get("candidates_json", "[]"))
        except (TypeError, json.JSONDecodeError):
            continue
        candidates = data.get("candidates")
        aliases = [row.get("case_ref") for row in candidates if isinstance(row, dict)] \
            if isinstance(candidates, list) else []
        if (not ref or ref not in rendered_refs or entry.get("source") != "case"
                or candidates != catalog_candidates or not candidates
                or len(candidates) != data.get("count") or len(candidates) > MAX_GROUP_ALIASES
                or len(aliases) != len(candidates) or len(set(aliases)) != len(aliases)
                or not set(aliases) <= allowed_aliases):
            continue
        group_id = hashlib.sha256((parent_scope_ref + "|" + ref).encode()).hexdigest()[:24]
        groups.append(AnalyticalGroup(group_id=group_id,
            name=f"Candidatos priorizados ({len(aliases)} casos)",
            definition="Casos ordenados por prioridad y score persistidos en la ejecución.",
            case_aliases=aliases, filters={}, parent_population_count=len(records),
            parent_scope_ref=parent_scope_ref,
            evidence_refs=[ref], metrics_discussed=discussed or ["priority", "model_score"],
            source_investigation_id=result["investigation_id"], source_turn=source_turn,
            provenance="validated_case_selection").model_dump(mode="json"))
    # Prefer the filter-backed record when both tools describe the same membership.
    deduplicated: dict[tuple[str, ...], dict[str, Any]] = {}
    for group in groups:
        key = tuple(sorted(group["case_aliases"]))
        existing = deduplicated.get(key)
        if existing is None:
            deduplicated[key] = group
        else:
            preferred = (group if existing["provenance"] != "validated_analytical_filter"
                         and group["provenance"] == "validated_analytical_filter" else existing)
            preferred = {**preferred,
                "evidence_refs": list(dict.fromkeys([*existing["evidence_refs"], *group["evidence_refs"]]))[:20],
                "metrics_discussed": sorted(set(existing["metrics_discussed"]) | set(group["metrics_discussed"]))[:12]}
            deduplicated[key] = preferred
    groups = list(deduplicated.values())
    if len(groups) > MAX_ANALYTICAL_GROUPS:
        groups = groups[-MAX_ANALYTICAL_GROUPS:]
    return groups


def compact_evidence_for_synthesis(evidence: list[dict[str, Any]], *, max_items: int = 12) -> list[dict[str, Any]]:
    """Prefer verified aggregate evidence and keep member refs without repeating raw case facts."""
    aggregate = [item for item in evidence if item.get("source") == "investigator_analytics"]
    if not aggregate:
        return evidence[:max_items]
    aggregate_refs = {item.get("evidence_ref") for item in aggregate}
    members = [item for item in evidence if item.get("evidence_ref") not in aggregate_refs]
    compact_members = [{"evidence_ref": item.get("evidence_ref"),
                        "case_ref": item.get("case_ref"), "source": item.get("source")}
                       for item in members[:MAX_GROUP_ALIASES]]
    return [*aggregate[:max_items], *compact_members[:max(0, max_items-len(aggregate))]]
