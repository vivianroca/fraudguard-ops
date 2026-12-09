"""Read-only analytics over immutable Fraud Resolution runs and recommendations."""
from __future__ import annotations

from collections import Counter
from itertools import combinations
from math import isfinite, sqrt
from typing import Any

from fraudguard.resolution_store import (action_counts, get_run, list_recommendations,
    resolution_execution_events)
from sqlalchemy import select

MAX_PAGE = 100
MAX_CASES_COMPARE = 200


def _rows(engine, resolution_run_id: str, *, limit: int = 10000) -> list[dict[str, Any]]:
    rows, _ = list_recommendations(engine, resolution_run_id, action=None,
                                   limit=min(max(limit, 1), 10000), offset=0)
    return [item.model_dump(mode="json") for item in rows]


def _stats(values: list[float | int | None]) -> dict[str, Any]:
    xs = sorted(float(x) for x in values if isinstance(x, (int, float)) and isfinite(float(x)))
    if not xs:
        return {"available": 0, "missing": len(values), "minimum": None, "maximum": None,
                "mean": None, "median": None, "q1": None, "q3": None, "iqr": None,
                "sample_stddev": None}
    def q(p: float) -> float:
        pos = (len(xs) - 1) * p
        lo, hi = int(pos), min(int(pos) + 1, len(xs) - 1)
        return xs[lo] + (xs[hi] - xs[lo]) * (pos - lo)
    mean = sum(xs) / len(xs)
    q1, med, q3 = q(.25), q(.5), q(.75)
    return {"available": len(xs), "missing": len(values)-len(xs), "minimum": xs[0],
            "maximum": xs[-1], "mean": mean, "median": med, "q1": q1, "q3": q3,
            "iqr": q3-q1, "sample_stddev": sqrt(sum((x-mean)**2 for x in xs)/(len(xs)-1))
            if len(xs) > 1 else None,
            "histogram": ([{"lower": xs[0], "upper": xs[0], "count": len(xs)}] if xs[0] == xs[-1]
                else [{"lower": xs[0] + (xs[-1]-xs[0])*i/10,
                       "upper": xs[0] + (xs[-1]-xs[0])*(i+1)/10,
                       "count": sum(xs[0] + (xs[-1]-xs[0])*i/10 <= v <
                                   xs[0] + (xs[-1]-xs[0])*(i+1)/10 for v in xs)
                                   + (sum(v == xs[-1] for v in xs) if i == 9 else 0)}
                      for i in range(10)])}


def _validated_run(engine, resolution_run_id: str):
    run = get_run(engine, resolution_run_id)
    if run is None:
        raise KeyError("resolution_run_not_found")
    return run


def _signal_code(value: Any) -> str:
    if isinstance(value, str): return value
    if isinstance(value, dict) and isinstance(value.get("code"), str): return value["code"]
    return "residual_risk_signal"


def _generative_scope(engine, resolution_run_id: str, rows: list[dict[str, Any]]):
    """Read exact per-case eligibility/selection metadata; legacy runs stay unknown."""
    try:
        with engine.connect() as conn:
            events = conn.execute(select(resolution_execution_events.c.payload_json).where(
                resolution_execution_events.c.resolution_run_id == resolution_run_id,
                resolution_execution_events.c.event_name == "planner_cases_selected")).scalars().all()
    except Exception:
        return set(), set(), False
    import json
    aliases = {row.get("case_ref") for row in rows}
    eligible, selected, known = set(), set(), False
    for raw in events:
        try: event = json.loads(raw)
        except (TypeError, ValueError): continue
        eligible_refs, selected_refs = event.get("eligible_case_refs"), event.get("selected_case_refs")
        if isinstance(eligible_refs, list) and isinstance(selected_refs, list):
            known = True
            eligible.update(ref for ref in eligible_refs if ref in aliases)
            selected.update(ref for ref in selected_refs if ref in aliases)
    return eligible, selected, known


def summary(engine, resolution_run_id: str) -> dict[str, Any]:
    run = _validated_run(engine, resolution_run_id)
    rows = _rows(engine, resolution_run_id)
    origins = Counter(r.get("recommendation_origin", "DETERMINISTIC_ONLY") for r in rows)
    validation = Counter(r.get("proposal_validation_status", "NOT_PROPOSED") for r in rows)
    gen_selected = sum(r.get("recommendation_origin") in {
        "GENERATIVE_ENRICHED", "GENERATIVE_ACTION_CHANGED", "GENERATIVE_REJECTED",
        "GENERATIVE_UNAVAILABLE"} for r in rows)
    return {"resolution_run_id": run.resolution_run_id, "operational_run_id": run.operational_run_id,
        "status": run.status, "shadow_mode": True, "total_cases": run.eligible_cases,
        "processed_cases": run.processed_cases, "actions": action_counts(engine, resolution_run_id),
        "deterministic_coverage": sum(r.get("deterministic_action") is not None for r in rows),
        "deterministic_only_cases": origins.get("DETERMINISTIC_ONLY", 0),
        "generative_coverage": gen_selected, "proposal_validation": dict(validation),
        "recommendation_origins": dict(origins), "policy_version": run.policy_version,
        "policy_profile": (run.policy_snapshot.profile if run.policy_snapshot else None),
        "errors": run.error_count, "limitations": ["Recomendaciones experimentales; requieren decisión humana.",
        "Cobertura generativa describe casos con etapa generativa, no calidad ni exactitud."]}


def candidates(engine, resolution_run_id: str, *, limit: int = 50, offset: int = 0,
               action: str | None = None, priority: str | None = None,
               category: str | None = None, score_min: float | None = None,
               score_max: float | None = None, score_type: str = "model_score", origin: str | None = None,
               origins: list[str] | None = None, generative_status: str | None = None,
               validation_status: str | None = None, order_by: str = "case_ref",
               descending: bool = False, rule_id: str | None = None,
               evidence_source: str | None = None, evidence_state: str | None = None,
               case_refs: list[str] | None = None, search: str | None = None,
               human_review_status: str | None = None) -> dict[str, Any]:
    _validated_run(engine, resolution_run_id)
    if (not 1 <= limit <= MAX_PAGE or offset < 0
            or (score_min is not None and score_max is not None and score_min > score_max)
            or score_type not in {"model_score", "rule_score"}):
        raise ValueError("resolution_filter_invalid")
    rows = _rows(engine, resolution_run_id)
    eligible_refs, selected_refs, selection_known = _generative_scope(engine, resolution_run_id, rows)
    from fraudguard.human_review_store import review_statuses
    status_by_case = review_statuses(engine, resolution_run_id)
    if human_review_status is not None and human_review_status not in {
            "PENDING_REVIEW", "ACCEPTED", "MODIFIED", "REJECTED"}:
        raise ValueError("resolution_human_review_status_invalid")
    def score(row):
        for item in [*row.get("favorable_evidence", []), *row.get("contradictory_evidence", [])]:
            if item.get("source") == "risk_model":
                value = item.get("metrics", {}).get(score_type)
                if isinstance(value, (int, float)): return float(value)
        return None
    allowed_sources = {"operational_case", "operational_rules", "risk_model", "fraud_dna",
                       "fraud_network", "fraud_memory", "human_review", "data_availability",
                       "independent_case_mitigation"}
    if evidence_source is not None and evidence_source not in allowed_sources:
        raise ValueError("resolution_evidence_source_invalid")
    if evidence_state is not None and evidence_state not in {"AVAILABLE", "UNAVAILABLE", "NOT_EVALUABLE"}:
        raise ValueError("resolution_evidence_state_invalid")
    if rule_id is not None and not __import__("re").fullmatch(r"R\d{2}", rule_id):
        raise ValueError("resolution_rule_filter_invalid")
    if case_refs is not None and (len(case_refs) > MAX_CASES_COMPARE or len(set(case_refs)) != len(case_refs)
            or any(not __import__("re").fullmatch(r"CASE-\d{4}", ref) for ref in case_refs)):
        raise ValueError("resolution_case_filter_invalid")
    query = (search or "").strip().casefold()
    if len(query) > 80:
        raise ValueError("resolution_search_invalid")
    allowed_origins = {"DETERMINISTIC_ONLY", "GENERATIVE_ENRICHED", "GENERATIVE_ACTION_CHANGED",
                       "GENERATIVE_REJECTED", "GENERATIVE_UNAVAILABLE"}
    if origins and (len(origins) > len(allowed_origins) or set(origins) - allowed_origins):
        raise ValueError("resolution_origin_invalid")
    allowed_gen_status = {"UNKNOWN", "ELIGIBLE", "NOT_ELIGIBLE", "SELECTED", "ACCEPTED", "REJECTED",
        "UNAVAILABLE", "NOT_SELECTED", "SELECTED_NOT_PROCESSED", "ACTION_CHANGED", "NEW_EVIDENCE_REFS"}
    if generative_status and generative_status not in allowed_gen_status:
        raise ValueError("resolution_generative_status_invalid")

    def generative_case_status(row):
        ref, validation = row.get("case_ref"), row.get("proposal_validation_status")
        # A persisted validated proposal is direct evidence of a completed generative
        # selection, even for historical runs that lack the case-ref selection event.
        if validation in {"ACCEPTED", "REJECTED", "UNAVAILABLE"}:
            return validation
        if not selection_known: return "UNKNOWN"
        if ref not in eligible_refs: return "NOT_ELIGIBLE"
        if ref not in selected_refs: return "NOT_SELECTED"
        if validation == "ACCEPTED": return "ACCEPTED"
        if validation == "REJECTED": return "REJECTED"
        if validation == "UNAVAILABLE": return "UNAVAILABLE"
        if validation == "NOT_PROPOSED": return "SELECTED_NOT_PROCESSED"
        return "SELECTED"

    def matches_generative_status(row):
        status = generative_case_status(row)
        if not generative_status: return True
        if generative_status == "ELIGIBLE": return status in {"SELECTED", "ACCEPTED", "REJECTED", "UNAVAILABLE", "SELECTED_NOT_PROCESSED", "NOT_SELECTED"}
        if generative_status == "SELECTED": return status in {"SELECTED", "ACCEPTED", "REJECTED", "UNAVAILABLE", "SELECTED_NOT_PROCESSED"}
        if generative_status == "ACTION_CHANGED": return row.get("recommendation_origin") == "GENERATIVE_ACTION_CHANGED"
        if generative_status == "NEW_EVIDENCE_REFS": return bool(row.get("generative_evidence_refs"))
        return status == generative_status

    filtered = [r for r in rows if
        (action is None or r.get("action") == action) and
        (category is None or r.get("operational_category") == category) and
        (origin is None or r.get("recommendation_origin") == origin) and
        (not origins or r.get("recommendation_origin") in origins) and
        matches_generative_status(r) and
        (validation_status is None or r.get("proposal_validation_status") == validation_status) and
        (human_review_status is None or status_by_case.get(r.get("case_ref"), {}).get(
            "review_status", "PENDING_REVIEW") == human_review_status) and
        (priority is None or any(x.get("metrics", {}).get("priority") == priority for x in
            [*r.get("favorable_evidence", []), *r.get("contradictory_evidence", [])])) and
        (score_min is None or (score(r) is not None and score(r) >= score_min)) and
        (score_max is None or (score(r) is not None and score(r) <= score_max)) and
        (case_refs is None or r.get("case_ref") in set(case_refs)) and
        (not query or query in str(r.get("case_ref", "")).casefold()) and
        (rule_id is None or any(rule_id in item.get("metrics", {}).get("rule_ids", [])
            or item.get("metrics", {}).get("rule_id") == rule_id for item in
            [*r.get("favorable_evidence", []), *r.get("contradictory_evidence", [])])) and
        (evidence_source is None or evidence_source in set(r.get("available_sources", []))
            | {item.get("source") for item in [*r.get("favorable_evidence", []),
                *r.get("contradictory_evidence", [])]}) and
        (evidence_state is None or (evidence_source is not None and (
            evidence_source in r.get("available_sources", []) if evidence_state == "AVAILABLE" else
            evidence_source in r.get("unavailable_sources", []) if evidence_state == "UNAVAILABLE" else
            evidence_source not in set(r.get("available_sources", [])) | set(r.get("unavailable_sources", [])))))]
    if origin is not None and origin not in {"DETERMINISTIC_ONLY", "GENERATIVE_ENRICHED",
            "GENERATIVE_ACTION_CHANGED", "GENERATIVE_REJECTED", "GENERATIVE_UNAVAILABLE"}:
        raise ValueError("resolution_origin_invalid")
    if validation_status is not None and validation_status not in {"NOT_PROPOSED", "ACCEPTED", "REJECTED", "UNAVAILABLE"}:
        raise ValueError("resolution_validation_status_invalid")
    if priority is not None and priority not in {"Alta", "Media", "Baja"}:
        raise ValueError("resolution_priority_invalid")
    allowed_order = {"case_ref", "action", "created_at", "recommendation_origin",
                     "priority", "category", "model_score", "rule_score", "proposal_validation_status"}
    if order_by not in allowed_order: raise ValueError("resolution_order_invalid")
    def sort_value(row):
        if order_by in {"model_score", "rule_score", "priority", "category"}:
            if order_by in {"priority", "category"}:
                key = "priority" if order_by == "priority" else "category"
                return next((ev.get("metrics", {}).get(key) for ev in
                    [*row.get("favorable_evidence", []), *row.get("contradictory_evidence", [])]
                    if ev.get("metrics", {}).get(key) is not None), None)
            return next((ev.get("metrics", {}).get(order_by)
                for ev in [*row.get("favorable_evidence", []), *row.get("contradictory_evidence", [])]
                if isinstance(ev.get("metrics", {}).get(order_by), (int, float))), None)
        return row.get(order_by)
    filtered.sort(key=lambda r: (sort_value(r) is None, sort_value(r)), reverse=descending)
    def list_view(row):
        evidence = [*row.get("favorable_evidence", []), *row.get("contradictory_evidence", [])]
        metrics = {key: value for item in evidence for key, value in item.get("metrics", {}).items()}
        residual = row.get("residual_risk_signals", [])
        residual_codes = [str(item.get("code", item.get("text", "risk_signal")))[:40]
                          if isinstance(item, dict) else str(item)[:40] for item in residual[:4]]
        return {"case_ref": row.get("case_ref"), "operational_category": row.get("operational_category"),
            "priority": metrics.get("priority"), "model_score": score(row),
            "rule_score": next((item.get("metrics", {}).get("rule_score") for item in evidence
                                if isinstance(item.get("metrics", {}).get("rule_score"), (int, float))), None),
            "rule_ids": sorted({str(rule) for item in evidence for rule in
                (item.get("metrics", {}).get("rule_ids", []) or []) if isinstance(rule, str)} |
                {str(item.get("metrics", {}).get("rule_id")) for item in evidence
                 if item.get("metrics", {}).get("rule_id")}),
            "deterministic_action": row.get("deterministic_action"),
            "generative_proposed_action": row.get("generative_proposed_action"),
            "action": row.get("action"), "recommendation_origin": row.get("recommendation_origin"),
            "proposal_validation_status": row.get("proposal_validation_status"),
            "generative_status": generative_case_status(row),
            "residual_risk_codes": residual_codes,
            "human_review_still_required": bool(row.get("human_review_still_required")),
            "human_review_status": status_by_case.get(row.get("case_ref"), {}).get(
                "review_status", "PENDING_REVIEW"),
            "human_review": status_by_case.get(row.get("case_ref"))}
    return {"items": [list_view(row) for row in filtered[offset:offset+limit]], "total": len(filtered), "limit": limit,
            "offset": offset, "filters": {"action": action, "priority": priority,
            "category": category, "score_type": score_type, "score_min": score_min, "score_max": score_max,
            "origin": origin, "origins": origins, "generative_status": generative_status,
            "validation_status": validation_status, "rule_id": rule_id,
            "evidence_source": evidence_source, "evidence_state": evidence_state,
            "case_refs": case_refs, "search": search,
            "human_review_status": human_review_status}}


def human_review_summary(engine, resolution_run_id: str) -> dict[str, Any]:
    _validated_run(engine, resolution_run_id)
    _, total = list_recommendations(engine, resolution_run_id, action=None, limit=1, offset=0)
    from fraudguard.human_review_store import review_summary
    return review_summary(engine, resolution_run_id, total_recommendations=total)


def review_preview(engine, resolution_run_id: str, case_refs: list[str], *,
                   compact: bool = False) -> dict[str, Any]:
    run = _validated_run(engine, resolution_run_id)
    if (not 1 <= len(case_refs) <= 50 or len(case_refs) != len(set(case_refs)) or any(
            not __import__("re").fullmatch(r"CASE-\d{4}", ref) for ref in case_refs)):
        raise ValueError("resolution_review_preview_scope_invalid")
    from fraudguard.resolution_store import get_recommendations_by_case_refs
    rows = get_recommendations_by_case_refs(engine, resolution_run_id, case_refs)
    if any(ref not in rows for ref in case_refs):
        raise PermissionError("resolution_review_preview_out_of_scope")
    from fraudguard.human_review_store import review_statuses
    existing = review_statuses(engine, resolution_run_id)
    items = []
    for ref in case_refs:
        row = rows[ref].model_dump(mode="json")
        previous = existing.get(ref)
        status = previous.get("review_status", "PENDING_REVIEW") if previous else "PENDING_REVIEW"
        if compact:
            statement = row.get("rationale")
            brief = statement.get("text") if isinstance(statement, dict) else row.get("abstention_reason")
            brief = " ".join(str(brief or "No short rationale recorded.").split())[:160]
            items.append({
                "case_ref": ref,
                "recommendation_id": row["recommendation_id"],
                "operational_category": row["operational_category"],
                "original_action": row["action"],
                "human_review_status": status,
                "eligible": previous is None,
                "eligibility_reason": "eligible" if previous is None else "already_reviewed",
                "summary": brief,
                "review_id": previous.get("review_id") if previous else None,
            })
        else:
            items.append({
                "case_ref": ref,
                "recommendation_id": row["recommendation_id"],
                "operational_category": row["operational_category"],
                "original_action": row["action"],
                "rationale": row.get("rationale"),
                "favorable_evidence": row.get("favorable_evidence", []),
                "contradictory_evidence": row.get("contradictory_evidence", []),
                "facts": row.get("facts", []),
                "inferences": row.get("inferences", []),
                "human_review": previous,
                "human_review_status": status,
                "eligible": previous is None,
                "eligibility_reason": "eligible" if previous is None else "already_reviewed",
            })
    return {"resolution_run_id": resolution_run_id, "operational_run_id": run.operational_run_id,
            "items": items, "total": len(items), "compact": compact}


def explain(engine, resolution_run_id: str, case_ref: str) -> dict[str, Any] | None:
    _validated_run(engine, resolution_run_id)
    found = next((r for r in _rows(engine, resolution_run_id) if r.get("case_ref") == case_ref), None)
    if not found: return None
    return {key: found.get(key) for key in (
        "resolution_run_id", "operational_run_id", "case_ref", "operational_category", "action",
        "deterministic_action", "deterministic_rationale", "generative_proposed_action",
        "generative_rationale", "generative_evidence_refs", "proposal_validation_status",
        "proposal_rejection_reasons", "recommendation_origin", "rationale", "facts", "inferences",
        "favorable_evidence", "contradictory_evidence", "residual_risk_signals",
        "information_limitations", "available_sources", "unavailable_sources",
        "abstention_reason", "human_review_still_required", "policy_version", "trace_id")}


def _rows_in_case_scope(engine, resolution_run_id: str, case_refs: list[str] | None):
    _validated_run(engine, resolution_run_id)
    rows = _rows(engine, resolution_run_id)
    if case_refs is None:
        return rows
    if len(case_refs) > 10000 or len(set(case_refs)) != len(case_refs) or any(
            not __import__("re").fullmatch(r"CASE-\d{4}", ref) for ref in case_refs):
        raise ValueError("resolution_case_scope_invalid")
    by_case = {row.get("case_ref"): row for row in rows}
    if any(ref not in by_case for ref in case_refs):
        raise PermissionError("resolution_case_out_of_scope")
    return [by_case[ref] for ref in case_refs]


def filtered_case_refs(engine, resolution_run_id: str, **filters) -> list[str]:
    """Resolve structured candidate filters against the complete authorized run."""
    first = candidates(engine, resolution_run_id, limit=100, offset=0, **filters)
    if first["total"] > 10000:
        raise ValueError("resolution_filtered_population_limit_exceeded")
    refs = [item["case_ref"] for item in first["items"]]
    for offset in range(100, first["total"], 100):
        page = candidates(engine, resolution_run_id, limit=100, offset=offset, **filters)
        refs.extend(item["case_ref"] for item in page["items"])
    if len(refs) != first["total"]:
        raise RuntimeError("resolution_filtered_population_incomplete")
    return refs


def blockers(engine, resolution_run_id: str, case_refs: list[str] | None = None) -> dict[str, Any]:
    rows = _rows_in_case_scope(engine, resolution_run_id, case_refs)
    rejection: Counter[str] = Counter()
    limitations: Counter[str] = Counter()
    residual: Counter[str] = Counter()
    rule_frequency: Counter[str] = Counter()
    by_action: Counter[str] = Counter()
    for r in rows:
        rejection.update(r.get("proposal_rejection_reasons", []))
        limitations.update(r.get("information_limitations", []))
        residual.update(_signal_code(value) for value in r.get("residual_risk_signals", []))
        for e in [*r.get("favorable_evidence", []), *r.get("contradictory_evidence", [])]:
            if e.get("source") == "operational_rules":
                code = e.get("metrics", {}).get("rule_id")
                if code: rule_frequency[code] += 1
        by_action[r.get("action", "unknown")] += 1
    return {"resolution_run_id": resolution_run_id, "recommendation_count": len(rows),
        "population_scope": "FILTERED_POPULATION" if case_refs is not None else "FULL_POPULATION",
        "population_cases": len(rows),
        "proposal_rejection_frequencies": dict(rejection),
        "information_limitation_frequencies": dict(limitations),
        "residual_risk_frequencies": dict(residual), "rule_evidence_frequency": dict(rule_frequency),
        "actions": dict(by_action),
        "interpretation": "Los rechazos, faltantes y señales desfavorables son categorías separadas; una fuente ausente no prueba riesgo."}


def distribution(engine, resolution_run_id: str, case_refs: list[str] | None = None) -> dict[str, Any]:
    rows = _rows_in_case_scope(engine, resolution_run_id, case_refs)
    actions = Counter(r.get("action", "unknown") for r in rows)
    origins = Counter(r.get("recommendation_origin") or "UNKNOWN" for r in rows)
    generative_origins = {"GENERATIVE_ENRICHED", "GENERATIVE_ACTION_CHANGED",
                          "GENERATIVE_REJECTED", "GENERATIVE_UNAVAILABLE"}
    scores: dict[str, list] = {a: [] for a in {r.get("action", "unknown") for r in rows}}
    rule_scores: dict[str, list] = {a: [] for a in scores}
    rules: Counter[str] = Counter()
    rule_pairs: Counter[str] = Counter()
    source_coverage: Counter[str] = Counter()
    categories: Counter[str] = Counter()
    priorities: Counter[str] = Counter()
    hitl: Counter[str] = Counter()
    evidence_coverage: Counter[str] = Counter()
    for r in rows:
        action = r.get("action", "unknown")
        metrics = [e.get("metrics", {}) for e in [*r.get("favorable_evidence", []), *r.get("contradictory_evidence", [])]]
        scores[action].append(next((m.get("model_score") for m in metrics if isinstance(m.get("model_score"), (float, int))), None))
        rule_scores[action].append(next((m.get("rule_score") for m in metrics if isinstance(m.get("rule_score"), (float, int))), None))
        seen_rules = set()
        for e in [*r.get("favorable_evidence", []), *r.get("contradictory_evidence", [])]:
            source_coverage[e.get("source", "unknown")] += 1
            rule_id = e.get("metrics", {}).get("rule_id")
            if rule_id: seen_rules.add(rule_id)
        rules.update(seen_rules)
        rule_pairs.update(f"{left}+{right}" for left, right in combinations(sorted(seen_rules), 2))
        case_metrics = {key: value for e in [*r.get("favorable_evidence", []), *r.get("contradictory_evidence", [])]
                        for key, value in e.get("metrics", {}).items()}
        if case_metrics.get("category") is not None: categories[str(case_metrics["category"])] += 1
        if case_metrics.get("priority") is not None: priorities[str(case_metrics["priority"])] += 1
        if case_metrics.get("human_review_required") is not None:
            hitl["required" if case_metrics["human_review_required"] else "not_required"] += 1
        for source in {e.get("source") for e in [*r.get("favorable_evidence", []), *r.get("contradictory_evidence", [])]}:
            if source: evidence_coverage[source] += 1
    return {"resolution_run_id": resolution_run_id,
        "population_scope": "FILTERED_POPULATION" if case_refs is not None else "FULL_POPULATION",
        "population_cases": len(rows),
        "actions": dict(actions), "recommendation_origins": dict(origins),
        "deterministic_coverage": sum(r.get("deterministic_action") is not None for r in rows),
        "deterministic_only_cases": origins.get("DETERMINISTIC_ONLY", 0),
        "generative_coverage": sum(origins.get(origin, 0) for origin in generative_origins),
        "scores_by_action": {a: _stats(v) for a, v in scores.items()},
        "rule_scores_by_action": {a: _stats(v) for a, v in rule_scores.items()},
        "rule_evidence_frequency": dict(rules.most_common(30)),
        "rule_cooccurrence_case_frequency": dict(rule_pairs.most_common(30)),
        "evidence_source_counts": dict(source_coverage), "evidence_case_coverage": dict(evidence_coverage),
        "category_distribution": dict(categories), "priority_distribution": dict(priorities),
        "human_review_distribution": dict(hitl),
        "limitations": ["Sólo se resumen métricas presentes en recomendaciones persistidas; ausencia no se imputa como cero.",
                        "Distribuciones descriptivas, no causales ni probabilidades de fraude."]}


def filtered_distribution(engine, resolution_run_id: str, **filters) -> dict[str, Any]:
    refs = filtered_case_refs(engine, resolution_run_id, **filters)
    result = distribution(engine, resolution_run_id, case_refs=refs)
    result["filters"] = {key: value for key, value in filters.items() if value not in (None, "", [])}
    return result


def filtered_blockers(engine, resolution_run_id: str, **filters) -> dict[str, Any]:
    refs = filtered_case_refs(engine, resolution_run_id, **filters)
    result = blockers(engine, resolution_run_id, case_refs=refs)
    result["filters"] = {key: value for key, value in filters.items() if value not in (None, "", [])}
    return result


def compare_groups(engine, resolution_run_id: str, group_a: list[str], group_b: list[str] | None = None) -> dict[str, Any]:
    _validated_run(engine, resolution_run_id)
    rows = _rows(engine, resolution_run_id)
    if not 1 <= len(group_a) <= MAX_CASES_COMPARE or (group_b is not None and not 1 <= len(group_b) <= MAX_CASES_COMPARE):
        raise ValueError("resolution_group_size_invalid")
    if len(set(group_a)) != len(group_a) or (group_b and len(set(group_b)) != len(group_b)):
        raise ValueError("resolution_group_duplicate_case")
    by_case = {r["case_ref"]: r for r in rows}
    if not set(group_a) | set(group_b or []) <= set(by_case):
        raise PermissionError("resolution_case_out_of_scope")
    if group_b and set(group_a) & set(group_b): raise ValueError("resolution_groups_overlap")
    def aggregate(refs):
        subset = [by_case[x] for x in refs]
        acts = Counter(x["action"] for x in subset)
        rule_ids = Counter(ev.get("metrics", {}).get("rule_id") for x in subset
            for ev in [*x.get("favorable_evidence", []), *x.get("contradictory_evidence", [])]
            if ev.get("source") == "operational_rules" and ev.get("metrics", {}).get("rule_id"))
        case_metrics = [{key: value for ev in [*x.get("favorable_evidence", []), *x.get("contradictory_evidence", [])]
                         for key, value in ev.get("metrics", {}).items()} for x in subset]
        contradiction_counts = Counter(_signal_code(code) for x in subset for code in x.get("residual_risk_signals", []))
        source_counts = Counter(ev.get("source") for x in subset for ev in
                                [*x.get("favorable_evidence", []), *x.get("contradictory_evidence", [])])
        unique_rule_ids = Counter()
        for x in subset:
            unique_rule_ids.update({ev.get("metrics", {}).get("rule_id") for ev in
                [*x.get("favorable_evidence", []), *x.get("contradictory_evidence", [])]
                if ev.get("source") == "operational_rules" and ev.get("metrics", {}).get("rule_id")})
        return {"count": len(subset), "actions": dict(acts), "rule_evidence_counts": dict(rule_ids),
            "origin_counts": dict(Counter(x.get("recommendation_origin") for x in subset)),
            "rule_case_frequency": dict(unique_rule_ids),
            "category_distribution": dict(Counter(str(m["category"]) for m in case_metrics if m.get("category") is not None)),
            "priority_distribution": dict(Counter(str(m["priority"]) for m in case_metrics if m.get("priority") is not None)),
            "human_review_distribution": dict(Counter("required" if m["human_review_required"] else "not_required"
                for m in case_metrics if m.get("human_review_required") is not None)),
            "evidence_source_coverage": dict(source_counts),
            "contradictory_evidence_cases": sum(bool(x.get("contradictory_evidence")) for x in subset),
            "risk_residual_counts": dict(contradiction_counts),
            "model_score": _stats([next((e.get("metrics", {}).get("model_score") for e in
                [*x.get("favorable_evidence", []), *x.get("contradictory_evidence", [])]
                if isinstance(e.get("metrics", {}).get("model_score"), (float, int))), None) for x in subset]),
            "rule_score": _stats([next((e.get("metrics", {}).get("rule_score") for e in
                [*x.get("favorable_evidence", []), *x.get("contradictory_evidence", [])]
                if isinstance(e.get("metrics", {}).get("rule_score"), (float, int))), None) for x in subset])}
    return {"group_a": aggregate(group_a), "group_b": aggregate(group_b) if group_b else None,
        "limitations": ["Las diferencias son descriptivas; no implican causalidad.",
                        "Sólo se comparan referencias de caso autorizadas en esta ejecución Resolution."]}


def policy_comparison(engine, run, custom_overrides: dict[str, Any] | None = None, *,
                      compact: bool = True) -> dict[str, Any]:
    """Rebuild one authorized operational snapshot then run existing deterministic simulator."""
    from fraudguard.resolution_evidence import build_resolution_snapshot
    from fraudguard.resolution_policy import simulate_resolution_policy
    snap = build_resolution_snapshot(engine, run.operational_run_id)
    if run.source_fingerprint and snap.source_fingerprint != run.source_fingerprint:
        raise ValueError("resolution_snapshot_fingerprint_mismatch")
    overrides = {"CUSTOM": custom_overrides} if custom_overrides else None
    raw = simulate_resolution_policy(snap, profiles=("STRICT", "BALANCED", "FLEXIBLE", "CUSTOM"),
                                      actor_ref="read-only-simulation", overrides_by_profile=overrides)
    if not compact:
        return {**raw, "simulation_snapshot_matches_run": True}
    strict_decisions = raw["profiles"]["STRICT"]["decisions"]
    strict_blockers = raw["profiles"]["STRICT"]["closure_blocker_counts"]
    profiles = {}
    for name, item in raw["profiles"].items():
        transitions: Counter[str] = Counter()
        changed: list[str] = []
        for ref, action in item["decisions"].items():
            baseline = strict_decisions.get(ref)
            if baseline is not None:
                transitions[f"{baseline}->{action}"] += 1
                if baseline != action:
                    changed.append(ref)
        blocker_deltas = {key: item["closure_blocker_counts"].get(key, 0) - strict_blockers.get(key, 0)
                          for key in sorted(set(item["closure_blocker_counts"]) | set(strict_blockers))
                          if item["closure_blocker_counts"].get(key, 0) != strict_blockers.get(key, 0)}
        profiles[name] = {"counts": item["counts"], "decision_reason_counts": item["decision_reason_counts"],
            "closure_blocker_counts": item["closure_blocker_counts"], "human_confirmation_still_required":
                item["human_confirmation_still_required"], "changed_cases_count": len(changed),
            "changed_case_examples": sorted(changed)[:20], "transitions_vs_strict": dict(transitions),
            "blocker_deltas_vs_strict": blocker_deltas,
            "effective_conditions": item["snapshot"]["conditions"],
            "effective_thresholds": item["snapshot"]["thresholds"],
            "policy_version": item["snapshot"]["policy_version"],
            "config_hash": item["snapshot"]["config_hash"]}
    return {"case_count": raw["case_count"], "deterministic_only": True,
        "generative_calls": 0, "profiles": profiles,
        "transitions_baseline": "STRICT",
        "interpretation": "Read-only simulation on one authorized snapshot. Changes are descriptive; they do not replace persisted recommendations or operational decisions."}


def generative_impact(engine, resolution_run_id: str) -> dict[str, Any]:
    return {"resolution_run_id": resolution_run_id, **generative_impact_from_rows(_rows(engine, resolution_run_id))}


def generative_impact_from_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    enriched = [r for r in rows if r.get("recommendation_origin") == "GENERATIVE_ENRICHED"]
    return {"cases": len(rows),
        "generative_cases": sum(r.get("recommendation_origin") != "DETERMINISTIC_ONLY" for r in rows),
        "accepted": sum(r.get("proposal_validation_status") == "ACCEPTED" for r in rows),
        "rejected": sum(r.get("proposal_validation_status") == "REJECTED" for r in rows),
        "unavailable": sum(r.get("proposal_validation_status") == "UNAVAILABLE" for r in rows),
        "actions_changed": sum(r.get("recommendation_origin") == "GENERATIVE_ACTION_CHANGED" for r in rows),
        "explanations_enriched": len(enriched), "rejection_reasons": dict(Counter(
            reason for r in rows for reason in r.get("proposal_rejection_reasons", []))),
        "new_evidence_refs": sum(len(set(r.get("generative_evidence_refs", [])) - set(
            (r.get("deterministic_rationale") or {}).get("evidence_refs", []))) for r in rows),
        "limitations": ["Explicación enriquecida no se contabiliza como evidencia nueva."]}


def performance(engine, resolution_run_id: str) -> dict[str, Any]:
    run = _validated_run(engine, resolution_run_id)
    metrics = run.performance_metrics
    return {"resolution_run_id": run.resolution_run_id, "performance_metrics": metrics,
        "trace_id": run.trace_id, "status": run.status, "http_requests": metrics.get("http_requests"),
        "tool_calls": metrics.get("tool_calls"),
        "input_tokens": metrics.get("input_tokens", metrics.get("prompt_tokens")),
        "output_tokens": metrics.get("output_tokens", metrics.get("completion_tokens")),
        "cost_usd": metrics.get("cost_usd", metrics.get("actual_cost_usd")),
        "latency_ms": metrics.get("elapsed_ms"),
        "missing_metrics_remain_null": True}
