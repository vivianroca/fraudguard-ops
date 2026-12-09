"""Compact, deterministic analytics over an already-authorized Investigator scope."""
from __future__ import annotations

import hashlib
import itertools
import json
import math
from collections import Counter
from statistics import mean, median, stdev
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, model_validator

ANALYTICAL_TOOL_NAMES = frozenset({"get_risk_group_profile", "compare_risk_groups",
    "get_common_rule_patterns", "get_rule_cooccurrence", "get_score_distribution"})
COMPARISON_DIMENSIONS = ("scores", "rules", "categories", "priorities", "human_review", "coverage")


class RiskGroupSelector(BaseModel):
    """Exact allowlisted filters; no expressions, operators, SQL, or arbitrary code."""

    model_config = ConfigDict(extra="forbid", strict=True)

    priority: list[str] | None = Field(default=None, max_length=20)
    category: list[str] | None = Field(default=None, max_length=20)
    human_review: bool | None = None
    model_score_min: FiniteFloat | None = Field(default=None, ge=0, le=1)
    model_score_max: FiniteFloat | None = Field(default=None, ge=0, le=1)
    rule_score_min: FiniteFloat | None = Field(default=None, ge=0, le=1)
    rule_score_max: FiniteFloat | None = Field(default=None, ge=0, le=1)
    top_n: int | None = Field(default=None, ge=1, le=5000)
    top_percentile: FiniteFloat | None = Field(default=None, gt=0, le=100)
    top_by: Literal["model_score", "rule_score"] | None = None

    @model_validator(mode="after")
    def validate_selector(self):
        for low, high in ((self.model_score_min, self.model_score_max),
                          (self.rule_score_min, self.rule_score_max)):
            if low is not None and high is not None and low > high:
                raise ValueError("score_min_exceeds_max")
        if self.top_n is not None and self.top_percentile is not None:
            raise ValueError("top_n_and_percentile_mutually_exclusive")
        if (self.top_n is not None or self.top_percentile is not None) != (self.top_by is not None):
            raise ValueError("top_selection_requires_explicit_score_field")
        for values in (self.priority, self.category):
            if values is not None and (len(set(values)) != len(values)
                    or any(not value.strip() or len(value) > 80 for value in values)):
                raise ValueError("categorical_filter_invalid")
        return self


def _finite(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) else None


def _quantile(values: list[float], percentile: float) -> float | None:
    """Linear interpolation (Hyndman-Fan type 7), as used by common analytics tools."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * percentile
    lower = math.floor(position)
    upper = math.ceil(position)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _score_statistics(rows: list[dict], field: str) -> dict[str, Any]:
    raw = [row.get(field) for row in rows]
    values = [value for item in raw if (value := _finite(item)) is not None]
    result: dict[str, Any] = {
        "available": len(values), "missing": len(rows) - len(values),
        "minimum": min(values) if values else None,
        "maximum": max(values) if values else None,
        "mean": mean(values) if values else None,
        "median": median(values) if values else None,
        "sample_standard_deviation": stdev(values) if len(values) >= 2 else None,
        "quartiles": {f"p{p}": _quantile(values, p / 100) for p in (25, 50, 75, 90, 95)},
        "iqr": (_quantile(values, .75) - _quantile(values, .25)) if values else None,
        "percentile_method": "linear_interpolation_type_7",
        "standard_deviation_method": "sample_standard_deviation_ddof_1; null for fewer than two values",
        "interpretation_limit": "Stored score is not assumed to be a calibrated fraud probability.",
    }
    bins = [{"from": None, "to": 0.0, "count": sum(value < 0 for value in values)}]
    for index in range(10):
        low, high = index / 10, (index + 1) / 10
        count = sum(low <= value < high if index < 9 else low <= value <= high for value in values)
        bins.append({"from": round(low, 1), "to": round(high, 1), "count": count})
    bins.append({"from": 1.0, "to": None, "count": sum(value > 1 for value in values)})
    result["histogram"] = bins
    return result


def _selector(value: RiskGroupSelector | dict[str, Any]) -> RiskGroupSelector:
    return value if isinstance(value, RiskGroupSelector) else RiskGroupSelector.model_validate(value)


def select_group(records: list[dict], selector: RiskGroupSelector | dict[str, Any]) -> tuple[list[dict], dict]:
    spec = _selector(selector)
    selected = []
    for row in records:
        if spec.priority is not None and row.get("priority") not in spec.priority:
            continue
        if spec.category is not None and row.get("category") not in spec.category:
            continue
        if spec.human_review is not None and row.get("human_review") is not spec.human_review:
            continue
        accepted = True
        for field, low, high in (("model_score", spec.model_score_min, spec.model_score_max),
                                 ("rule_score", spec.rule_score_min, spec.rule_score_max)):
            value = _finite(row.get(field))
            if (low is not None or high is not None) and (
                    value is None or (low is not None and value < low)
                    or (high is not None and value > high)):
                accepted = False
                break
        if accepted:
            selected.append(row)
    selection_method = "exact_persisted_filters"
    if spec.top_n is not None or spec.top_percentile is not None:
        values = [(row, _finite(row.get(spec.top_by))) for row in selected]
        values = [(row, score) for row, score in values if score is not None]
        if spec.top_n is not None:
            values.sort(key=lambda item: (-item[1], str(item[0].get("case_ref", ""))))
            selected = [row for row, _score in values[:spec.top_n]]
            selection_method = f"top_n_by_{spec.top_by}_descending; ties broken by case_ref"
        else:
            cutoff = _quantile([score for _row, score in values], 1 - float(spec.top_percentile) / 100)
            selected = [row for row, score in values if cutoff is not None and score >= cutoff]
            selection_method = (f"score_at_or_above_{100-float(spec.top_percentile):g}th_percentile_"
                                f"of_{spec.top_by}; linear_interpolation_type_7; ties included")
    return selected, {"selector": spec.model_dump(exclude_none=True), "selection_method": selection_method}


def _case_rules(row: dict) -> set[str]:
    return {str(item.get("rule_id")) for item in row.get("rules", [])
            if isinstance(item, dict) and item.get("rule_id")}


def _rules_available(row: dict) -> bool:
    missing = row.get("missing_fields", [])
    return not isinstance(missing, list) or "rules" not in missing


def _distribution(rows: list[dict], field: str) -> dict[str, Any]:
    available = [row.get(field) for row in rows if row.get(field) is not None]
    counts = Counter(str(value) for value in available)
    denom = len(available)
    return {"available": denom, "missing": len(rows) - denom,
            "counts": dict(sorted(counts.items())),
            "proportions": {key: value / denom for key, value in sorted(counts.items())} if denom else {}}


def _rule_frequency(rows: list[dict], max_examples: int = 5) -> list[dict[str, Any]]:
    counter: Counter[str] = Counter()
    examples: dict[str, list[str]] = {}
    names: dict[str, str] = {}
    eligible = [row for row in rows if _rules_available(row)]
    for row in eligible:
        rules = _case_rules(row)
        for rule_id in rules:
            counter[rule_id] += 1
            examples.setdefault(rule_id, [])
            if len(examples[rule_id]) < max_examples:
                examples[rule_id].append(str(row["case_ref"]))
        for item in row.get("rules", []):
            if isinstance(item, dict) and item.get("rule_id"):
                names.setdefault(str(item["rule_id"]), str(item.get("name") or item["rule_id"])[:120])
    denom = len(eligible)
    return [{"rule_id": rule_id, "name": names.get(rule_id, rule_id), "case_count": count,
             "denominator_cases": denom, "case_rate": count / denom if denom else None,
             "case_examples": examples.get(rule_id, [])}
            for rule_id, count in sorted(counter.items(), key=lambda item: (-item[1], item[0]))]


def _profile_data(records: list[dict], rows: list[dict], selection: dict) -> dict[str, Any]:
    tx = [_finite(row.get("transaction_count")) for row in rows]
    tx = [value for value in tx if value is not None]
    hitl_known = [row.get("human_review") for row in rows if isinstance(row.get("human_review"), bool)]
    hitl_required = sum(value is True for value in hitl_known)
    return {"status": "AVAILABLE", "population_count": len(records), "group_count": len(rows),
        "coverage": {"group_fraction_of_population": len(rows) / len(records) if records else None,
                     "model_score_available": sum(_finite(row.get("model_score")) is not None for row in rows),
                     "rule_score_available": sum(_finite(row.get("rule_score")) is not None for row in rows),
                     "transaction_count_available": len(tx), "human_review_available": len(hitl_known)},
        "rule_evidence_available": sum(_rules_available(row) for row in rows),
        "selection": selection,
        "model_score": _score_statistics(rows, "model_score"),
        "rule_score": _score_statistics(rows, "rule_score"),
        "rule_frequency": _rule_frequency(rows),
        "category_distribution": _distribution(rows, "category"),
        "priority_distribution": _distribution(rows, "priority"),
        "transaction_count": {"available": len(tx), "missing": len(rows)-len(tx),
                              "sum": sum(tx) if tx else None, "mean": mean(tx) if tx else None},
        "human_review": {"available": len(hitl_known), "missing": len(rows)-len(hitl_known),
                         "required": hitl_required,
                         "percentage": hitl_required * 100 / len(hitl_known) if hitl_known else None},
        "data_missing_fields": dict(sorted(Counter(
            field for row in rows for field in (row.get("missing_fields", [])
                if isinstance(row.get("missing_fields", []), list) else [])).items())),
        "limitations": ["Descriptive association only; no causality or fraud confirmation.",
                        "Case denominator does not establish unique-customer cardinality."]}


def _attach_reference(tool: str, namespace: str, data: dict) -> dict[str, Any]:
    payload = {"analysis_tool": tool, **data}
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"), allow_nan=False)
    digest = hashlib.sha256((namespace + "|" + canonical).encode("utf-8")).hexdigest()[:20]
    # InvestigatorDraft and persisted evidence contracts accept uppercase refs only.
    ref = f"RUN-EV-AN-{str(namespace).upper()}-{digest.upper()}"
    payload["evidence_ref"] = ref
    payload["evidence_refs"] = [ref]
    return payload


def verify_analytical_result(tool: str, result: dict, namespace: str) -> bool:
    if not isinstance(result, dict) or result.get("status") != "AVAILABLE":
        return False
    ref = result.get("evidence_ref")
    refs = result.get("evidence_refs")
    payload = {key: value for key, value in result.items() if key not in {"evidence_ref", "evidence_refs"}}
    if payload.get("analysis_tool") != tool or refs != [ref] or not isinstance(ref, str):
        return False
    expected = _attach_reference(tool, namespace, {key: value for key, value in payload.items()
                                                  if key != "analysis_tool"})
    return expected.get("evidence_ref") == ref


def get_risk_group_profile(records: list[dict], group: RiskGroupSelector | dict,
                           namespace: str) -> dict[str, Any]:
    spec = _selector(group)
    rows, selection = select_group(records, spec)
    if not rows:
        return {"status": "UNAVAILABLE", "reason": "selected_group_empty", "evidence_refs": []}
    return _attach_reference("get_risk_group_profile", namespace,
                             _profile_data(records, rows, selection))


def _group_statistics(rows: list[dict]) -> dict[str, Any]:
    profile = _profile_data(rows, rows, {"selection_method": "exact_group_population"})
    return {"size": len(rows),
        "model_score": profile["model_score"], "rule_score": profile["rule_score"],
        "transaction_count": profile["transaction_count"],
        "human_review": profile["human_review"],
        "rule_evidence_available": profile["rule_evidence_available"],
        "category_distribution": profile["category_distribution"],
        "priority_distribution": profile["priority_distribution"],
        "rule_frequency": profile["rule_frequency"]}


def _difference(a: float | None, b: float | None) -> dict[str, float | None]:
    absolute = a - b if a is not None and b is not None else None
    relative = (absolute / abs(b)) if absolute is not None and b not in (None, 0) else None
    return {"absolute_a_minus_b": absolute, "relative_to_b": relative}


def _compact_score_stats(stats: dict[str, Any]) -> dict[str, Any]:
    """Keep comparison statistics; omit redundant bins and noncentral tail quantiles."""
    return {"available": stats["available"], "missing": stats["missing"],
        "minimum": stats["minimum"], "maximum": stats["maximum"],
        "mean": stats["mean"], "median": stats["median"],
        "quartiles": {key: stats["quartiles"][key] for key in ("p25", "p50", "p75")},
        "iqr": stats["iqr"]}


def _compact_distribution(rows: list[dict], field: str) -> dict[str, Any]:
    values = [row.get(field) for row in rows]
    available = [str(value) for value in values if value is not None]
    counts = Counter(available)
    denominator = len(available)
    return {"available": denominator, "missing": len(rows) - denominator,
        "counts": dict(sorted(counts.items())),
        "proportions": {key: count / denominator for key, count in sorted(counts.items())}
            if denominator else {}}


def compare_risk_groups(records: list[dict], group_a: RiskGroupSelector | dict,
                        group_b: RiskGroupSelector | dict | None, complement: bool,
                        namespace: str, dimensions: list[str] | None = None,
                        rule_offset: int = 0, rule_limit: int = 20) -> dict[str, Any]:
    """Compare complete authorized groups; return only selected compact dimensions.

    Rule pages include their offset, total and has_more flag. The reference digest
    covers the exact page and all population/denominator metadata, so pages are
    independently verifiable without reducing the analyzed population.
    """
    if complement == (group_b is not None):
        return {"status": "INVALID_ARGUMENT", "reason": "provide_group_b_or_complement",
                "evidence_refs": []}
    selected_dimensions = list(COMPARISON_DIMENSIONS if dimensions is None else dimensions)
    if (not 1 <= len(selected_dimensions) <= len(COMPARISON_DIMENSIONS)
            or len(set(selected_dimensions)) != len(selected_dimensions)
            or set(selected_dimensions) - set(COMPARISON_DIMENSIONS)
            or isinstance(rule_offset, bool) or not isinstance(rule_offset, int)
            or not 0 <= rule_offset <= 5000
            or isinstance(rule_limit, bool) or not isinstance(rule_limit, int)
            or not 1 <= rule_limit <= 20):
        return {"status": "INVALID_ARGUMENT", "reason": "comparison_dimensions_invalid",
                "evidence_refs": []}
    rows_a, metadata_a = select_group(records, group_a)
    if complement:
        selected_aliases = {row.get("case_ref") for row in rows_a}
        rows_b = [row for row in records if row.get("case_ref") not in selected_aliases]
        metadata_b = {"selection_method": "population_complement_of_group_a"}
    else:
        rows_b, metadata_b = select_group(records, group_b)
    if not rows_a or not rows_b:
        return {"status": "UNAVAILABLE", "reason": "one_or_both_groups_empty",
                "group_a_count": len(rows_a), "group_b_count": len(rows_b), "evidence_refs": []}
    aliases_a, aliases_b = ({row.get("case_ref") for row in rows_a},
                            {row.get("case_ref") for row in rows_b})
    score_fields = ("model_score", "rule_score")
    score_stats_a = {field: _score_statistics(rows_a, field) for field in score_fields}
    score_stats_b = {field: _score_statistics(rows_b, field) for field in score_fields}
    transaction_stats_a = _score_statistics(rows_a, "transaction_count")
    transaction_stats_b = _score_statistics(rows_b, "transaction_count")
    hitl_a = [row["human_review"] for row in rows_a if isinstance(row.get("human_review"), bool)]
    hitl_b = [row["human_review"] for row in rows_b if isinstance(row.get("human_review"), bool)]
    known_rule_a = sum(_rules_available(row) for row in rows_a)
    known_rule_b = sum(_rules_available(row) for row in rows_b)
    dimension_data: dict[str, Any] = {}

    if "scores" in selected_dimensions:
        score_results = {}
        for field in score_fields:
            a_stats, b_stats = score_stats_a[field], score_stats_b[field]
            score_results[field] = {"group_a": _compact_score_stats(a_stats),
                "group_b": _compact_score_stats(b_stats),
                "difference_a_minus_b": {
                    "mean": _difference(a_stats["mean"], b_stats["mean"]),
                    "median": _difference(a_stats["median"], b_stats["median"]),
                    "quartiles": {key: _difference(a_stats["quartiles"][key],
                                                    b_stats["quartiles"][key])
                                  for key in ("p25", "p50", "p75")}}}
        dimension_data["scores"] = {"statistics": score_results,
            "percentile_method": "linear_interpolation_type_7",
            "quartiles": "linear_interpolation_type_7; p25, p50, p75",
            "transaction_count": "reported only as coverage, not mixed into score statistics"}

    if "rules" in selected_dimensions:
        freq_a, freq_b = _rule_frequency(rows_a), _rule_frequency(rows_b)
        rule_a = {item["rule_id"]: item for item in freq_a}
        rule_b = {item["rule_id"]: item for item in freq_b}
        all_rule_ids = sorted(set(rule_a) | set(rule_b),
            key=lambda rule: (-(rule_a.get(rule, {}).get("case_count", 0)
                               + rule_b.get(rule, {}).get("case_count", 0)), rule))
        page_ids = all_rule_ids[rule_offset:rule_offset + rule_limit]
        dimension_data["rules"] = {"group_a_denominator": known_rule_a,
            "group_b_denominator": known_rule_b, "total_distinct_rules": len(all_rule_ids),
            "offset": rule_offset, "limit": rule_limit,
            "returned": len(page_ids), "has_more": rule_offset + len(page_ids) < len(all_rule_ids),
            "items": [{"rule_id": rule,
                "name": rule_a.get(rule, rule_b.get(rule, {})).get("name", rule),
                "group_a_count": rule_a.get(rule, {}).get("case_count", 0),
                "group_a_rate": rule_a.get(rule, {}).get("case_rate"),
                "group_b_count": rule_b.get(rule, {}).get("case_count", 0),
                "group_b_rate": rule_b.get(rule, {}).get("case_rate"),
                "rate_difference_a_minus_b": (
                    rule_a.get(rule, {}).get("case_rate", 0.0)
                    - rule_b.get(rule, {}).get("case_rate", 0.0))
                    if known_rule_a and known_rule_b else None}
                for rule in page_ids]}

    if "categories" in selected_dimensions or "priorities" in selected_dimensions:
        for dimension, field in (("categories", "category"), ("priorities", "priority")):
            if dimension not in selected_dimensions:
                continue
            a_dist, b_dist = _compact_distribution(rows_a, field), _compact_distribution(rows_b, field)
            keys = sorted(set(a_dist["counts"]) | set(b_dist["counts"]))
            dimension_data[dimension] = {"group_a_available": a_dist["available"],
                "group_a_missing": a_dist["missing"], "group_b_available": b_dist["available"],
                "group_b_missing": b_dist["missing"], "items": [{"value": value,
                    "group_a_count": a_dist["counts"].get(value, 0),
                    "group_a_proportion": a_dist["proportions"].get(value),
                    "group_b_count": b_dist["counts"].get(value, 0),
                    "group_b_proportion": b_dist["proportions"].get(value),
                    "proportion_difference_a_minus_b": (
                        a_dist["proportions"].get(value, 0.0) - b_dist["proportions"].get(value, 0.0))
                        if a_dist["available"] and b_dist["available"] else None}
                    for value in keys]}

    if "human_review" in selected_dimensions:
        required_a, required_b = sum(value is True for value in hitl_a), sum(value is True for value in hitl_b)
        pct_a = required_a * 100 / len(hitl_a) if hitl_a else None
        pct_b = required_b * 100 / len(hitl_b) if hitl_b else None
        dimension_data["human_review"] = {"group_a": {"known": len(hitl_a),
                "missing": len(rows_a) - len(hitl_a), "required": required_a, "percentage": pct_a},
            "group_b": {"known": len(hitl_b), "missing": len(rows_b) - len(hitl_b),
                "required": required_b, "percentage": pct_b},
            "difference_percentage_points_a_minus_b": pct_a - pct_b
                if pct_a is not None and pct_b is not None else None}

    if "coverage" in selected_dimensions:
        dimension_data["coverage"] = {"group_a": {"population": len(rows_a),
                "model_score": {"available": score_stats_a["model_score"]["available"],
                                "missing": score_stats_a["model_score"]["missing"]},
                "rule_score": {"available": score_stats_a["rule_score"]["available"],
                               "missing": score_stats_a["rule_score"]["missing"]},
                "transactions": {"available": transaction_stats_a["available"],
                                 "missing": transaction_stats_a["missing"]},
                "human_review": {"available": len(hitl_a), "missing": len(rows_a) - len(hitl_a)},
                "rules": {"available_cases": known_rule_a, "missing_cases": len(rows_a)-known_rule_a}},
            "group_b": {"population": len(rows_b),
                "model_score": {"available": score_stats_b["model_score"]["available"],
                                "missing": score_stats_b["model_score"]["missing"]},
                "rule_score": {"available": score_stats_b["rule_score"]["available"],
                               "missing": score_stats_b["rule_score"]["missing"]},
                "transactions": {"available": transaction_stats_b["available"],
                                 "missing": transaction_stats_b["missing"]},
                "human_review": {"available": len(hitl_b), "missing": len(rows_b) - len(hitl_b)},
                "rules": {"available_cases": known_rule_b, "missing_cases": len(rows_b)-known_rule_b}}}

    return _attach_reference("compare_risk_groups", namespace, {
        "status": "AVAILABLE", "population_count": len(records),
        "group_a": {"size": len(rows_a), "selection": metadata_a},
        "group_b": {"size": len(rows_b), "selection": metadata_b},
        "group_overlap_count": len(aliases_a & aliases_b),
        "groups_disjoint": not bool(aliases_a & aliases_b),
        "dimensions": dimension_data,
        "limitations": ["Descriptive comparison only; does not establish causality or fraud.",
            "Relative differences are null when the comparison denominator is zero.",
            "Scores are persisted operational scores, not calibrated fraud probabilities.",
            "Rule frequency denominator includes cases with rule evidence available."]})


def get_common_rule_patterns(records: list[dict], group: RiskGroupSelector | dict,
                             reference_group: RiskGroupSelector | dict | None,
                             top_k: int, namespace: str) -> dict[str, Any]:
    rows, selection = select_group(records, group)
    if not rows:
        return {"status": "UNAVAILABLE", "reason": "selected_group_empty", "evidence_refs": []}
    frequency = _rule_frequency(rows)
    reference = None
    if reference_group is not None:
        reference_rows, _ = select_group(records, reference_group)
        ref_map = {item["rule_id"]: item for item in _rule_frequency(reference_rows)}
        current_map = {item["rule_id"]: item for item in frequency}
        current_denominator = frequency[0]["denominator_cases"] if frequency else sum(
            _rules_available(row) for row in rows)
        reference_frequency = _rule_frequency(reference_rows)
        reference_denominator = (reference_frequency[0]["denominator_cases"]
            if reference_frequency else sum(_rules_available(row) for row in reference_rows))
        compared = []
        for rule_id in set(current_map) | set(ref_map):
            current = current_map.get(rule_id)
            baseline = ref_map.get(rule_id)
            current_count = current["case_count"] if current else 0
            reference_count = baseline["case_count"] if baseline else 0
            current_rate = current_count / current_denominator if current_denominator else None
            reference_rate = reference_count / reference_denominator if reference_denominator else None
            compared.append({
                "rule_id": rule_id,
                "name": (current or baseline)["name"],
                "case_count": current_count,
                "denominator_cases": current_denominator,
                "case_rate": current_rate,
                "case_examples": current["case_examples"] if current else [],
                "reference_count": reference_count,
                "reference_denominator_cases": reference_denominator,
                "reference_rate": reference_rate,
                "case_rate_difference": (current_rate - reference_rate)
                    if current_rate is not None and reference_rate is not None else None,
            })
        frequency = sorted(compared, key=lambda item: (
            -(abs(item["case_rate_difference"]) if item["case_rate_difference"] is not None else -1),
            -item["case_count"], item["rule_id"]))
        reference = {"size": len(reference_rows), "empty": not bool(reference_rows),
            "rule_evidence_available": reference_denominator,
            "rule_evidence_missing": len(reference_rows) - reference_denominator}
    return _attach_reference("get_common_rule_patterns", namespace, {
        "status": "AVAILABLE", "population_count": len(records), "group_count": len(rows),
        "selection": selection, "reference_group": reference,
        "denominator_unit": "cases with the rule counted once per case",
        "patterns": frequency[:top_k],
        "limitations": ["Frequency measures cases, not transactions or unique customers.",
                        "Association is descriptive and does not establish causality."]})


def get_rule_cooccurrence(records: list[dict], group: RiskGroupSelector | dict,
                          min_cases: int, max_pairs: int, namespace: str) -> dict[str, Any]:
    rows, selection = select_group(records, group)
    if not rows:
        return {"status": "UNAVAILABLE", "reason": "selected_group_empty", "evidence_refs": []}
    eligible = [row for row in rows if _rules_available(row)]
    marginals: Counter[str] = Counter()
    pairs: Counter[tuple[str, str]] = Counter()
    pair_cases: dict[tuple[str, str], list[str]] = {}
    rule_names: dict[str, str] = {}
    for row in eligible:
        rules = sorted(_case_rules(row))
        marginals.update(rules)
        pairs.update(itertools.combinations(rules, 2))
        for pair in itertools.combinations(rules, 2):
            pair_cases.setdefault(pair, []).append(str(row.get("case_ref", "")))
        for item in row.get("rules", []):
            if isinstance(item, dict) and item.get("rule_id"):
                rule_names.setdefault(str(item["rule_id"]), str(item.get("name") or item["rule_id"]))
    n = len(eligible)
    result_pairs = []
    for (a, b), joint in sorted(pairs.items(), key=lambda item: (-item[1], item[0])):
        if joint < min_cases:
            continue
        pa, pb, pab = marginals[a] / n, marginals[b] / n, joint / n
        case_refs = pair_cases.get((a, b), [])
        result_pairs.append({"rule_a": a, "rule_b": b,
            "rule_a_name": rule_names.get(a, a), "rule_b_name": rule_names.get(b, b),
            "case_refs": case_refs[:10], "case_refs_truncated": len(case_refs) > 10,
            "joint_case_count": joint,
            "support": pab, "confidence_a_to_b": joint / marginals[a] if marginals[a] else None,
            "confidence_b_to_a": joint / marginals[b] if marginals[b] else None,
            "lift": pab / (pa * pb) if pa and pb else None,
            "marginal_a_count": marginals[a], "marginal_b_count": marginals[b]})
        if len(result_pairs) >= max_pairs:
            break
    return _attach_reference("get_rule_cooccurrence", namespace, {
        "status": "AVAILABLE", "population_count": len(records), "group_count": len(rows),
        "rule_evidence_coverage": {"available_cases": n, "missing_cases": len(rows) - n},
        "selection": selection, "min_joint_case_count": min_cases,
        "rule_marginals": dict(sorted(marginals.items())), "pairs": result_pairs,
        "pair_count_returned": len(result_pairs),
        "limitations": (["Small sample: co-occurrence estimates are unstable." ] if n < 20 else []) + [
            "Co-occurrence, support, confidence and lift are descriptive; they do not imply causality or fraud.",
            "At most max_pairs pairs returned; ordering is joint case count descending then rule IDs."]})


def get_score_distribution(records: list[dict], metric: Literal["model_score", "rule_score"],
                           group: RiskGroupSelector | dict | None, namespace: str) -> dict[str, Any]:
    rows, selection = select_group(records, group or {})
    if not rows:
        return {"status": "UNAVAILABLE", "reason": "selected_group_empty", "evidence_refs": []}
    return _attach_reference("get_score_distribution", namespace, {
        "status": "AVAILABLE", "population_count": len(records), "group_count": len(rows),
        "selection": selection, "metric": metric, "distribution": _score_statistics(rows, metric),
        "limitations": ["Distribution describes stored scores; no calibration or fraud probability is inferred."]})


def finding_catalog_entry(tool: str, result: dict, namespace: str) -> dict[str, Any] | None:
    """Create a scalar-only Finding from a returned result after independently verifying its digest."""
    if not verify_analytical_result(tool, result, namespace):
        return None
    payload = {key: value for key, value in result.items() if key not in {"evidence_ref", "evidence_refs"}}
    compact = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(compact.encode("utf-8")) > 6000:
        return None
    count = result.get("group_count")
    if count is None and isinstance(result.get("group_a"), dict):
        count = result["group_a"].get("size")
    return {"source": "investigator_analytics",
        "summary": f"Agregación determinista: {tool} sobre {count if count is not None else 'población autorizada'} casos.",
        "analysis_tool": tool, "population_count": result.get("population_count"),
        "group_count": count, "analysis_result_json": compact,
        "evidence_ref": result["evidence_ref"]}
