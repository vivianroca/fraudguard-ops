"""Deterministic, read-only comparison helpers for authorized case aliases."""
from __future__ import annotations

from collections import Counter
from statistics import mean, median
from typing import Any


def case_evidence_ref(case_ref: str) -> str:
    return f"CMP-EV-{case_ref}"


def compare_case_records(records: list[dict[str, Any]], case_refs: list[str] | None = None,
                         *, max_cases: int = 20) -> dict[str, Any]:
    """Summarize only preselected, sanitized records; no entity cardinality is inferred."""
    by_alias = {str(row["case_ref"]): row for row in records}
    aliases = list(case_refs or by_alias.keys())
    if len(aliases) < 2 or len(aliases) > max_cases or len(set(aliases)) != len(aliases):
        return {"status": "INVALID_SELECTION", "evidence_refs": []}
    if any(alias not in by_alias for alias in aliases):
        return {"status": "OUT_OF_SCOPE", "evidence_refs": []}
    selected = [by_alias[alias] for alias in aliases]
    category_counts = Counter(str(row.get("category") or "UNAVAILABLE") for row in selected)
    priority_counts = Counter(str(row.get("priority") or "UNAVAILABLE") for row in selected)
    score_rows = [{"case_ref": row["case_ref"], "score": row.get("model_score")}
                  for row in selected]
    available_scores = [float(row["model_score"]) for row in selected
                        if isinstance(row.get("model_score"), (int, float))]
    highest_score = max(available_scores) if available_scores else None
    rule_map: dict[str, dict[str, Any]] = {}
    rule_sets: list[set[str]] = []
    for row in selected:
        current = {str(item["rule_id"]) for item in row.get("rules", []) if item.get("rule_id")}
        rule_sets.append(current)
        for item in row.get("rules", []):
            rule_id = str(item.get("rule_id") or "")
            if not rule_id:
                continue
            entry = rule_map.setdefault(rule_id, {"rule_id": rule_id,
                "name": str(item.get("name") or rule_id), "count": 0, "case_refs": []})
            entry["count"] += 1
            entry["case_refs"].append(row["case_ref"])
    common = set.intersection(*rule_sets) if rule_sets else set()
    cases = [{"case_ref": row["case_ref"], "category": row.get("category"),
              "priority": row.get("priority"), "model_score": row.get("model_score"),
              "rule_score": row.get("rule_score"), "transaction_count": row.get("transaction_count"),
              "human_review": row.get("human_review"),
              "rules": sorted({str(item["rule_id"]) for item in row.get("rules", [])
                               if item.get("rule_id")}),
              "evidence_ref": case_evidence_ref(row["case_ref"])} for row in selected]
    missing = sorted({field for row in selected for field in row.get("missing_fields", [])})
    return {"status": "AVAILABLE", "case_count": len(selected), "cases": cases,
        "category_distribution": dict(sorted(category_counts.items())),
        "priority_distribution": dict(sorted(priority_counts.items())),
        "score_distribution": {"available": len(available_scores), "missing": len(selected)-len(available_scores),
            "minimum": min(available_scores) if available_scores else None,
            "median": median(available_scores) if available_scores else None,
            "mean": mean(available_scores) if available_scores else None,
            "maximum": highest_score,
            "highest_scoring_cases": [row["case_ref"] for row in selected
                                      if highest_score is not None and row.get("model_score") == highest_score],
            "by_case": score_rows},
        "rule_frequency": sorted(rule_map.values(), key=lambda item: (-item["count"], item["rule_id"])),
        "common_rules": sorted(common),
        "differences": [{"case_ref": row["case_ref"], "rules": row["rules"],
                         "category": row["category"], "priority": row["priority"]} for row in cases],
        "transaction_counts": [{"case_ref": row["case_ref"], "count": row["transaction_count"]}
                               for row in selected],
        "human_review": {"required": sum(bool(row.get("human_review")) for row in selected),
                         "percentage": sum(bool(row.get("human_review")) for row in selected)*100/len(selected)},
        "missing_fields": missing,
        "evidence_refs": [case_evidence_ref(alias) for alias in aliases],
        "limitations": ["Case counts do not establish unique customer cardinality.",
                        "No cross-case device, card, or profile linkage is inferred."]}


def comparison_facts(result: dict[str, Any]) -> dict[str, Any]:
    """Scalar-only, compact facts suitable for the verified findings contract."""
    return {"case_count": result.get("case_count"),
        "category_distribution": _compact(result.get("category_distribution", {})),
        "priority_distribution": _compact(result.get("priority_distribution", {})),
        "score_minimum": result.get("score_distribution", {}).get("minimum"),
        "score_median": result.get("score_distribution", {}).get("median"),
        "score_mean": result.get("score_distribution", {}).get("mean"),
        "score_maximum": result.get("score_distribution", {}).get("maximum"),
        "highest_scoring_cases": _compact(result.get("score_distribution", {}).get("highest_scoring_cases", [])),
        "common_rules": _compact(result.get("common_rules", [])),
        "rule_frequency": _compact([{key: value for key, value in row.items()
                                      if key in {"rule_id", "name", "count"}}
                                     for row in result.get("rule_frequency", [])]),
        "hitl_required": result.get("human_review", {}).get("required"),
        "hitl_percentage": result.get("human_review", {}).get("percentage"),
        "missing_fields": _compact(result.get("missing_fields", []))}


def summarize_execution_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compact whole-run aggregations; omits raw cases and limits examples to five aliases."""
    if not records:
        return {"status": "UNAVAILABLE", "reason": "run_contains_no_cases", "evidence_refs": []}
    categories = Counter(str(row.get("category") or "UNAVAILABLE") for row in records)
    priorities = Counter(str(row.get("priority") or "UNAVAILABLE") for row in records)
    scores = [float(row["model_score"]) for row in records
              if isinstance(row.get("model_score"), (int, float))]
    high = max(scores) if scores else None
    rule_frequency: dict[str, dict[str, Any]] = {}
    rule_sets = []
    for row in records:
        current = {str(rule.get("rule_id")) for rule in row.get("rules", []) if rule.get("rule_id")}
        rule_sets.append(current)
        for rule in row.get("rules", []):
            rid = str(rule.get("rule_id") or "")
            if not rid:
                continue
            item = rule_frequency.setdefault(rid, {"rule_id": rid,
                "name": str(rule.get("name") or rid), "count": 0, "case_examples": []})
            item["count"] += 1
            if len(item["case_examples"]) < 5 and row["case_ref"] not in item["case_examples"]:
                item["case_examples"].append(row["case_ref"])
    tx_values = [float(row["transaction_count"]) for row in records
                 if isinstance(row.get("transaction_count"), (int, float))]
    hitl_count = sum(bool(row.get("human_review")) for row in records)
    missing_counts = Counter(field for row in records for field in row.get("missing_fields", []))
    return {"status": "AVAILABLE", "scope": "FULL_EXECUTION", "case_count": len(records),
        "category_distribution": dict(sorted(categories.items())),
        "priority_distribution": dict(sorted(priorities.items())),
        "score_distribution": {"available": len(scores), "missing": len(records)-len(scores),
            "minimum": min(scores) if scores else None,
            "median": median(scores) if scores else None,
            "mean": mean(scores) if scores else None, "maximum": high,
            "highest_scoring_cases": [row["case_ref"] for row in records
                if high is not None and row.get("model_score") == high][:10]},
        "rule_frequency": sorted(rule_frequency.values(), key=lambda item: (-item["count"], item["rule_id"])),
        "common_rules": sorted(set.intersection(*rule_sets)) if rule_sets else [],
        "transaction_count": {"available": len(tx_values), "missing": len(records)-len(tx_values),
            "sum": sum(tx_values) if tx_values else None,
            "mean": mean(tx_values) if tx_values else None},
        "human_review": {"required": hitl_count, "percentage": hitl_count*100/len(records)},
        "missing_fields": dict(sorted(missing_counts.items())),
        "evidence_refs": ["RUN-EV-AGG-0001"],
        "limitations": ["Counts describe persisted cases, not unique customers.",
                        "No relationship between cases is inferred."]}


def prioritize_execution_records(records: list[dict[str, Any]], limit: int = 5) -> dict[str, Any]:
    """Return candidates ordered only by persisted operational priority, then persisted model score.

    This is a retrieval ordering, not a new risk score or policy decision.
    """
    if not 1 <= limit <= 10:
        return {"status": "INVALID_ARGUMENT", "evidence_refs": []}
    priority_rank = {"Alta": 0, "High": 0, "Normal": 1, "Medium": 1,
                     "Baja": 2, "Low": 2, "—": 3, None: 3}
    ordered = sorted(records, key=lambda row: (
        priority_rank.get(row.get("priority"), 3),
        -(float(row["model_score"]) if isinstance(row.get("model_score"), (int, float)) else float("-inf")),
        str(row.get("case_ref", ""))))[:limit]
    ref = f"RUN-EV-PRIORITY-{limit:04d}"
    candidates = [{"case_ref": row.get("case_ref"), "priority": row.get("priority"),
        "model_score": row.get("model_score"), "rule_score": row.get("rule_score"),
        "category": row.get("category"), "human_review": row.get("human_review"),
        "rule_ids": sorted({str(item.get("rule_id")) for item in row.get("rules", [])
                             if item.get("rule_id")}),
        "evidence": [{"rule_id": item.get("rule_id"), "name": item.get("name"),
                      "meaning": item.get("meaning"), "evidence": item.get("evidence")}
                     for item in row.get("rules", []) if item.get("rule_id")][:10],
        "evidence_ref": ref} for row in ordered]
    return {"status": "AVAILABLE" if candidates else "UNAVAILABLE",
        "scope": "AUTHORIZED_SELECTION", "ordering": "persisted_priority_then_model_score_desc",
        "count": len(candidates), "candidates": candidates, "evidence_refs": [ref] if candidates else [],
        "limitations": ["Candidates are ordered by stored fields; no new score or fraud conclusion is produced.",
                        "Persisted priority and model score may be unavailable or stale."]}


def _compact(value: Any) -> str:
    import json
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))[:350]
