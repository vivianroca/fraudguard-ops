#!/usr/bin/env python3
"""Reproducible offline evaluation for F16-J2-DATA-FIX.

Uses only unified_fraud_v1_2, isolated SQLite stores, deterministic agents and no LLM.
Reserved labels are opened only after operational simulations and policy comparisons are frozen.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from validate_unified_synthetic_dataset import evaluate_synthetic, run_integrated, run_quality
from fraudguard import config
from fraudguard.resolution_policy import POLICY_PROFILES


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n", "utf-8")


def _reports(integration: dict, quality: dict) -> dict[str, dict]:
    cuts = integration["cuts"]
    policy_independence = {"status": "OFFLINE_DETERMINISTIC", "policy_version": config.RESOLUTION_POLICY_VERSION,
        "profiles": {}, "hard_controls": ["Shadow Mode", "verified evidence and provenance", "strict as-of/freshness",
            "positive case-specific evidence", "verified critical rule", "material contradiction block",
            "human decision remains final", "operational isolation", "audit trail"],
        "operational_writes": False, "thresholds_or_rules_changed": False,
        "risk_source_counting": "priority, category and HITL are recorded as context; they are not counted as three independent risk observations"}
    dna_report = {"status": "OFFLINE_DETERMINISTIC", "selection_version": "resolution-dna-select-v2",
        "existing_snapshot_bound": config.RESOLUTION_MAX_EVIDENCE_PER_RECOMMENDATION,
        "selection_dimensions": ["entity", "exact lineage", "profile/feature version", "supported window",
            "strict as-of", "freshness", "exact snapshot-id deduplication"], "cuts": {}}
    network_report = {"status": "OFFLINE_DETERMINISTIC", "configured_global_response_limit_bytes": config.NETWORK_MAX_RESPONSE_BYTES,
        "storage_strategy": "complete immutable snapshot per eligible window; compact availability references in Auditor response",
        "cuts": {}}
    integrated = {"status": integration["status"], "dataset": "unified_fraud_v1_2", "llm_external_calls": 0,
        "operational_cuts": {}, "old_vs_new_policy": {}, "policy_profiles": {},
        "run_completion": integration.get("run_completion"),
        "cut_coverage_checks": integration.get("cut_coverage_checks"),
        "network_temporal_noninterference": integration["network_size_diagnostic"],
        "operation_invariance": integration["operation_invariance"], "limitations": [
            "synthetic observations only; no predictive validity claim", "overlapping cuts are not independent samples",
            "network signals do not establish identity or fraud", "scores are not calibrated probabilities"]}

    profile_action_totals = {name: Counter() for name in ("STRICT", "BALANCED", "FLEXIBLE")}
    profile_reason_totals = {name: Counter() for name in ("STRICT", "BALANCED", "FLEXIBLE")}
    for size, item in cuts.items():
        profile_data = item["policy_simulation"]["profiles"]
        legacy = item["policy_simulation"]["legacy_v3_1_balanced_comparator"]
        current_balanced = profile_data["BALANCED"]["decisions"]
        old_decisions = legacy["decisions"]
        changed = {ref: {"legacy_v3_1": old_decisions[ref], "v3_2_balanced": current_balanced[ref]}
            for ref in old_decisions if old_decisions[ref] != current_balanced.get(ref)}
        old_counts, new_counts = dict(Counter(old_decisions.values())), dict(Counter(current_balanced.values()))
        integrated["old_vs_new_policy"][size] = {"evidence_fingerprint": item["source_fingerprint"],
            "legacy_policy": "resolution-policy-v3.1-freshness (high-priority+active-rule+HITL gate enabled)",
            "current_policy": config.RESOLUTION_POLICY_VERSION,
            "legacy_action_counts": old_counts, "current_balanced_action_counts": new_counts,
            "legacy_reason_counts": legacy["reason_counts"],
            "current_balanced_reason_counts": profile_data["BALANCED"]["decision_reason_counts"],
            "current_balanced_closure_blocker_counts": profile_data["BALANCED"]["closure_blocker_counts"],
            "changed_case_count": len(changed), "changed_cases": changed}
        for profile, pdata in profile_data.items():
            if profile not in profile_action_totals: continue
            profile_action_totals[profile].update(pdata["decisions"].values())
            profile_reason_totals[profile].update(pdata.get("decision_reason_counts", {}))
        dna_states = Counter()
        dna_reasons = Counter()
        dna_selected = Counter()
        dna_exclusions = Counter()
        for availability in item.get("availability_by_case", {}).values():
            dna = availability.get("fraud_dna", {})
            dna_states[dna.get("status", "MISSING")] += 1
            dna_reasons[dna.get("reason") or "no_reason"] += 1
            dna_selected[int(dna.get("selected_snapshot_count", 0))] += 1
            for reason, count in dna.get("excluded_by_reason", {}).items():
                if count: dna_exclusions[reason] += int(count)
        dna_report["cuts"][size] = {"cases": item["case_count"], "status_counts": dict(dna_states),
            "availability_reasons": dict(dna_reasons),
            "selected_snapshot_count_distribution": dict(sorted(dna_selected.items())),
            "exclusions": dict(dna_exclusions), "stability_by_window": item["dna_stability_diagnostics_by_window"],
            "baseline_from_prior_diagnostic": {"compatible_cases": 316, "case_cut_observations": 322,
                "rejected_cases_due_to_global_20_row_check": 6}}
        network = item["normal_auditor_network_persistence"]
        network_report["cuts"][size] = network
        integrated["operational_cuts"][size] = {"cases": item["case_count"],
            "categories": item["operations"]["categories"], "hitl_required": item["operations"]["hitl_required"],
            "priorities": item["operations"]["priorities"], "model_scores": item["operations"]["model_scores"],
            "rule_scores": item["operations"]["rule_scores"],
            "rule_case_frequency": item["operations"]["rule_case_frequency"],
            "critical_rule_cases": item["operations"]["critical_rule_cases"],
            "high_priority_active_rule_hitl_cases": item["operations"]["high_priority_active_rule_hitl_cases"],
            "elevated_primary_score_cases": item["operations"]["elevated_primary_score_cases"],
            "dna_profile_state_distribution": item["dna_profile_state_distribution"],
            "dna_evidence_freshness": item["dna_evidence_freshness"],
            "dna_coverage": dict(dna_states), "network": network,
            "network_case_coverage": {"available_cases": item["network_available_cases"],
                "case_count": item["case_count"],
                "availability_reasons": item["network_availability_reasons"],
                "validation_error_shapes": dict(Counter(
                    json.dumps(error, sort_keys=True)
                    for state in item.get("availability_by_case", {}).values()
                    for error in state.get("fraud_network", {}).get("validation_diagnostics", []))),
                "as_of_semantics": "strictly prior compatible snapshot required; unavailable cases are reported, not filled"},
            "snapshot_rows_read": item["rows_read"], "resolution_snapshot_elapsed_ms": item["snapshot_elapsed_ms"]}

    policy_independence["profiles"] = {
        profile: {"action_counts_across_overlapping_case_cut_observations": dict(counts),
            "decision_reason_counts_across_overlapping_case_cut_observations": dict(profile_reason_totals[profile]),
            "switch_require_escalation_for_high_priority_hitl": POLICY_PROFILES[profile]["conditions"][
                "require_escalation_for_high_priority_hitl"]}
        for profile, counts in profile_action_totals.items()}
    dna_report["coverage_comparison"] = {
        "prior_global_row_gate": {"compatible_case_cut_observations": 316, "total_case_cut_observations": 322,
            "rejected": 6, "cause": "unrelated accumulated snapshots were counted before entity/lineage/as-of filters"},
        "current_relevant_selection": {"available_case_cut_observations": sum(
            values["status_counts"].get("AVAILABLE", 0) for values in dna_report["cuts"].values()),
            "total_case_cut_observations": sum(values["cases"] for values in dna_report["cuts"].values()),
            "selection_bound": config.RESOLUTION_MAX_EVIDENCE_PER_RECOMMENDATION,
            "overflow_behavior": "explicit unavailable state; no silent truncation"}}
    network_report["comparison"] = {"old_full_aggregate_failure": {
        "status_by_cut": {size: value["legacy_aggregate_response_status"]
            for size, value in network_report["cuts"].items()},
        "reason_by_cut": {size: value["legacy_aggregate_response_reason"]
            for size, value in network_report["cuts"].items()}},
        "new_compact_response_bytes_by_cut": {size: value["compact_response_bytes"]
            for size, value in network_report["cuts"].items()},
        "complete_persisted_window_bytes_by_cut": {size: value["full_window_aggregate_bytes"]
            for size, value in network_report["cuts"].items()},
        "configured_response_cap_changed": False}
    for profile, pdata in cuts["27"]["policy_simulation"]["profiles"].items():
        if profile in {"STRICT", "BALANCED", "FLEXIBLE"}:
            integrated["policy_profiles"][profile] = {
                "switch_require_escalation_for_high_priority_hitl": pdata["snapshot"]["conditions"][
                    "require_escalation_for_high_priority_hitl"],
                "action_counts_by_cut": {size: value["policy_simulation"]["profiles"][profile]["counts"]
                    for size, value in cuts.items()},
                "decision_reason_counts_by_cut": {size: value["policy_simulation"]["profiles"][profile][
                    "decision_reason_counts"] for size, value in cuts.items()},
                "closure_blocker_counts_by_cut": {size: value["policy_simulation"]["profiles"][profile][
                    "closure_blocker_counts"] for size, value in cuts.items()},
                "reasons": {"verified_critical_rule": "critical_rule_evidence is a hard escalation",
                    "inherited_operational_priority_gate": "profile switch only; not counted as three separate risk sources",
                    "elevated_risk_evidence": "persisted primary model/rule score crosses existing operational threshold",
                    "material_contradiction": "unresolved material contradiction prevents closure",
                    "unresolved_noncritical_signals": "active noncritical rules without sufficient resolution context"}}
    return {
        "informes/resolution_policy_independence.json": policy_independence,
        "informes/dna_adapter_validation.json": dna_report,
        "informes/dna_stability_diagnostics.json": {"status": "OFFLINE_DETERMINISTIC",
            "frequency_metric_used": "daily_frequency observed same-calendar-day-prefix count compared to historical same-time prefix",
            "calendar_daily_frequency": "distribution-only; observed field intentionally unavailable and not used as an observed evaluation",
            "comparison_windows": "recent and prior non-overlapping equal-length periods; both divided by identical elapsed days",
            "stability_bands_unchanged": {"absolute_robust_z_max": 2.0, "absolute_relative_change_max": 0.20,
                "maximum_snapshot_age_days": config.RESOLUTION_DNA_MAX_AGE_DAYS},
            "missing_metric_semantics": "NOT_EVALUABLE; never treated as stable",
            "cuts": dna_report["cuts"]},
        "informes/network_compact_validation.json": network_report,
        "informes/resolution_integrated_comparison.json": integrated,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path, default=Path("data/synthetic/unified_fraud_v1_2"))
    parser.add_argument("--reports-dir", type=Path, default=Path("informes"))
    args = parser.parse_args()
    quality = run_quality(args.dataset)
    if quality["status"] != "PASS":
        raise SystemExit("Existing dataset quality checks failed; see generated quality object.")
    integration = run_integrated(args.dataset)
    reports = _reports(integration, quality)
    for name, payload in reports.items():
        _write(args.reports_dir / Path(name).name, payload)
    # Policy comparisons and all operational recommendations are now fixed. Only now open
    # the evaluator-only synthetic labels; they do not influence policy, evidence, or thresholds.
    evaluation, scenario, _ = evaluate_synthetic(args.dataset, integration)
    reports["informes/resolution_integrated_comparison.json"]["reserved_label_evaluation_after_policy_freeze"] = {
        "status": evaluation["status"], "case_cut_observations": evaluation["case_cut_observations"],
        "profiles": evaluation["profiles"], "limitations": evaluation["limitations"],
        "scenario_distribution": scenario["per_cut"]}
    _write(args.reports_dir / "resolution_integrated_comparison.json",
        reports["informes/resolution_integrated_comparison.json"])
    print(json.dumps({"quality": quality["status"], "integration": integration["status"],
        "reports": sorted(Path(name).name for name in reports)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
