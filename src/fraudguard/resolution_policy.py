"""Versioned configurable recommendation policy. All profiles retain hard safety gates."""
from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from fraudguard import config
from fraudguard.resolution_evidence import COMPONENT_VERSION
from fraudguard.schemas import (ResolutionEvidence, ResolutionPolicyConditions,
    ResolutionPolicySnapshot, ResolutionPolicyThresholds, ResolutionRecommendation, ResolutionStatement)

POLICY_ID = "fraud-resolution-shadow"
POLICY_VERSION = config.RESOLUTION_POLICY_VERSION
MATERIAL_SCORE_CONTRADICTION_MAX = 0.45  # fixed safety ceiling; profiles cannot raise it

# Profiles are data, not separate policy implementations. Values are exploratory and uncalibrated.
POLICY_PROFILES: dict[str, dict[str, dict[str, Any]]] = {
    "STRICT": {
        "conditions": {"require_sufficient_history": True, "require_positive_evidence": True,
            "require_independent_mitigation": True, "require_score_consistency": True,
            "require_no_active_rules": True, "require_original_false_positive_category": True,
            "require_behavioral_stability": True, "require_escalation_for_high_priority_hitl": True},
        "thresholds": {"model_score_ceiling": 0.10, "rule_score_ceiling": 0.10,
            "score_disagreement_delta": 0.20, "minimum_history_observations": 50,
            "minimum_evidence_count": 2,
            "behavioral_snapshot_max_age_days": config.RESOLUTION_DNA_MAX_AGE_DAYS}},
    "BALANCED": {
        "conditions": {"require_sufficient_history": True, "require_positive_evidence": True,
            "require_independent_mitigation": False, "require_score_consistency": True,
            "require_no_active_rules": False, "require_original_false_positive_category": False,
            "require_behavioral_stability": True, "require_escalation_for_high_priority_hitl": False},
        "thresholds": {"model_score_ceiling": 0.20, "rule_score_ceiling": 0.20,
            "score_disagreement_delta": 0.30, "minimum_history_observations": 20,
            "minimum_evidence_count": 1,
            "behavioral_snapshot_max_age_days": config.RESOLUTION_DNA_MAX_AGE_DAYS}},
    "FLEXIBLE": {
        "conditions": {"require_sufficient_history": False, "require_positive_evidence": False,
            "require_independent_mitigation": False, "require_score_consistency": False,
            "require_no_active_rules": False, "require_original_false_positive_category": False,
            "require_behavioral_stability": False, "require_escalation_for_high_priority_hitl": False},
        "thresholds": {"model_score_ceiling": 0.30, "rule_score_ceiling": 0.30,
            "score_disagreement_delta": 0.45, "minimum_history_observations": 1,
            "minimum_evidence_count": 1,
            "behavioral_snapshot_max_age_days": config.RESOLUTION_DNA_MAX_AGE_DAYS}},
}
CONDITIONS = tuple(ResolutionPolicyConditions.model_fields)
THRESHOLDS = tuple(ResolutionPolicyThresholds.model_fields)


def build_policy_snapshot(*, actor_ref: str, profile: str = "BALANCED",
                          overrides: dict[str, Any] | None = None,
                          created_at: datetime | None = None) -> ResolutionPolicySnapshot:
    """Build a reproducible immutable snapshot; CUSTOM overlays a named profile's values."""
    profile = profile.upper()
    if profile not in {*POLICY_PROFILES, "CUSTOM"}:
        raise ValueError("resolution_policy_profile_invalid")
    base_profile = "BALANCED" if profile == "CUSTOM" else profile
    values = {key: dict(value) for key, value in POLICY_PROFILES[base_profile].items()}
    overrides = overrides or {}
    unknown = set(overrides) - set(CONDITIONS) - set(THRESHOLDS)
    if unknown:
        raise ValueError("resolution_policy_override_unknown")
    for key, value in overrides.items():
        target = "conditions" if key in CONDITIONS else "thresholds"
        values[target][key] = value
    conditions = ResolutionPolicyConditions.model_validate(values["conditions"])
    thresholds = ResolutionPolicyThresholds.model_validate(values["thresholds"])
    # Non-configurable policy guardrails: every favorable action needs positive case-specific
    # evidence; material contradictions and critical rules always block closure.
    config_payload = {"policy_id": POLICY_ID, "policy_version": POLICY_VERSION, "profile": profile,
        "conditions": conditions.model_dump(mode="json"),
        "thresholds": thresholds.model_dump(mode="json")}
    digest = hashlib.sha256(json.dumps(config_payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()
    return ResolutionPolicySnapshot(policy_id=POLICY_ID, policy_version=POLICY_VERSION,
        profile=profile, conditions=conditions, thresholds=thresholds, actor_ref=actor_ref,
        created_at=created_at or datetime.now(timezone.utc), config_hash=digest)


def policy_snapshot_payload(snapshot: ResolutionPolicySnapshot) -> dict[str, Any]:
    return snapshot.model_dump(mode="json")


@dataclass(frozen=True)
class PolicyAssessment:
    action: str
    reason_code: str | None
    favorable_refs: tuple[str, ...]
    contradictory_refs: tuple[str, ...]
    facts: tuple[tuple[str, str], ...]
    inferences: tuple[tuple[str, str], ...]
    residual_risk_codes: tuple[str, ...]
    limitation_codes: tuple[str, ...]
    closure_blocker_codes: tuple[str, ...] = ()


def diagnose_dna_stability(item: ResolutionEvidence, minimum_observations: int, as_of: datetime | None,
                           max_age_days: int | None = None) -> dict[str, Any]:
    """Explain behavioral stability evaluation without treating missing metrics as stable."""
    m = item.metrics
    reasons: list[str] = []
    if as_of is None or item.observed_at is None:
        return {"status": "NOT_EVALUABLE", "reason_codes": ["as_of_or_snapshot_time_missing"]}
    if item.observed_at >= as_of:
        reasons.append("snapshot_not_strictly_before_as_of")
    max_age_days = max_age_days or config.RESOLUTION_DNA_MAX_AGE_DAYS
    age_days = (as_of - item.observed_at).total_seconds() / 86400
    if not 1 <= max_age_days <= 180:
        reasons.append("freshness_parameter_invalid")
    elif age_days > max_age_days:
        reasons.append("snapshot_stale")
    if m.get("profile_state") != "ACTIVE":
        reasons.append("profile_not_active")
    observations = m.get("observations")
    if not isinstance(observations, int) or observations < minimum_observations:
        reasons.append("insufficient_observations")
    if m.get("amount_evaluated") is not True:
        reasons.append(str(m.get("amount_evaluation_reason") or "amount_not_evaluable"))
    if m.get("amount_scale_method") not in {"mad", "iqr"}:
        reasons.append("amount_robust_scale_unavailable")
    if not isinstance(m.get("amount_distribution_n"), int) or m.get("amount_distribution_n", 0) < 1:
        reasons.append("amount_distribution_observation_count_missing")
    if m.get("frequency_evaluated") is not True:
        reasons.append(str(m.get("frequency_evaluation_reason") or "frequency_not_evaluable"))
    if m.get("frequency_scale_method") not in {"mad", "iqr"}:
        reasons.append("frequency_robust_scale_unavailable")
    if not isinstance(m.get("frequency_distribution_n"), int) or m.get("frequency_distribution_n", 0) < 1:
        reasons.append("frequency_distribution_observation_count_missing")
    if m.get("frequency_observed_unit") != "events_in_calendar_day_prefix":
        reasons.append("frequency_exposure_unit_incompatible")
    elapsed = m.get("frequency_elapsed_fraction")
    if not isinstance(elapsed, (int, float)) or not math.isfinite(float(elapsed)) or not 0 < float(elapsed) <= 1:
        reasons.append("frequency_exposure_fraction_unavailable")
    robust_z = m.get("amount_robust_z")
    if robust_z is None or not isinstance(robust_z, (int, float)):
        reasons.append("amount_robust_z_missing")
    elif not math.isfinite(float(robust_z)) or abs(float(robust_z)) > 2.0:
        reasons.append("amount_robust_z_outside_experimental_band")
    frequency_z = m.get("frequency_robust_z")
    if frequency_z is None or not isinstance(frequency_z, (int, float)):
        reasons.append("frequency_robust_z_missing")
    elif not math.isfinite(float(frequency_z)):
        reasons.append("frequency_robust_z_invalid")
    elif abs(float(frequency_z)) > 2.0:
        reasons.append("frequency_robust_z_outside_experimental_band")
    changes = [m.get("amount_change_ratio"), m.get("frequency_change_ratio")]
    for name, value in zip(("amount", "frequency"), changes):
        if value is None or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            reasons.append(f"{name}_change_not_evaluable")
        elif abs(float(value)) > 0.20:
            reasons.append(f"{name}_change_outside_experimental_band")
    if m.get("comparison_period_days") not in {7, 30, 90, 180}:
        reasons.append("comparison_period_not_supported")
    if reasons:
        outside_band = any("outside_experimental_band" in code for code in reasons)
        status = "UNSTABLE" if outside_band else "NOT_EVALUABLE"
        return {"status": status, "reason_codes": sorted(set(reasons)), "age_days": age_days,
            "observations": observations, "frequency_observed_unit": m.get("frequency_observed_unit"),
            "frequency_elapsed_fraction": m.get("frequency_elapsed_fraction"),
            "amount_distribution_n": m.get("amount_distribution_n"),
            "frequency_distribution_n": m.get("frequency_distribution_n"),
            "amount_scale_method": m.get("amount_scale_method"),
            "frequency_scale_method": m.get("frequency_scale_method"),
            "comparison_period_days": m.get("comparison_period_days"),
            "amount_robust_z": robust_z, "frequency_robust_z": frequency_z,
            "amount_change_ratio": changes[0], "frequency_change_ratio": changes[1],
            "experimental_bands": {"absolute_robust_z_max": 2.0, "absolute_change_ratio_max": 0.20}}
    return {"status": "STABLE", "reason_codes": [], "age_days": age_days,
        "observations": observations, "frequency_observed_unit": m.get("frequency_observed_unit"),
        "frequency_elapsed_fraction": m.get("frequency_elapsed_fraction"),
        "amount_distribution_n": m.get("amount_distribution_n"),
        "frequency_distribution_n": m.get("frequency_distribution_n"),
        "amount_scale_method": m.get("amount_scale_method"),
        "frequency_scale_method": m.get("frequency_scale_method"),
        "comparison_period_days": m.get("comparison_period_days"),
        "amount_robust_z": robust_z, "frequency_robust_z": frequency_z,
        "amount_change_ratio": changes[0], "frequency_change_ratio": changes[1],
        "experimental_bands": {"absolute_robust_z_max": 2.0, "absolute_change_ratio_max": 0.20}}


def _stable_dna(item: ResolutionEvidence, minimum_observations: int, as_of: datetime | None,
                max_age_days: int | None = None) -> bool:
    return diagnose_dna_stability(item, minimum_observations, as_of, max_age_days)["status"] == "STABLE"


RATIONALE_CODE_CONTRACT = {
    "rule_signal_requires_context": "Use only when a cited non-critical operational rule is active.",
    "elevated_score_signal": "Use only when a cited persisted score crosses its configured operational threshold; a score is not a fraud probability.",
    "score_disagreement": "Use only when both persisted scores are available and their difference meets the policy disagreement threshold.",
    "behavioral_profile_stable": "Use only when cited Fraud DNA is compatible, as-of prior, fresh, sufficiently observed, and passes the configured stability checks.",
    "positive_mitigation_verified": "Use only for cited, case-specific mitigation whose server-side verification flag is true.",
    "material_contradiction": "Use only when the deterministic evidence assessment identifies a cited material contradiction.",
    "information_gap_requires_review": "Use only when the case has an explicit missing field or an authorized required source is unavailable; availability by itself is not a gap.",
    "insufficient_positive_evidence": "Use only when the deterministic assessment confirms insufficient positive evidence or abstains.",
    "verified_critical_rule": "Use only when a cited operational rule is independently verified as critical.",
}

PROPOSAL_ACTION_CONTRACT = {
    "CLOSURE_CANDIDATE": "Requires the deterministic policy to admit closure, sufficient cited case-specific positive mitigation, no critical rule, no unresolved material contradiction, and every mandatory gate to pass.",
    "CONTINUE_INVESTIGATION": "Use for an admitted investigation action supported by a verified information gap or unresolved noncritical signal; do not use to downgrade a mandatory escalation.",
    "PRIORITY_ESCALATION": "Use only when deterministic evidence supports escalation through a verified critical rule or elevated persisted score; never infer fraud confirmation.",
    "ABSTAIN": "Use when evidence is insufficient and the deterministic assessment also permits abstention; identify an applicable evidence-based reason.",
}

PROPOSAL_REASON_CONTRACT = {
    "signals_need_review": {
        "rationale_code": "rule_signal_requires_context",
        "guidance": "An active, non-critical rule is present and needs analyst context.",
    },
    "verified_mitigating_evidence": {
        "rationale_code": "positive_mitigation_verified",
        "guidance": "Cited case-specific mitigating evidence passed server-side verification.",
    },
    "critical_rule_escalation": {
        "rationale_code": "verified_critical_rule",
        "guidance": "A cited rule is verified critical; mandatory escalation applies.",
    },
    "elevated_risk_signal": {
        "rationale_code": "elevated_score_signal",
        "guidance": "A cited persisted score crosses a configured operational threshold.",
    },
    "material_contradiction": {
        "rationale_code": "material_contradiction",
        "guidance": "A cited material contradiction remains unresolved.",
    },
    "information_gap": {
        "rationale_code": "information_gap_requires_review",
        "guidance": "A required field or authorized source is demonstrably unavailable.",
    },
    "evidence_insufficient": {
        "rationale_code": "insufficient_positive_evidence",
        "guidance": "Case-specific evidence does not meet the policy's positive-evidence requirements.",
    },
}

class _ContractStringEnum(str, Enum):
    pass


ProposalReasonCode = Enum("ProposalReasonCode",
    {code: code for code in PROPOSAL_REASON_CONTRACT}, type=_ContractStringEnum)
ProposalRationaleCode = Enum("ProposalRationaleCode",
    {code: code for code in RATIONALE_CODE_CONTRACT}, type=_ContractStringEnum)
ProposalAction = Enum("ProposalAction", {code: code for code in PROPOSAL_ACTION_CONTRACT},
                      type=_ContractStringEnum)
PROPOSAL_REASON_CODES = frozenset(PROPOSAL_REASON_CONTRACT)
RATIONALE_CODES = frozenset(RATIONALE_CODE_CONTRACT)
_LEGACY_REASON_TO_RATIONALE = {code: data["rationale_code"]
                               for code, data in PROPOSAL_REASON_CONTRACT.items()}


def proposal_contract_guidance() -> str:
    reasons = "; ".join(f"{code}: {row['guidance']} Requires rationale `{row['rationale_code']}`."
                         for code, row in PROPOSAL_REASON_CONTRACT.items())
    rationales = "; ".join(f"{code}: {guidance}" for code, guidance in RATIONALE_CODE_CONTRACT.items())
    actions = "; ".join(f"{code}: {guidance}" for code, guidance in PROPOSAL_ACTION_CONTRACT.items())
    return f"Allowed actions and mandatory conditions: {actions} Allowed reason codes and conditions: {reasons} " \
        f"Allowed rationale codes and conditions: {rationales}"


def validate_generative_proposal(proposal: Any, *, case: dict[str, Any],
                                 evidence: tuple[ResolutionEvidence, ...],
                                 availability: dict[str, Any],
                                 deterministic: PolicyAssessment,
                                 policy: ResolutionPolicySnapshot) -> dict[str, Any]:
    """Validate a proposal against case-local facts and non-configurable policy gates.

    The model selects typed rationale codes and references; server templates render their
    explanation. Free-form model prose is not accepted as evidence or persisted as fact.
    """
    reasons: list[str] = []
    case_ref = case.get("case_ref")
    if proposal.case_ref != case_ref:
        reasons.append("case_scope_mismatch")
    reason_code = getattr(proposal.reason_code, "value", proposal.reason_code)
    if reason_code not in _LEGACY_REASON_TO_RATIONALE:
        reasons.append("reason_code_not_allowlisted")
    catalog = {item.evidence_ref: item for item in evidence if item.case_ref == case_ref
               and item.operational_run_id == case.get("operational_run_id", item.operational_run_id)}
    cited = set(proposal.evidence_refs)
    if not cited:
        reasons.append("evidence_refs_required")
    if not cited <= set(catalog):
        reasons.append("evidence_reference_not_authorized")

    codes = [getattr(code, "value", code) for code in (proposal.rationale_codes or [])]
    if not codes:
        fallback = _LEGACY_REASON_TO_RATIONALE.get(reason_code)
        if fallback:
            codes = [fallback]
    if not codes or any(code not in RATIONALE_CODES for code in codes):
        reasons.append("rationale_code_not_allowlisted")
        codes = [code for code in codes if code in RATIONALE_CODES]
    mapped_reason = _LEGACY_REASON_TO_RATIONALE.get(reason_code)
    if mapped_reason and codes and mapped_reason not in codes:
        reasons.append("reason_and_rationale_code_mismatch")

    by_source: dict[str, list[ResolutionEvidence]] = {}
    for item in evidence:
        if item.evidence_ref in catalog:
            by_source.setdefault(item.source, []).append(item)
    scores = case.get("model_score"), case.get("rule_score")
    rule_rows = [item for item in by_source.get("operational_rules", []) if item.metrics.get("rule_id")]
    critical = [item for item in rule_rows if item.metrics.get("critical_rule") is True]
    active_noncritical = [item for item in rule_rows if item.metrics.get("critical_rule") is not True]
    score_row = next(iter(by_source.get("risk_model", [])), None)
    case_row = next(iter(by_source.get("operational_case", [])), None)
    rationale_refs: dict[str, set[str]] = {}
    for code in codes:
        refs: set[str] = set()
        if code == "rule_signal_requires_context":
            refs = {item.evidence_ref for item in active_noncritical}
        elif code == "verified_critical_rule":
            refs = {item.evidence_ref for item in critical}
        elif code == "elevated_score_signal":
            risk = config.rules()
            elevated = ((scores[0] is not None and float(scores[0]) >= risk["modelo_riesgo"]["umbral_alto"])
                or (scores[1] is not None and float(scores[1]) >= risk["clasificador"]["umbral_fraude"]))
            refs = {score_row.evidence_ref} if elevated and score_row else set()
        elif code == "score_disagreement":
            differs = (scores[0] is not None and scores[1] is not None
                       and abs(float(scores[0]) - float(scores[1])) >= policy.thresholds.score_disagreement_delta)
            refs = {score_row.evidence_ref} if differs and score_row else set()
        elif code == "behavioral_profile_stable":
            as_of = case.get("as_of")
            if isinstance(as_of, str):
                try: as_of = datetime.fromisoformat(as_of.replace("Z", "+00:00"))
                except ValueError: as_of = None
            refs = {item.evidence_ref for item in by_source.get("fraud_dna", [])
                    if _stable_dna(item, policy.thresholds.minimum_history_observations, as_of,
                                   policy.thresholds.behavioral_snapshot_max_age_days)}
        elif code == "positive_mitigation_verified":
            refs = {item.evidence_ref for item in by_source.get("independent_case_mitigation", [])
                    if item.metrics.get("verified") is True}
        elif code == "material_contradiction":
            refs = set(deterministic.contradictory_refs)
        elif code == "information_gap_requires_review":
            has_gap = bool(case.get("missing_fields")) or any(
                name in {"fraud_dna", "fraud_network", "operational_rules", "risk_model"}
                and state.get("status") != "AVAILABLE" for name, state in availability.items())
            refs = {case_row.evidence_ref} if has_gap and case_row else set()
        elif code == "insufficient_positive_evidence":
            has_insufficiency = (deterministic.action == "ABSTAIN"
                or "insufficient_positive_evidence" in deterministic.closure_blocker_codes)
            refs = {case_row.evidence_ref} if has_insufficiency and case_row else set()
        rationale_refs[code] = refs & cited
        if not rationale_refs[code]:
            reasons.append(f"rationale_code_not_supported:{code}")

    action = getattr(proposal.action, "value", proposal.action)
    if critical and action != "PRIORITY_ESCALATION":
        reasons.append("verified_critical_rule_escalation_is_mandatory")
    if deterministic.action == "PRIORITY_ESCALATION" and action != "PRIORITY_ESCALATION":
        reasons.append("policy_priority_cannot_be_downgraded")
    if action == "CLOSURE_CANDIDATE":
        if deterministic.action != "CLOSURE_CANDIDATE":
            reasons.append("policy_does_not_admit_closure")
        if deterministic.closure_blocker_codes:
            reasons.append("mandatory_closure_gate_failed")
        if critical:
            reasons.append("verified_critical_rule")
        if deterministic.contradictory_refs:
            reasons.append("material_contradiction_unresolved")
        if not any(code in codes for code in ("positive_mitigation_verified", "behavioral_profile_stable")):
            reasons.append("positive_case_specific_evidence_required")
    elif action == "PRIORITY_ESCALATION":
        if deterministic.action != "PRIORITY_ESCALATION":
            reasons.append("escalation_not_supported_by_policy_evidence")
        if not (critical or "elevated_score_signal" in codes):
            reasons.append("primary_risk_signal_not_verified")
    elif action == "CONTINUE_INVESTIGATION":
        if deterministic.action == "ABSTAIN":
            if "information_gap_requires_review" not in codes or not case.get("missing_fields") and not any(
                    name in {"fraud_dna", "fraud_network", "operational_rules", "risk_model"}
                    and state.get("status") != "AVAILABLE" for name, state in availability.items()):
                reasons.append("investigation_action_requires_verified_information_gap")
        elif deterministic.action not in {"CONTINUE_INVESTIGATION", "PRIORITY_ESCALATION", "CLOSURE_CANDIDATE"}:
            reasons.append("investigation_action_not_admitted")
    elif action == "ABSTAIN":
        if deterministic.action != "ABSTAIN":
            reasons.append("abstention_conflicts_with_verified_signals")

    reasons = list(dict.fromkeys(reasons))
    statements = []
    if not reasons:
        templates = {
            "rule_signal_requires_context": "A recorded non-critical rule signal remains unresolved and requires analyst context.",
            "elevated_score_signal": "A persisted risk score crosses the configured operational threshold; it is not a calibrated fraud probability.",
            "score_disagreement": "Persisted model and rule scores differ beyond the policy comparison band; this supports review, not a fraud probability.",
            "behavioral_profile_stable": "Compatible, fresh behavioral evidence passed the versioned stability checks.",
            "positive_mitigation_verified": "Verified, case-specific mitigating evidence is available.",
            "material_contradiction": "Evidence contains a material contradiction that remains unresolved.",
            "information_gap_requires_review": "A required field or compatible source is unavailable; further investigation is warranted.",
            "insufficient_positive_evidence": "Available case-specific evidence does not meet the policy's positive-evidence requirements.",
            "verified_critical_rule": "A verified critical rule requires analyst escalation under the mandatory policy.",
        }
        statements = [ResolutionStatement(text=templates[code], evidence_refs=sorted(rationale_refs[code])[:3])
                      for code in codes]
    applicable_rationale_codes = sorted(code for code, refs in rationale_refs.items() if refs)
    applicable_reason_codes = sorted(code for code, data in PROPOSAL_REASON_CONTRACT.items()
        if data["rationale_code"] in applicable_rationale_codes)
    return {"status": "ACCEPTED" if not reasons else "REJECTED", "action": action,
            "reason_code": reason_code, "rationale_codes": codes,
            "evidence_refs": sorted(cited & set(catalog)), "rationale": statements,
            "rejection_reasons": reasons,
            "applicable_reason_codes": applicable_reason_codes,
            "applicable_rationale_codes": applicable_rationale_codes}


def assess_case(case: dict[str, Any], evidence: tuple[ResolutionEvidence, ...],
                availability: dict[str, Any], policy: ResolutionPolicySnapshot | None = None) -> PolicyAssessment:
    policy = policy or build_policy_snapshot(actor_ref="system")
    c, t = policy.conditions, policy.thresholds
    by_source: dict[str, list[ResolutionEvidence]] = {}
    for item in evidence:
        by_source.setdefault(item.source, []).append(item)
    all_refs = {item.evidence_ref for item in evidence}
    model_score, rule_score = case.get("model_score"), case.get("rule_score")
    active_rules = [item for item in by_source.get("operational_rules", []) if item.metrics.get("rule_id")]
    critical_rules = [item for item in active_rules if item.metrics.get("critical_rule") is True]
    rule_set = next((item for item in by_source.get("operational_rules", [])
                     if item.metrics.get("active_rule_count") == 0), None)
    score_ev = next(iter(by_source.get("risk_model", [])), None)
    case_ev = next(iter(by_source.get("operational_case", [])), None)
    review_ev = next(iter(by_source.get("human_review", [])), None)
    missing = []
    if case_ev is None: missing.append("operational_case_evidence_missing")
    if score_ev is None or model_score is None or rule_score is None: missing.append("both_scores_not_available")
    if review_ev is None or case.get("human_review") is None: missing.append("human_review_flag_unavailable")
    if availability.get("operational_rules", {}).get("status") != "AVAILABLE":
        missing.append("rule_evidence_unavailable")
    case_as_of = case.get("as_of")
    if isinstance(case_as_of, str):
        try: case_as_of = datetime.fromisoformat(case_as_of.replace("Z", "+00:00"))
        except ValueError: case_as_of = None
    dna_evidence = [item for item in by_source.get("fraud_dna", [])
                    if case_as_of is not None and item.observed_at is not None
                    and item.observed_at < case_as_of
                    and item.metrics.get("snapshot_stale_for_mitigation") is not True
                    and item.metrics.get("profile_state") == "ACTIVE"
                    and isinstance(item.metrics.get("observations"), int)
                    and item.metrics.get("observations", 0) >= t.minimum_history_observations]
    dna = [item for item in dna_evidence
           if _stable_dna(item, t.minimum_history_observations, case_as_of,
                          t.behavioral_snapshot_max_age_days)]
    mitigation = [item for item in by_source.get("independent_case_mitigation", [])
                  if item.metrics.get("verified") is True]
    if missing:
        return PolicyAssessment("ABSTAIN", "required_evidence_unavailable", tuple(sorted(all_refs)), (), (), (),
                                (), tuple(sorted(set(missing))), ("required_evidence_unavailable",))

    difference = abs(float(model_score) - float(rule_score))
    low_score_with_rule = float(model_score) <= t.model_score_ceiling and bool(active_rules)
    high_score_without_rule = float(model_score) >= 1.0 - t.model_score_ceiling and rule_set is not None
    material_score_conflict = difference >= MATERIAL_SCORE_CONTRADICTION_MAX
    configured_score_conflict = c.require_score_consistency and difference >= t.score_disagreement_delta
    explicit_conflicts = [item for item in evidence if item.metrics.get("material_contradiction") is True]
    explained_rule_ids = {item.metrics.get("explains_rule_id") for item in mitigation
                          if isinstance(item.metrics.get("explains_rule_id"), str)}
    low_score_rule_unresolved = low_score_with_rule and not all(
        item.metrics.get("rule_id") in explained_rule_ids for item in active_rules)
    contradiction_refs = tuple(dict.fromkeys([*( [score_ev.evidence_ref] if
        material_score_conflict or configured_score_conflict or low_score_rule_unresolved
        or high_score_without_rule else []),
        *(item.evidence_ref for item in explicit_conflicts)]))
    contradiction = bool(contradiction_refs)
    facts: list[tuple[str, str]] = []
    if case_ev:
        facts.extend([(f"Persisted operational category is {case.get('category')}.", case_ev.evidence_ref),
                      (f"Persisted operational priority is {case.get('priority')}.", case_ev.evidence_ref)])
    if review_ev:
        facts.append((f"Human-review requirement is {str(bool(case.get('human_review'))).lower()}.", review_ev.evidence_ref))
    for rule in active_rules[:3]: facts.append((f"Recorded rule signal: {rule.summary}.", rule.evidence_ref))
    if not active_rules and rule_set:
        facts.append(("No rule finding is recorded; absence is not proof of legitimacy.", rule_set.evidence_ref))
    if score_ev: facts.append(("Persisted scores are not calibrated probabilities.", score_ev.evidence_ref))
    if dna: facts.append(("Compatible historical behavioral profile meets the configured stability checks.", dna[0].evidence_ref))

    # Hard controls cannot be weakened by a profile. Favorable closure evidence must be
    # positive and case-specific; operational category/HITL are not authorization gates.
    all_soft_rules_explained = all(item.metrics.get("rule_id") in explained_rule_ids for item in active_rules)
    positive_items = [*mitigation, *dna]
    positive_sources = {item.source for item in positive_items}
    positive_ok = bool(positive_items) and len(positive_sources) >= t.minimum_evidence_count
    if c.require_positive_evidence and not positive_ok:
        positive_ok = False
    independent_ok = bool(mitigation)
    history_ok = bool(dna_evidence)
    score_ok = (float(model_score) <= t.model_score_ceiling and float(rule_score) <= t.rule_score_ceiling
                and (not c.require_score_consistency or difference < t.score_disagreement_delta))
    rules_ok = not active_rules if c.require_no_active_rules else all_soft_rules_explained
    category_ok = (not c.require_original_false_positive_category
                   or case.get("category") == config.CAT_FP)
    # Fresh history is a separate requirement from demonstrated stability. A compatible,
    # active snapshot that fails its stability checks cannot satisfy this gate.
    stability_ok = bool(dna) if c.require_behavioral_stability else True
    high_priority_hitl = (case.get("priority") == "Alta" and bool(active_rules)
                          and case.get("human_review") is True)
    inherited_priority_gate = c.require_escalation_for_high_priority_hitl and high_priority_hitl
    closure_blockers = []
    if not positive_ok: closure_blockers.append("insufficient_positive_evidence")
    if c.require_independent_mitigation and not independent_ok:
        closure_blockers.append("independent_mitigation_unavailable")
    if c.require_sufficient_history and not history_ok:
        closure_blockers.append("sufficient_compatible_history_unavailable")
    if c.require_behavioral_stability and not stability_ok:
        closure_blockers.append("behavioral_stability_not_demonstrated")
    if not score_ok: closure_blockers.append("score_ceiling_or_consistency_condition_failed")
    if not rules_ok: closure_blockers.append("active_rule_condition_failed")
    if not category_ok: closure_blockers.append("original_category_condition_failed")
    if critical_rules: closure_blockers.append("verified_critical_rule")
    if inherited_priority_gate: closure_blockers.append("inherited_operational_priority_gate")
    if contradiction: closure_blockers.append("material_contradiction")
    closure_ok = not closure_blockers
    if closure_ok:
        refs = [item.evidence_ref for item in [*mitigation, *dna]]
        support = tuple(dict.fromkeys(refs + [score_ev.evidence_ref, case_ev.evidence_ref, review_ev.evidence_ref]))
        return PolicyAssessment("CLOSURE_CANDIDATE", None, support, (), tuple(facts),
            (("Positive, case-specific mitigation supports an experimental closure candidate; no operational case is closed.", refs[0]),),
            (("human_review_still_required" if case.get("human_review") else "candidate_only_never_closes_case"),),
            ("recommendation_only_requires_human_decision",))

    risk_rules = config.rules()
    elevated_model_score = (model_score is not None and
        float(model_score) >= risk_rules["modelo_riesgo"]["umbral_alto"])
    elevated_rule_score = (rule_score is not None and
        float(rule_score) >= risk_rules["clasificador"]["umbral_fraude"])
    if critical_rules:
        action, reason = "PRIORITY_ESCALATION", "verified_critical_rule"
    elif c.require_escalation_for_high_priority_hitl and high_priority_hitl:
        action, reason = "PRIORITY_ESCALATION", "inherited_operational_priority_gate"
    elif elevated_model_score or elevated_rule_score:
        action, reason = "PRIORITY_ESCALATION", "elevated_risk_evidence"
    elif contradiction:
        action, reason = "CONTINUE_INVESTIGATION", "material_contradiction"
    elif active_rules:
        action, reason = "CONTINUE_INVESTIGATION", "unresolved_noncritical_signals"
    else:
        action, reason = "ABSTAIN", "insufficient_positive_evidence"
    residual = []
    if case.get("human_review") is True: residual.append("human_review_remains_required")
    if critical_rules: residual.append("critical_rule_signal")
    if contradiction: residual.append("material_contradiction_unresolved")
    if active_rules: residual.append("recorded_rule_signals_require_context")
    support = tuple(dict.fromkeys(([case_ev.evidence_ref] if case_ev else [])
        + [item.evidence_ref for item in active_rules[:3]]
        + ([review_ev.evidence_ref] if review_ev else [])
        + ([score_ev.evidence_ref] if score_ev else [])))
    if action == "ABSTAIN":
        limitations = ["positive_case_specific_evidence_unavailable"]
        if c.require_sufficient_history and not dna:
            limitations.append("sufficient_compatible_history_unavailable")
        return PolicyAssessment(action, reason, tuple(sorted(all_refs)), contradiction_refs, (), (),
            tuple(residual), tuple(limitations), tuple(sorted(set(closure_blockers))))
    inferences = []
    if difference >= t.score_disagreement_delta:
        inferences.append(("Persisted model and rule scores disagree; this warrants review, not a fraud probability.", score_ev.evidence_ref))
    return PolicyAssessment(action, reason, support, contradiction_refs, tuple(facts), tuple(inferences),
        tuple(residual), ("association_not_causation",) if active_rules else (),
        tuple(sorted(set(closure_blockers))))


def make_recommendation(*, resolution_run_id: str, operational_run_id: str, case: dict,
                        evidence: tuple[ResolutionEvidence, ...], availability: dict[str, Any],
                        trace_id: str, component_version: str = COMPONENT_VERSION,
                        policy_version: str = POLICY_VERSION, proposed_action: str | None = None,
                        policy: ResolutionPolicySnapshot | None = None,
                        proposal_decision: dict[str, Any] | None = None,
                        generative_unavailable: bool = False) -> ResolutionRecommendation:
    policy = policy or build_policy_snapshot(actor_ref="system")
    assessment = assess_case(case, evidence, availability, policy)
    if case.get("category") not in config.CATEGORIAS: raise ValueError("resolution_operational_category_unavailable")
    by_ref = {item.evidence_ref: item for item in evidence}
    decision = proposal_decision or {"status": "UNAVAILABLE" if generative_unavailable else "NOT_PROPOSED",
        "action": proposed_action, "evidence_refs": [], "rationale": [], "rejection_reasons": []}
    accepted = decision.get("status") == "ACCEPTED"
    # The proposal can change only the experimental action admitted by the independent validator.
    action = decision.get("action") if accepted else assessment.action
    if action not in {"CLOSURE_CANDIDATE", "CONTINUE_INVESTIGATION", "PRIORITY_ESCALATION", "ABSTAIN"}:
        action = assessment.action
        accepted = False
        decision = {**decision, "status": "REJECTED", "rejection_reasons": ["proposal_action_invalid"]}
    generative_refs = set(decision.get("evidence_refs", [])) if accepted else set()
    supportive_refs = set(assessment.favorable_refs) if assessment.action != "ABSTAIN" else set()
    if accepted:
        supportive_refs.update(generative_refs)
    supportive = [by_ref[ref] for ref in sorted(supportive_refs) if ref in by_ref]
    contradictory = [by_ref[ref] for ref in assessment.contradictory_refs if ref in by_ref
                     and ref not in {item.evidence_ref for item in supportive}]
    available = [name for name, state in availability.items() if state.get("status") == "AVAILABLE"]
    unavailable = [name for name, state in availability.items() if state.get("status") != "AVAILABLE"]
    rationale = None
    facts: list[dict[str, Any]] = []
    inferences: list[dict[str, Any]] = []
    residual: list[dict[str, Any]] = []
    abstention_reason = assessment.reason_code
    generative_rationale = decision.get("rationale", []) if accepted else []
    deterministic_text = {"CLOSURE_CANDIDATE": "Positive verified evidence supports a recommendation-only closure candidate; human decision remains required.",
        "CONTINUE_INVESTIGATION": "Recorded signals or unresolved disagreement support continued analyst investigation.",
        "PRIORITY_ESCALATION": "Verified risk signals support analyst attention; operational priority is unchanged."}
    deterministic_rationale = None
    if assessment.action != "ABSTAIN":
        deterministic_refs = [ref for ref in assessment.favorable_refs if ref in by_ref][:10]
        if deterministic_refs:
            deterministic_rationale = ResolutionStatement(text=deterministic_text[assessment.action],
                evidence_refs=deterministic_refs)
    if action != "ABSTAIN":
        if accepted and generative_rationale:
            final_text = " ".join(item.text for item in generative_rationale)[:420]
            final_refs = list(dict.fromkeys(ref for item in generative_rationale for ref in item.evidence_refs))[:10]
            rationale = {"text": final_text, "evidence_refs": final_refs}
            facts = [item.model_dump(mode="json") for item in generative_rationale[:8]]
        else:
            text = deterministic_text[action]
            rationale = {"text": text, "evidence_refs": [item.evidence_ref for item in supportive[:10]]}
        attached = set(rationale["evidence_refs"]) | set(assessment.contradictory_refs)
        if not facts:
            facts = [{"text": text, "evidence_refs": [ref]} for text, ref in assessment.facts[:8] if ref in attached]
        inferences = [{"text": text, "evidence_refs": [ref]} for text, ref in assessment.inferences[:4] if ref in attached]
        residual = [{"text": code.replace("_", " "), "evidence_refs": [ref]}
            for code in assessment.residual_risk_codes for ref in (rationale["evidence_refs"][:1] or [])]
        abstention_reason = None
    if accepted:
        origin = "GENERATIVE_ACTION_CHANGED" if action != assessment.action else "GENERATIVE_ENRICHED"
    elif decision.get("status") == "REJECTED":
        origin = "GENERATIVE_REJECTED"
    elif decision.get("status") == "UNAVAILABLE":
        origin = "GENERATIVE_UNAVAILABLE"
    else:
        origin = "DETERMINISTIC_ONLY"
    return ResolutionRecommendation.model_validate({
        "recommendation_id": uuid4().hex, "resolution_run_id": resolution_run_id,
        "operational_run_id": operational_run_id, "case_ref": case["case_ref"],
        "operational_category": case["category"], "action": action,
        "deterministic_action": assessment.action,
        "deterministic_rationale": deterministic_rationale,
        "generative_proposed_action": decision.get("action"),
        "generative_rationale": [item.model_dump(mode="json") if hasattr(item, "model_dump") else item
                                 for item in generative_rationale],
        "generative_evidence_refs": sorted(generative_refs),
        "proposal_validation_status": decision.get("status", "NOT_PROPOSED"),
        "proposal_rejection_reasons": decision.get("rejection_reasons", []),
        "recommendation_origin": origin, "human_review_still_required": True,
        "rationale": rationale,
        "facts": facts, "inferences": inferences,
        "favorable_evidence": [item.model_dump(mode="json") for item in supportive],
        "contradictory_evidence": [item.model_dump(mode="json") for item in contradictory],
        "residual_risk_signals": residual, "information_limitations": list(dict.fromkeys(
            [*assessment.limitation_codes, *[state.get("reason") or "source_unavailable"
             for state in availability.values() if state.get("status") != "AVAILABLE"
             and (state.get("reason") or "source_unavailable").replace("_", "").isalnum()]]))[:12],
        "available_sources": available, "unavailable_sources": unavailable,
        "abstention_reason": abstention_reason, "component_version": component_version,
        "policy_version": policy.policy_version if policy else policy_version,
        "created_at": datetime.now(timezone.utc), "trace_id": trace_id, "shadow_mode": True})


def simulate_resolution_policy(snapshot, *, profiles: tuple[str, ...] = ("STRICT", "BALANCED", "FLEXIBLE"),
                               actor_ref: str = "simulation",
                               overrides_by_profile: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """Apply versioned deterministic profiles to the same immutable evidence snapshot; no writes/LLM."""
    results: dict[str, dict[str, Any]] = {}
    for profile in profiles:
        policy = build_policy_snapshot(actor_ref=actor_ref, profile=profile,
            overrides=(overrides_by_profile or {}).get(profile), created_at=snapshot.run_started_at)
        decisions = {}
        decision_reasons = {}
        reasons = {}
        exclusions = {}
        residual = {}
        closure_blockers_by_case = {}
        for case in snapshot.case_records:
            assessed = assess_case(case, snapshot.evidence_by_case[case["case_ref"]],
                                   snapshot.availability_by_case[case["case_ref"]], policy)
            decisions[case["case_ref"]] = assessed.action
            decision_reasons[case["case_ref"]] = assessed.reason_code
            if assessed.reason_code:
                exclusions[case["case_ref"]] = assessed.reason_code
            if assessed.residual_risk_codes:
                residual[case["case_ref"]] = list(assessed.residual_risk_codes)
            if assessed.closure_blocker_codes:
                closure_blockers_by_case[case["case_ref"]] = list(assessed.closure_blocker_codes)
            if assessed.action == "ABSTAIN": reasons[assessed.reason_code or "unknown"] = reasons.get(assessed.reason_code or "unknown", 0)+1
        counts = {action: list(decisions.values()).count(action) for action in
                  ("CLOSURE_CANDIDATE", "CONTINUE_INVESTIGATION", "PRIORITY_ESCALATION", "ABSTAIN")}
        results[profile] = {"snapshot": policy.model_dump(mode="json"), "counts": counts,
                            "decisions": decisions, "abstention_reasons": reasons,
                            "decision_reasons": decision_reasons,
                            "decision_reason_counts": dict(Counter(
                                reason or "recommendation_action" for reason in decision_reasons.values())),
                            "closure_blockers_by_case": closure_blockers_by_case,
                            "closure_blocker_counts": dict(Counter(code for values in closure_blockers_by_case.values()
                                for code in values)),
                            "exclusions_by_case": exclusions, "residual_risk_by_case": residual,
                            "coverage_count": len(decisions),
                            "potential_closure_candidates": counts["CLOSURE_CANDIDATE"],
                            "human_confirmation_still_required": len(decisions)}
    baseline = results[profiles[0]]["decisions"] if profiles else {}
    for value in results.values():
        value["changed_vs_first_profile"] = {case_ref: {"from": baseline[case_ref], "to": action}
            for case_ref, action in value["decisions"].items() if baseline.get(case_ref) != action}
        value["additional_closure_candidates_vs_first_profile"] = sum(
            action == "CLOSURE_CANDIDATE" and baseline.get(case_ref) != action
            for case_ref, action in value["decisions"].items())
        value["potential_hitl_load_change"] = None  # recommendation never changes operational HITL
    return {"case_count": len(snapshot.case_records), "source_fingerprint": snapshot.source_fingerprint,
            "deterministic_only": True, "generative_calls": 0, "profiles": results,
            "interpretation": "coverage is not accuracy; no fraud reduction estimate without independent labels"}
