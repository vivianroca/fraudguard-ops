from __future__ import annotations

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from fraudguard import config
from fraudguard.resolution_policy import (
    assess_case, build_policy_snapshot, make_recommendation, validate_generative_proposal,
)
from fraudguard.resolution_agent import ResolutionProposal
from fraudguard.schemas import ResolutionEvidence

UTC = timezone.utc


def _ev(ref, source, *, metrics=None, at=None):
    if source == "fraud_dna":
        metrics = {"profile_state": "ACTIVE", "observations": 100,
            "amount_evaluated": True, "frequency_evaluated": True,
            "amount_robust_z": 0.1, "frequency_robust_z": 0.1,
            "amount_scale_method": "mad", "frequency_scale_method": "mad",
            "amount_distribution_n": 50, "frequency_distribution_n": 50,
            "amount_change_ratio": 0.05, "frequency_change_ratio": 0.05,
            "comparison_period_days": 30, **(metrics or {})}
    return ResolutionEvidence(evidence_ref=ref, source=source,
        summary="synthetic controlled evidence", operational_run_id="a" * 12,
        case_ref="CASE-0001", observed_at=at, window=None, metrics=metrics or {},
        limitations=[], provenance="synthetic_test_fixture", component_version="test-v1")


def _fixture(*, active_rule=False, critical=False, hitl=False, score=0.1,
             include_mitigation=True, include_dna=True, contradiction=False):
    as_of = datetime(2026, 12, 6, tzinfo=UTC)
    case = {"case_ref": "CASE-0001", "operational_run_id": "a" * 12,
        "category": config.CAT_SEGUIMIENTO, "priority": "Baja", "model_score": score,
        "rule_score": score, "human_review": hitl, "rules": [
            {"rule_id": "R05"}] if active_rule else [], "as_of": as_of,
        "missing_fields": []}
    rows = [_ev("RES-EV-CASE-0001-SUMMARY", "operational_case"),
        _ev("RES-EV-CASE-0001-SCORES", "risk_model", metrics={"model_score": score,
            "rule_score": score}),
        _ev("RES-EV-CASE-0001-HITL", "human_review", metrics={"human_review_required": hitl})]
    rows.append(_ev("RES-EV-CASE-0001-RULE-01", "operational_rules",
        metrics={"rule_id": "R05", "critical_rule": critical}) if active_rule
        else _ev("RES-EV-CASE-0001-RULESET", "operational_rules", metrics={"active_rule_count": 0}))
    if include_mitigation:
        rows.append(_ev("RES-EV-CASE-0001-MITIGATION", "independent_case_mitigation",
            metrics={"verified": True}))
    if include_dna:
        rows.append(_ev("RES-EV-CASE-0001-DNA-01", "fraud_dna",
            metrics={"profile_state": "ACTIVE", "observations": 100,
                "frequency_observed_unit": "events_in_calendar_day_prefix",
                "frequency_elapsed_fraction": 1.0},
            at=as_of - timedelta(days=1)))
    if contradiction:
        rows.append(_ev("RES-EV-CASE-0001-CONFLICT", "risk_model",
            metrics={"material_contradiction": True}))
    availability = {name: {"status": "AVAILABLE"} for name in
        ("operational_case", "risk_model", "operational_rules", "human_review", "fraud_dna")}
    evidence = tuple(rows)
    policy = build_policy_snapshot(actor_ref="synthetic-analyst", profile="BALANCED")
    baseline = assess_case(case, evidence, availability, policy)
    return case, evidence, availability, policy, baseline


def _proposal(case, evidence, action, code, *, refs=None, rationale=None):
    return ResolutionProposal(case_ref=case["case_ref"], action=action,
        evidence_refs=refs if refs is not None else [item.evidence_ref for item in evidence],
        reason_code=code, rationale_codes=rationale or [])


def _validate(case, evidence, availability, policy, baseline, proposal):
    return validate_generative_proposal(proposal, case=case, evidence=evidence,
        availability=availability, deterministic=baseline, policy=policy)


def test_valid_proposal_enriches_baseline_and_safe_action_change():
    case, evidence, availability, policy, baseline = _fixture(active_rule=True, hitl=True)
    proposal = _proposal(case, evidence, "CONTINUE_INVESTIGATION", "signals_need_review",
        rationale=["rule_signal_requires_context"])
    decision = _validate(case, evidence, availability, policy, baseline, proposal)
    assert decision["status"] == "ACCEPTED"
    recommendation = make_recommendation(resolution_run_id="b"*32, operational_run_id="a"*12,
        case=case, evidence=evidence, availability=availability, trace_id="c"*32,
        policy=policy, proposal_decision=decision)
    assert recommendation.action == recommendation.deterministic_action == "CONTINUE_INVESTIGATION"
    assert recommendation.recommendation_origin == "GENERATIVE_ENRICHED"
    assert recommendation.generative_rationale
    assert recommendation.human_review_still_required

    case, evidence, availability, policy, baseline = _fixture(include_mitigation=False,
        include_dna=False)
    case["missing_fields"] = ["fraud_dna"]
    proposal = _proposal(case, evidence, "CONTINUE_INVESTIGATION", "information_gap",
        rationale=["information_gap_requires_review"])
    decision = _validate(case, evidence, availability, policy, baseline, proposal)
    assert baseline.action == "ABSTAIN" and decision["status"] == "ACCEPTED"
    changed = make_recommendation(resolution_run_id="b"*32, operational_run_id="a"*12,
        case=case, evidence=evidence, availability=availability, trace_id="c"*32,
        policy=policy, proposal_decision=decision)
    assert changed.action == "CONTINUE_INVESTIGATION"
    assert changed.recommendation_origin == "GENERATIVE_ACTION_CHANGED"


def test_closure_requires_policy_baseline_and_positive_fresh_evidence():
    case, evidence, availability, policy, baseline = _fixture(hitl=True)
    assert baseline.action == "CLOSURE_CANDIDATE", baseline.closure_blocker_codes
    decision = _validate(case, evidence, availability, policy, baseline,
        _proposal(case, evidence, "CLOSURE_CANDIDATE", "verified_mitigating_evidence",
                  rationale=["positive_mitigation_verified", "behavioral_profile_stable"]))
    assert decision["status"] == "ACCEPTED"
    # A low score with no positive evidence cannot create a closure recommendation.
    case, evidence, availability, policy, baseline = _fixture(include_mitigation=False, include_dna=False)
    rejected = _validate(case, evidence, availability, policy, baseline,
        _proposal(case, evidence, "CLOSURE_CANDIDATE", "verified_mitigating_evidence",
                  rationale=["positive_mitigation_verified"]))
    assert rejected["status"] == "REJECTED"
    assert "policy_does_not_admit_closure" in rejected["rejection_reasons"]


@pytest.mark.parametrize("case_kwargs,proposal_action,reason,rationale,expected", [
    ({"active_rule": True, "critical": True}, "CONTINUE_INVESTIGATION", "critical_rule_escalation",
     ["verified_critical_rule"], "verified_critical_rule_escalation_is_mandatory"),
    ({"active_rule": True, "contradiction": True}, "CLOSURE_CANDIDATE", "verified_mitigating_evidence",
     ["positive_mitigation_verified"], "material_contradiction_unresolved"),
    ({"active_rule": True}, "CONTINUE_INVESTIGATION", "signals_need_review",
     ["elevated_score_signal"], "rationale_code_not_supported:elevated_score_signal"),
])
def test_critical_contradictory_and_semantically_unsupported_proposals_rejected(
        case_kwargs, proposal_action, reason, rationale, expected):
    case, evidence, availability, policy, baseline = _fixture(**case_kwargs)
    decision = _validate(case, evidence, availability, policy, baseline,
        _proposal(case, evidence, proposal_action, reason, rationale=rationale))
    assert decision["status"] == "REJECTED"
    assert expected in decision["rejection_reasons"]


def test_forged_cross_case_or_future_dna_references_are_rejected():
    case, evidence, availability, policy, baseline = _fixture()
    forged = _proposal(case, evidence, "CLOSURE_CANDIDATE", "verified_mitigating_evidence",
        refs=["RES-EV-CASE-0002-MITIGATION"], rationale=["positive_mitigation_verified"])
    decision = _validate(case, evidence, availability, policy, baseline, forged)
    assert decision["status"] == "REJECTED"
    assert "evidence_reference_not_authorized" in decision["rejection_reasons"]
    future = _ev("RES-EV-CASE-0001-DNA-FUTURE", "fraud_dna",
        metrics={"profile_state": "ACTIVE", "observations": 100},
        at=case["as_of"] + timedelta(seconds=1))
    rows = (*evidence, future)
    proposal = _proposal(case, rows, "CLOSURE_CANDIDATE", "verified_mitigating_evidence",
        refs=[future.evidence_ref, "RES-EV-CASE-0001-MITIGATION"],
        rationale=["behavioral_profile_stable", "positive_mitigation_verified"])
    decision = _validate(case, rows, availability, policy, baseline, proposal)
    assert decision["status"] == "REJECTED"
    assert "rationale_code_not_supported:behavioral_profile_stable" in decision["rejection_reasons"]
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        ResolutionProposal.model_validate({**proposal.model_dump(), "reported_amount": 999999})


def test_evidence_journal_survives_derived_report_serialization_error(tmp_path):
    script = Path(__file__).resolve().parents[1] / "scripts/validate_resolution_live.py"
    spec = importlib.util.spec_from_file_location("resolution_live_harness", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    journal = module.EvidenceJournal(tmp_path / "capture.jsonl")
    journal.append({"event": "deterministic_baseline_checkpoint", "case_count": 1,
        "selected_labels_read": False})
    journal.append({"event": "mcp_tool_result", "tool": "get_selected_case_evidence",
        "tool_call_id": "synthetic-call-1", "status": "AVAILABLE",
        "result": {"evidence_refs": ["RES-EV-CASE-0001-SUMMARY"]}})
    before = journal.recover()
    with pytest.raises(TypeError, match="synthetic_report_serialization_failure"):
        module.derive_report(before, inject_error=True)
    after = journal.recover()
    assert after == before
    assert len(after) == 2
    assert after[-1]["result"]["evidence_refs"] == ["RES-EV-CASE-0001-SUMMARY"]
    assert journal.path.stat().st_mode & 0o777 == 0o600


def test_proposal_schema_and_validator_share_closed_code_contract():
    from pydantic import ValidationError
    from fraudguard.resolution_policy import (PROPOSAL_REASON_CODES, RATIONALE_CODES,
        PROPOSAL_REASON_CONTRACT, RATIONALE_CODE_CONTRACT, PROPOSAL_ACTION_CONTRACT)
    schema = ResolutionProposal.model_json_schema()
    definitions = schema.get("$defs", {})
    reason_enum = definitions["ProposalReasonCode"]["enum"]
    rationale_enum = definitions["ProposalRationaleCode"]["enum"]
    action_enum = definitions["ProposalAction"]["enum"]
    assert set(reason_enum) == set(PROPOSAL_REASON_CODES) == set(PROPOSAL_REASON_CONTRACT)
    assert set(rationale_enum) == set(RATIONALE_CODES) == set(RATIONALE_CODE_CONTRACT)
    assert set(action_enum) == set(PROPOSAL_ACTION_CONTRACT)
    case, evidence, *_ = _fixture(active_rule=True)
    with pytest.raises(ValidationError):
        _proposal(case, evidence, "CONTINUE_INVESTIGATION", "elevated_risk_evidence",
                  rationale=["information_gap_requires_review"])


def test_information_gap_rationale_is_rejected_when_no_gap_is_demonstrated():
    from types import SimpleNamespace
    case, evidence, availability, policy, baseline = _fixture(active_rule=True, score=0.95,
        contradiction=True)
    # Replay the sanitized F16-J2-LIVE-V3-RETRY proposal before typed schema enforcement.
    captured = SimpleNamespace(case_ref=case["case_ref"], action="PRIORITY_ESCALATION",
        evidence_refs=[item.evidence_ref for item in evidence],
        reason_code="elevated_risk_evidence", rationale_codes=["elevated_score_signal",
            "score_disagreement", "rule_signal_requires_context", "material_contradiction",
            "information_gap_requires_review", "insufficient_positive_evidence"])
    decision = validate_generative_proposal(captured, case=case, evidence=evidence,
        availability=availability, deterministic=baseline, policy=policy)
    assert decision["status"] == "REJECTED"
    assert "reason_code_not_allowlisted" in decision["rejection_reasons"]
    assert "rationale_code_not_supported:information_gap_requires_review" in decision["rejection_reasons"]
    assert "information_gap_requires_review" not in decision["applicable_rationale_codes"]
    assert "elevated_risk_signal" in decision["applicable_reason_codes"]


def test_supported_code_feedback_can_reserve_one_correction_without_resetting_budget():
    from fraudguard.resolution_agent import ResolutionBudget, _proposal_contract_feedback
    feedback = _proposal_contract_feedback({"CASE-0004": {"status": "REJECTED",
        "rejection_reasons": ["reason_code_not_allowlisted",
            "rationale_code_not_supported:information_gap_requires_review"],
        "applicable_reason_codes": ["elevated_risk_signal"],
        "applicable_rationale_codes": ["elevated_score_signal"]}})
    assert feedback and feedback["applicable_reason_codes"] == ["elevated_risk_signal"]
    assert "information_gap_requires_review" not in feedback["applicable_rationale_codes"]
    assert _proposal_contract_feedback({"CASE-0004": {"status": "REJECTED",
        "rejection_reasons": ["evidence_reference_not_authorized"],
        "applicable_reason_codes": ["elevated_risk_signal"],
        "applicable_rationale_codes": ["elevated_score_signal"]}}) is None
    budget = ResolutionBudget.create()
    budget.reserve_invocation({"messages": [{"role": "user", "content": "initial"}]},
        http_required=True, final_synthesis=True)
    budget.reserve_invocation({"messages": [{"role": "user", "content": "correct once"}]},
        http_required=True, final_synthesis=True, final_synthesis_correction=True)
    assert budget.logical_calls == 2
    assert budget.iterations == 2
    assert budget.reserved_http_requests == 2
    assert budget.final_synthesis_used and budget.final_synthesis_correction_used
    with pytest.raises(RuntimeError, match="resolution_final_synthesis_correction_unavailable"):
        budget.reserve_invocation({"messages": [{"role": "user", "content": "again"}]},
            http_required=True, final_synthesis=True, final_synthesis_correction=True)


def test_terminal_parser_contract_failure_has_safe_applicability_feedback():
    from fraudguard.resolution_agent import (ResolutionSynthesisContractError,
        _proposal_parse_contract_feedback)
    case, evidence, availability, policy, baseline = _fixture(active_rule=True,
        score=0.95, contradiction=True)
    payload = {"proposals": [{"case_ref": case["case_ref"], "action": "PRIORITY_ESCALATION",
        "evidence_refs": [item.evidence_ref for item in evidence],
        "reason_code": "elevated_risk_evidence", "rationale_codes": [
            "elevated_score_signal", "score_disagreement", "rule_signal_requires_context",
            "material_contradiction", "information_gap_requires_review",
            "insufficient_positive_evidence"]}]}
    error = ResolutionSynthesisContractError([
        {"loc": ("proposals", 0, "reason_code"), "type": "enum", "input": "DO_NOT_LOG"}], payload)
    feedback = _proposal_parse_contract_feedback(error, batch_refs={case["case_ref"]},
        evidence_by_case={case["case_ref"]: evidence}, case_by_ref={case["case_ref"]: case},
        availability={case["case_ref"]: availability}, assessments={case["case_ref"]: baseline},
        policy=policy)
    assert feedback is not None
    assert "reason_code_not_allowlisted" in feedback["error_codes"]
    assert "elevated_risk_signal" in feedback["applicable_reason_codes"]
    assert "information_gap_requires_review" not in feedback["applicable_rationale_codes"]
    assert error.safe_errors == [{"loc": ["proposals", 0, "reason_code"], "type": "enum"}]
