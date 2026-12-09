from __future__ import annotations

import asyncio

from fraudguard.investigator import Investigator, SimulatedPlanner
from fraudguard.investigator_service import render_investigation_result


def _case_context():
    unavailable = {"status": "UNAVAILABLE", "evidence_refs": []}
    return {"case_alias": "CASE-0001", "entity_aliases": [], "tools": {
        "get_case": {"status": "AVAILABLE", "evidence_refs": ["CASE-EV-0000"]},
        "get_case_evidence": {"status": "AVAILABLE", "evidence_refs": ["CASE-EV-0001"]},
        **{name: unavailable for name in ("get_behavior_profile", "get_behavior_changes",
            "get_network_metrics", "get_shared_entities", "get_entity_neighborhood",
            "get_community", "find_relationship_path")},
        "get_data_availability": {"status": "AVAILABLE", "evidence_refs": []},
    }}


def test_greeting_is_conversational_and_does_not_call_mcp():
    async def run():
        result = await Investigator(planner=SimulatedPlanner([[
            {"id": "final", "name": "__final__", "arguments": {"status": "ANSWERED",
             "intent": "CONVERSATIONAL", "topics": ["CONVERSATION"],
             "evidence_refs": [], "limitation_codes": []}}]])).investigate(
                question="Hola", context=_case_context(), role="analista")
        assert result["status"] == "CONVERSATIONAL"
        assert result["consulted_tools"] == []
        assert result["budget"]["tool_calls"] == 0
    asyncio.run(run())


def test_out_of_scope_and_unauthorized_actions_do_not_read_operational_data():
    async def run(intent, status):
        planner = SimulatedPlanner([[{"id": "final", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": intent, "topics": ["OUT_OF_SCOPE" if intent ==
                "OUT_OF_SCOPE" else "UNAUTHORIZED_ACTION"], "evidence_refs": [], "limitation_codes": []}}]])
        result = await Investigator(planner=planner).investigate(question="Solicitud válida",
            context=_case_context(), role="analista")
        assert result["status"] == status
        assert not result["consulted_tools"]
    asyncio.run(run("OUT_OF_SCOPE", "OUT_OF_SCOPE"))
    asyncio.run(run("UNAUTHORIZED_ACTION", "UNAUTHORIZED_ACTION"))


def test_no_data_intent_suppresses_even_a_model_tool_call():
    async def run():
        planner = SimulatedPlanner([[{"id": "unexpected-read", "name": "get_case_evidence",
            "arguments": {"case_ref": "CASE-0001", "intent": "OUT_OF_SCOPE"}}]])
        result = await Investigator(planner=planner).investigate(question="Capital de Italia?",
            context=_case_context(), role="analista")
        assert result["status"] == "OUT_OF_SCOPE"
        assert result["consulted_tools"] == []
        assert result["budget"]["tool_calls"] == 0
    asyncio.run(run())


def test_execution_renderer_is_focus_specific_and_never_returns_generic_summary():
    aggregate = {"status": "AVAILABLE", "case_count": 27,
        "rule_frequency": [{"rule_id": "R06", "count": 6}],
        "priority_distribution": {},
        "human_review": {"required": 13, "percentage": 48.148148},
        "evidence_refs": ["RUN-EV-AGG-0001"]}
    result = {"status": "EVIDENCE_BACKED", "findings": ["RUN-EV-AGG-0001"],
        "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY", "HITL_LOAD"], "claims": [],
        "consulted_tools": [{"tool": "get_execution_summary", "result": aggregate}]}
    catalog = {"RUN-EV-AGG-0001": {"source": "case", "summary": "aggregate",
        "case_count": 27, "rule_frequency": '[{"rule_id":"R06","name":null,"count":6}]',
        "priority_distribution": "{}",
        "human_review_required": 13, "human_review_percentage": 48.148148}}
    status, answer, findings = render_investigation_result(result, {}, catalog)
    assert status == "ANSWERED"
    assert "R06 (6)" in answer and "13 casos" in answer
    assert "prioridades" not in answer.lower()
    assert findings[0]["evidence_ref"] == "RUN-EV-AGG-0001"
    result["topics"] = ["CASE_EVIDENCE"]
    assert render_investigation_result(result, {}, catalog)[0] == "INSUFFICIENT"


def test_synthesis_claim_must_be_cited_and_numbers_must_match_evidence():
    result = {"status": "EVIDENCE_BACKED", "findings": ["RUN-EV-AGG-0001"],
        "intent": "ANALYSIS", "topics": ["HITL_LOAD"], "consulted_tools": [
            {"tool": "get_execution_summary", "result": {"status": "AVAILABLE",
                "evidence_refs": ["RUN-EV-AGG-0001"], "case_count": 27,
                "rule_frequency": [], "priority_distribution": {},
                "human_review": {"required": 13, "percentage": 48.15}}}],
        "claims": [{"kind": "FACT", "topics": ["HITL_LOAD"],
            "evidence_refs": ["RUN-EV-AGG-0001"], "text": "13 of 27 cases need review."}]}
    catalog = {"RUN-EV-AGG-0001": {"source": "case", "summary": "aggregate",
        "human_review_required": 13, "human_review_percentage": 48.15, "case_count": 27,
        "rule_frequency": "[]", "priority_distribution": "{}"}}
    assert render_investigation_result(result, {}, catalog)[0] == "ANSWERED"
    result["claims"][0]["text"] = "14 of 27 cases need review."
    status, answer, findings = render_investigation_result(result, {}, catalog)
    assert status == "ANSWERED" and "13 casos" in answer and "14" not in answer
    assert result["validated_claims"] == [] and result["rendered_response_mode"] == "DETERMINISTIC_VERIFIED"
    assert "irrelevant_or_unsupported_claims_omitted" in result["synthesis_limitations"]
    assert findings[0]["evidence_ref"] == "RUN-EV-AGG-0001"
    result["claims"][0]["text"] = "13 of 27 cases need review."
    result["claims"][0]["evidence_refs"] = ["RUN-EV-FAKE-99"]
    assert render_investigation_result(result, {}, catalog)[0] == "INSUFFICIENT"


def test_nonblocking_analytical_caveat_does_not_turn_complete_description_partial():
    result = {"status": "EVIDENCE_BACKED", "findings": ["RUN-EV-AGG-0001"],
        "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"], "consulted_tools": [
            {"tool": "get_execution_summary", "result": {"status": "AVAILABLE",
                "evidence_refs": ["RUN-EV-AGG-0001"], "case_count": 27,
                "rule_frequency": [{"rule_id": "R06", "count": 6}],
                "priority_distribution": {}, "human_review": {"required": 13, "percentage": 48.15}}}],
        "claims": [{"kind": "FACT", "topics": ["RULE_FREQUENCY"],
            "evidence_refs": ["RUN-EV-AGG-0001"], "text": "R06 appeared in 6 cases."}],
        "synthesis_limitations": ["no_fraud_conclusion"]}
    catalog = {"RUN-EV-AGG-0001": {"source": "case", "summary": "aggregate",
        "case_count": 27, "rule_frequency": '[{"rule_id":"R06","count":6}]',
        "priority_distribution": "{}"}}
    assert render_investigation_result(result, {}, catalog)[0] == "ANSWERED"
    result["synthesis_limitations"] = ["evidence_missing"]
    assert render_investigation_result(result, {}, catalog)[0] == "PARTIAL"


def test_irrelevant_valid_claims_do_not_poison_a_relevant_answer():
    result = {"status": "EVIDENCE_BACKED", "findings": ["RUN-EV-AGG-0001"],
        "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"], "consulted_tools": [
            {"tool": "get_execution_summary", "result": {"evidence_refs": ["RUN-EV-AGG-0001"],
                "case_count": 27, "rule_frequency": [{"rule_id": "R06", "count": 6}],
                "human_review": {"required": 13, "percentage": 48.15}}}],
        "claims": [
            {"kind": "FACT", "topics": ["RULE_FREQUENCY"],
             "evidence_refs": ["RUN-EV-AGG-0001"], "text": "R06 appeared in 6 cases."},
            {"kind": "RECOMMENDATION", "topics": ["POLICY_DOCUMENTATION"],
             "evidence_refs": ["RUN-EV-AGG-0001"], "text": "Review the unrelated policy."},
        ]}
    catalog = {"RUN-EV-AGG-0001": {"source": "case", "summary": "aggregate",
        "case_count": 27, "human_review_required": 13, "human_review_percentage": 48.15,
        "rule_frequency": '[{"rule_id":"R06","count":6}]', "priority_distribution": "{}"}}
    status, answer, _ = render_investigation_result(result, {}, catalog)
    assert status == "PARTIAL" and "R06 appeared in 6 cases." in answer
    assert "unrelated policy" not in answer
    assert len(result["validated_claims"]) == 1


def test_conversation_signatures_bind_user_scope_and_transcript():
    from fraudguard.investigator_conversation import (issue_continuity_token,
        scope_fingerprint, verify_continuity_token)
    analyst, scope = scope_fingerprint("a" * 12, ["CASE-0001"], all_cases=False,
        excluded=[], analyst_subject="synthetic-analyst")
    history = [{"role": "assistant", "content": "synthetic prior answer", "evidence_refs": []}]
    signed_context = issue_continuity_token(conversation_id="b" * 32, analyst=analyst,
        scope=scope, history=history, turn_count=1)
    assert verify_continuity_token(signed_context, conversation_id="b" * 32, analyst=analyst,
        scope=scope, history=history) == 1
    try:
        verify_continuity_token(signed_context, conversation_id="b" * 32, analyst=analyst,
            scope="different", history=history)
    except ValueError:
        pass
    else:
        raise AssertionError("cross-scope conversation token was accepted")


def _priority_transition_fixture(monkeypatch):
    import json
    import asyncio
    import fraudguard.investigator_service as service
    from fraudguard import config

    run = {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}
    rows = [
        {"cliente_id": "synthetic-only-a", "categoria": "Follow-up", "prioridad": "High",
         "hallazgos": json.dumps([{"regla_id": "R05", "nombre": "Amount deviation", "evidencia": "Z=4"}]),
         "score_modelo": .8, "score_reglas": .5, "n_tx": 2, "escalado_humano": True},
        {"cliente_id": "synthetic-only-b", "categoria": "Follow-up", "prioridad": "Normal",
         "hallazgos": "[]", "score_modelo": .2, "score_reglas": .1, "n_tx": 1, "escalado_humano": False},
    ]
    monkeypatch.setattr(service, "_ordered_run_cases", lambda *_: (run, rows))
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 6)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 6)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 4)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 6)
    context, _, _ = service.build_execution_context(object(), run["run_id"])
    planner = SimulatedPlanner([
        [{"id": "priority", "name": "get_execution_priority_candidates",
          "arguments": {"limit": 2, "intent": "RECOMMENDATION"}}],
        [{"id": "details", "name": "get_execution_case_details",
          "arguments": {"case_refs": ["CASE-0001"], "intent": "ANALYSIS"}}],
        [{"id": "final", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": "RECOMMENDATION",
            "topics": ["PRIORITIZATION", "CASE_EVIDENCE"],
            "evidence_refs": ["RUN-EV-PRIORITY-0002", "CMP-EV-CASE-0001"],
            "limitation_codes": []}}],
    ])
    result = asyncio.run(Investigator(planner=planner).investigate(
        question="¿Qué casos debería priorizar como analista y qué evidencia respalda esa recomendación?",
        context=context, role="analista"))
    return result, planner


def test_reproduce_planner_action_intent_transition_during_prioritization(monkeypatch):
    """After the fix, action intent may evolve while the user goal remains fixed."""
    result, _ = _priority_transition_fixture(monkeypatch)
    assert result["status"] == "EVIDENCE_BACKED", {"limitations": result.get("limitations"),
        "consulted": [{"tool": item.get("tool"), "refs": item.get("result", {}).get("evidence_refs"),
                       "status": item.get("result", {}).get("status")}
                      for item in result.get("consulted_tools", [])],
        "findings": result.get("findings"),
        "intent": result.get("intent")}
    assert result["intent"] == "RECOMMENDATION"
    assert [item["tool"] for item in result["consulted_tools"]] == [
        "get_execution_priority_candidates", "get_execution_case_details"]
    assert result["limitations"] == []
    assert result["findings"] == ["CMP-EV-CASE-0001", "RUN-EV-PRIORITY-0002"]


def test_terminal_goal_intent_mismatch_gets_one_bounded_recovery(monkeypatch):
    """A mismatched terminal intent gets one repair without re-running MCP tools."""
    import json
    import asyncio
    import fraudguard.investigator_service as service
    from fraudguard import config

    run = {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}
    rows = [{"cliente_id": "synthetic-only", "categoria": "Follow-up", "prioridad": "High",
        "hallazgos": json.dumps([{"regla_id": "R05", "nombre": "Amount deviation", "evidencia": "Z=4"}]),
        "score_modelo": .8, "score_reglas": .5, "n_tx": 2, "escalado_humano": True}]
    monkeypatch.setattr(service, "_ordered_run_cases", lambda *_: (run, rows))
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 5)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 5)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 3)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 5)
    context, _, _ = service.build_execution_context(object(), run["run_id"])
    planner = SimulatedPlanner([
        [{"id": "priority", "name": "get_execution_priority_candidates",
          "arguments": {"limit": 1, "intent": "RECOMMENDATION"}}],
        [{"id": "wrong-final", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": "ANALYSIS", "topics": ["PRIORITIZATION"],
            "evidence_refs": ["RUN-EV-PRIORITY-0001"], "limitation_codes": []}}],
        [{"id": "repaired-final", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": "RECOMMENDATION", "topics": ["PRIORITIZATION"],
            "evidence_refs": ["RUN-EV-PRIORITY-0001"], "limitation_codes": []}}],
    ])
    result = asyncio.run(Investigator(planner=planner).investigate(
        question="¿Qué casos debería priorizar?", context=context, role="analista"))
    assert result["status"] == "EVIDENCE_BACKED", {"limitations": result.get("limitations"),
        "consulted": result.get("consulted_tools"), "findings": result.get("findings"),
        "intent": result.get("intent")}
    assert result["intent"] == "RECOMMENDATION"
    assert result["budget"]["tool_calls"] == 1
    assert result["budget"]["logical_calls"] == 3
    assert result["findings"] == ["RUN-EV-PRIORITY-0001"]
