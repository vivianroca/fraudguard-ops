from __future__ import annotations

import asyncio
import json
import httpx
import pytest
from pydantic import ValidationError

from fraudguard.investigator import (Investigator, OpenRouterToolPlanner, SimulatedPlanner,
                                    TOOL_NAMES, _scope_tool_names, validate_tool_call_batch)
from fraudguard.investigator_compare import summarize_execution_records


class _Audit:
    run_id = "a" * 32

    def __init__(self):
        self.rows = {}
        self.emitted = 0

    def begin(self, *_args, **_kwargs):
        pass

    def log_tool(self, *_args):
        pass

    def finish(self, *_args, **_kwargs):
        pass

    def record_http_telemetry(self, *_args):
        pass

    def begin_http_request(self, _run, _invocation, _agent, _model, sequence):
        self.rows[sequence] = None
        return sequence

    def mark_http_request_emitted(self, row_id):
        self.emitted += 1
        self.rows[row_id] = "emitted"

    def finish_http_request(self, row_id, status_code, _latency, _error, emitted=True):
        self.rows[row_id] = {"status_code": status_code, "emitted": emitted}


def _full_run_context():
    records = [{"case_ref": "CASE-0001", "category": "Follow-up", "priority": "High",
        "model_score": 0.7, "rule_score": 0.4, "transaction_count": 3,
        "human_review": True, "rules": [{"rule_id": "R06", "name": "Synthetic rule"}],
        "missing_fields": []}]
    summary = summarize_execution_records(records)
    return {"case_alias": "RUN-EXECUTION", "case_aliases": [], "execution_scope": True,
        "case_records": records, "execution_summary": summary, "run_as_of": "2026-01-01T00:00:00Z",
        "target_entity_alias": "", "entity_aliases": [],
        "tools": {"get_execution_summary": summary,
                  "get_execution_case_details": {"status": "AVAILABLE", "evidence_refs": []},
                  "get_execution_priority_candidates": {"status": "AVAILABLE", "evidence_refs": []}}}


def test_catalog_is_filtered_by_scope_and_available_sources(monkeypatch):
    full_names = _scope_tool_names(_full_run_context(), set(TOOL_NAMES))
    assert full_names == {"get_execution_summary", "get_execution_case_details",
                          "get_execution_priority_candidates"}

    compare = {"case_aliases": ["CASE-0001", "CASE-0002"], "tools": {
        "get_selected_case_summaries": {}, "compare_selected_cases": {},
        "get_selected_case_evidence": {}}}
    assert _scope_tool_names(compare, set(TOOL_NAMES)) == set(compare["tools"])

    single = {"case_aliases": [], "tools": {
        "get_case": {}, "get_case_evidence": {},
        "get_behavior_profile": {}, "get_behavior_changes": {},
        "get_network_metrics": {}, "get_shared_entities": {},
        "get_data_availability": {"fraud_dna": "AVAILABLE", "fraud_network": "SOURCE_UNAVAILABLE",
                                  "fraud_memory": "UNAVAILABLE"}}}
    assert _scope_tool_names(single, set(TOOL_NAMES)) == {
        "get_case", "get_case_evidence", "get_data_availability",
        "get_behavior_profile", "get_behavior_changes", "get_network_metrics",
        "get_shared_entities"}


def test_openrouter_roundtrip_uses_assistant_and_correlated_tool_message(monkeypatch):
    async def run():
        requests = []

        async def handler(request):
            body = json.loads(request.content)
            requests.append(body)
            if len(requests) == 1:
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "call_exact_001", "type": "function", "function": {
                        "name": "get_execution_summary", "arguments": json.dumps({"intent": "ANALYSIS"})}}]}
                finish = "tool_calls"
            else:
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "final_exact_002", "type": "function", "function": {
                        "name": "__final__", "arguments": json.dumps({
                            "status": "ANSWERED", "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"],
                            "evidence_refs": ["RUN-EV-AGG-0001"],
                            "limitation_codes": []})}}]}
                finish = "tool_calls"
            return httpx.Response(200, json={"id": f"offline-{len(requests)}",
                "object": "chat.completion", "created": 1, "model": "deepseek/deepseek-v4.1-flash-1017",
                "system_fingerprint": "offline-test",
                "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                "usage": {"prompt_tokens": 40, "completion_tokens": 12, "total_tokens": 52}},
                request=request)

        from fraudguard import config
        monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-test-key")
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_OUTPUT_TOKENS", 400)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_INPUT_BYTES_UTF8", 20_000)
        audit = _Audit()
        planner = OpenRouterToolPlanner(async_transport=httpx.MockTransport(handler))
        result = await Investigator(planner=planner, audit=audit, max_input_bytes=20_000).investigate(
            question="¿Qué reglas aparecen con mayor frecuencia y qué porcentaje de casos requiere revisión humana?",
            context=_full_run_context(), role="analista", investigation_id="f" * 32)

        assert result["status"] == "EVIDENCE_BACKED", result
        assert result["findings"] == ["RUN-EV-AGG-0001"]
        assert len(requests) == 2 and audit.emitted == 2
        first, second = requests
        assert [message["role"] for message in first["messages"]] == ["system", "user"]
        assert {tool["function"]["name"] for tool in first["tools"]} == {
            "get_execution_summary", "get_execution_case_details",
            "get_execution_priority_candidates", "__final__"}
        final_tool = next(tool["function"] for tool in first["tools"]
                          if tool["function"]["name"] == "__final__")
        assert final_tool.get("strict") is True, final_tool
        assert set(final_tool["parameters"]["required"]) == {
            "status", "intent", "topics", "evidence_refs", "limitation_codes"}
        assert final_tool["parameters"]["additionalProperties"] is False
        assert first["tool_choice"] == "auto"
        assert "parallel_tool_calls" not in first
        assert [message["role"] for message in second["messages"]] == [
            "system", "user", "assistant", "tool"]
        assistant, tool = second["messages"][-2:]
        assert assistant["tool_calls"][0]["id"] == "call_exact_001"
        assert tool["tool_call_id"] == "call_exact_001"
        assert json.loads(tool["content"])["evidence_refs"] == ["RUN-EV-AGG-0001"]
        assert "history" not in json.loads(second["messages"][1]["content"])
        assert all(row["provider"]["zdr"] is True and
                   row["provider"]["allow_fallbacks"] is False for row in requests)

    asyncio.run(run())


def test_invalid_provider_batch_executes_no_tool_calls(monkeypatch):
    class ProviderBatchPlanner:
        async def plan(self, _question, _tools, _history):
            return [
                {"id": "batch-valid-01", "name": "get_execution_summary",
                 "arguments": {"intent": "ANALYSIS"}, "source": "provider_tool_call"},
                {"id": "batch-invalid-02", "name": "get_case",
                 "arguments": {"intent": "ANALYSIS", "case_ref": "CASE-0001"},
                 "source": "provider_tool_call"},
            ]
    result = asyncio.run(Investigator(planner=ProviderBatchPlanner(), audit=_Audit(),
        max_input_bytes=20_000).investigate(question="Summarize the full execution",
            context=_full_run_context(), role="analista", investigation_id="a" * 32))
    assert result["status"] == "INSUFFICIENT"
    assert result["limitations"] == ["tool_or_arguments_invalid", "unauthorized_tool_attempt"]
    assert result["budget"]["tool_calls"] == 0


def test_real_f16c5b_terminal_fixture_is_rejected_strictly():
    from pathlib import Path
    from fraudguard.schemas import InvestigatorDraft

    fixture = json.loads((Path(__file__).parent / "fixtures" /
                          "investigator_terminal_f16c5b.json").read_text())
    with pytest.raises(ValidationError) as exc_info:
        InvestigatorDraft.model_validate(fixture)
    errors = exc_info.value.errors(include_input=False)
    assert {(tuple(error["loc"]), error["type"]) for error in errors} == {
        (("limitation_codes",), "missing"), (("intent",), "missing"),
        (("topics",), "missing"), (("answer",), "extra_forbidden"),
        (("details",), "extra_forbidden")}
    assert all("input" not in error for error in errors)


@pytest.mark.parametrize("draft", [
    {"status": "ANSWERED", "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"],
     "evidence_refs": ["RUN-EV-AGG-0001"], "limitation_codes": []},
    {"status": "INSUFFICIENT", "intent": "INSUFFICIENT", "topics": ["OTHER"], "evidence_refs": [],
     "limitation_codes": ["insufficient_verified_evidence"]},
])
def test_terminal_contract_accepts_only_valid_answered_or_insufficient(draft):
    from fraudguard.schemas import InvestigatorDraft

    assert InvestigatorDraft.model_validate(draft).model_dump() == draft


def test_invalid_text_terminal_gets_one_format_repair_without_repeating_mcp(monkeypatch):
    async def run():
        requests = []
        mcp_calls = []
        valid = {"status": "ANSWERED", "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"],
                 "evidence_refs": ["RUN-EV-AGG-0001"],
                 "limitation_codes": []}

        async def handler(request):
            body = json.loads(request.content)
            requests.append(body)
            seq = len(requests)
            if seq == 1:
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "summary-text-call", "type": "function", "function": {
                        "name": "get_execution_summary", "arguments": "{\"intent\":\"ANALYSIS\"}"}}]}
                finish = "tool_calls"
            elif seq == 2:
                message, finish = {"role": "assistant", "content": "not valid JSON"}, "stop"
            else:
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "terminal-text-repaired", "type": "function", "function": {
                        "name": "__final__", "arguments": json.dumps(valid)}}]}
                finish = "tool_calls"
            return httpx.Response(200, json={"id": f"text-{seq}", "object": "chat.completion",
                "created": 1, "model": "deepseek/deepseek-v4.1-flash-1017",
                "system_fingerprint": "offline", "choices": [{"index": 0, "message": message,
                    "finish_reason": finish}], "usage": {"prompt_tokens": 20,
                    "completion_tokens": 10, "total_tokens": 30}}, request=request)

        async def fake_tool(self, name, arguments=None, *args, **kwargs):
            mcp_calls.append(name)
            class Result:
                structuredContent = _full_run_context()["execution_summary"]
                isError = False
                content = []
            return Result()

        from fraudguard import config
        from mcp import ClientSession
        monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-test-key")
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_OUTPUT_TOKENS", 400)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_INPUT_BYTES_UTF8", 20_000)
        monkeypatch.setattr(ClientSession, "call_tool", fake_tool)
        result = await Investigator(planner=OpenRouterToolPlanner(
            async_transport=httpx.MockTransport(handler)), audit=_Audit(), max_input_bytes=20_000
        ).investigate(question="Summarize this full execution", context=_full_run_context(),
                      role="analista", investigation_id="b" * 32)
        assert result["status"] == "EVIDENCE_BACKED"
        assert len(requests) == 3 and mcp_calls == ["get_execution_summary"]
        assert [message["role"] for message in requests[2]["messages"]] == [
            "system", "user", "assistant", "tool", "assistant", "user"]
        feedback = json.loads(requests[2]["messages"][-1]["content"])
        assert feedback["errors"][0]["type"] == "terminal_json_required"

    asyncio.run(run())


def test_terminal_schema_error_gets_one_protocol_correct_recovery(monkeypatch):
    async def run():
        requests = []
        mcp_calls = []
        fixture = json.loads((__import__("pathlib").Path(__file__).parent / "fixtures" /
                              "investigator_terminal_f16c5b.json").read_text())
        valid = {"status": "ANSWERED", "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"],
                 "evidence_refs": ["RUN-EV-AGG-0001"],
                 "limitation_codes": []}

        async def handler(request):
            body = json.loads(request.content)
            requests.append(body)
            seq = len(requests)
            if seq == 1:
                msg = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "summary-call", "type": "function", "function": {
                        "name": "get_execution_summary", "arguments": "{\"intent\":\"ANALYSIS\"}"}}]}
                finish = "tool_calls"
            else:
                terminal = fixture if seq == 2 else valid
                msg = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": f"terminal-call-{seq}", "type": "function", "function": {
                        "name": "__final__", "arguments": json.dumps(terminal, ensure_ascii=False)}}]}
                finish = "tool_calls"
            return httpx.Response(200, json={"id": f"c5c-{seq}", "object": "chat.completion",
                "created": 1, "model": "deepseek/deepseek-v4.1-flash-1017",
                "system_fingerprint": "offline", "choices": [{"index": 0, "message": msg,
                    "finish_reason": finish}], "usage": {"prompt_tokens": 20,
                    "completion_tokens": 10, "total_tokens": 30}}, request=request)

        async def fake_tool(self, name, arguments=None, *args, **kwargs):
            mcp_calls.append(name)
            class Result:
                structuredContent = _full_run_context()["execution_summary"]
                isError = False
                content = []
            return Result()

        from fraudguard import config
        from mcp import ClientSession
        monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-test-key")
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 3)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_OUTPUT_TOKENS", 400)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_INPUT_BYTES_UTF8", 20_000)
        monkeypatch.setattr(ClientSession, "call_tool", fake_tool)
        audit = _Audit()
        planner = OpenRouterToolPlanner(async_transport=httpx.MockTransport(handler))
        result = await Investigator(planner=planner, audit=audit, max_input_bytes=20_000).investigate(
            question="¿Qué reglas aparecen con mayor frecuencia y qué porcentaje requiere HITL?",
            context=_full_run_context(), role="analista", investigation_id="c" * 32)
        assert result["status"] == "EVIDENCE_BACKED"
        assert result["findings"] == ["RUN-EV-AGG-0001"]
        assert len(requests) == 3 and audit.emitted == 3
        assert mcp_calls == ["get_execution_summary"]
        third_messages = requests[2]["messages"]
        assert [message["role"] for message in third_messages] == [
            "system", "user", "assistant", "tool", "assistant", "tool"]
        bad_call = third_messages[-2]["tool_calls"][0]["id"]
        assert third_messages[-1]["tool_call_id"] == bad_call
        correction = json.loads(third_messages[-1]["content"])
        assert correction["reason"] == "terminal_schema_validation_failed"
        assert {error["loc"][0] for error in correction["errors"]} == {
            "limitation_codes", "intent", "topics", "answer", "details"}

    asyncio.run(run())


def test_planner_capture_intercepts_the_function_binding_it_imports(monkeypatch):
    from langchain_core.messages import AIMessage
    from fraudguard import config, llm
    from fraudguard.transport import HttpRequestBudget

    captured = []
    async def interceptor(*args, **kwargs):
        captured.append({"model": args[0], "tools": args[1], "messages": args[2]})
        return AIMessage(content="", tool_calls=[{"id": "captured-call-01",
            "name": "__final__", "args": {"status": "INSUFFICIENT", "intent": "INSUFFICIENT",
            "topics": ["OTHER"], "evidence_refs": [],
            "limitation_codes": ["insufficient_verified_evidence"]}}])

    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-test-key")
    monkeypatch.setattr(llm, "invocar_herramientas_openrouter_async", interceptor)
    planner = OpenRouterToolPlanner()
    planner.bind_query(HttpRequestBudget(1, __import__("time").monotonic() + 10), _Audit(), "x" * 32)
    planned = asyncio.run(planner.plan("synthetic question", [{"name": "get_case",
        "description": "Read scoped case", "inputSchema": {"type": "object",
        "properties": {}, "required": [], "additionalProperties": False}}], []))
    assert len(captured) == 1
    assert captured[0]["model"] == "deepseek/deepseek-v4.1-flash-1017"
    assert planned[0]["source"] == "provider_tool_call"
    assert planned[0]["id"] == "captured-call-01"


def test_scope_filtered_catalog_is_enforced_server_side():
    context = _full_run_context()
    result = asyncio.run(Investigator(planner=SimulatedPlanner([[
        {"id": "forbidden-1", "name": "get_case", "arguments": {}}]]),
        max_input_bytes=20_000).investigate(question="Summarize the full execution",
            context=context, role="analista", investigation_id="e" * 32))
    assert result["status"] == "INSUFFICIENT"
    assert result["limitations"] == ["unauthorized_tool_attempt"]
    assert result["consulted_tools"] == []


def test_repeated_call_id_stops_without_issuing_an_unmatched_followup():
    class RepeatingPlanner(SimulatedPlanner):
        async def plan(self, question, tools, history):
            self.seen_history = list(history)
            plan = await super().plan(question, tools, history)
            calls = [{"id": call["id"], "name": call["name"], "args": call["arguments"]}
                     for call in plan if call.get("name") in TOOL_NAMES]
            history.append({"_protocol": "assistant", "message": {
                "type": "ai", "content": None, "tool_calls": calls}})
            return plan

    planner = RepeatingPlanner([
        [{"id": "same-call-id", "name": "get_execution_summary", "arguments": {}}],
        [{"id": "same-call-id", "name": "get_execution_summary", "arguments": {}}],
    ])
    result = asyncio.run(Investigator(planner=planner, max_input_bytes=20_000).investigate(
        question="Summarize the full execution", context=_full_run_context(), role="analista",
        investigation_id="d" * 32))
    assert result["budget"]["tool_calls"] == 1
    assert result["limitations"] == ["duplicate_tool_call"]
    assistant_events = [x for x in planner.seen_history if x.get("_protocol") == "assistant"]
    tool_events = [x for x in planner.seen_history if x.get("_protocol") == "tool"]
    assert assistant_events[0]["message"]["tool_calls"][0]["id"] == tool_events[0]["tool_call_id"]


@pytest.mark.parametrize("draft", [
    {"status": "ANSWERED", "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"],
     "evidence_refs": ["RUN-EV-AGG-0001"]},
    {"status": "ANSWERED", "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"],
     "evidence_refs": ["RUN-EV-AGG-0001"],
     "limitation_codes": [], "extra": "blocked"},
    {"status": 1, "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"],
     "evidence_refs": ["RUN-EV-AGG-0001"], "limitation_codes": []},
    {"status": "ANSWERED", "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"],
     "evidence_refs": ["invented ref"], "limitation_codes": []},
])
def test_terminal_contract_rejection_remains_strict(draft):
    from fraudguard.schemas import InvestigatorDraft
    with pytest.raises(ValidationError) as exc_info:
        InvestigatorDraft.model_validate(draft)
    errors = exc_info.value.errors(include_input=False)
    assert errors
    assert all("input" not in error for error in errors)


def test_tool_batch_is_prevalidated_as_a_whole():
    schema = {"name": "get_case", "inputSchema": {
        "type": "object", "properties": {"case_ref": {"type": "string"}},
        "required": ["case_ref"], "additionalProperties": False}}
    calls = [
        {"id": "call-1", "name": "get_case", "arguments":
         {"case_ref": "CASE-0001", "intent": "INFORMATIONAL"}, "source": "provider_tool_call"},
        {"id": "call-2", "name": "get_case", "arguments":
         {"case_ref": "CASE-0002", "intent": "INFORMATIONAL"}, "source": "provider_tool_call"},
    ]
    common = {"tool_schemas": [schema], "allowed_tool_names": {"get_case"},
              "authorized_cases": {"CASE-0001", "CASE-0002"}, "authorized_entities": set(),
              "remaining_budget": 2, "expected_intent": "INFORMATIONAL"}
    assert validate_tool_call_batch(calls, **common) is None

    invalid_batches = [
        ([calls[0], {**calls[1], "id": "call-1"}], {}, "duplicate_tool_call_id"),
        ([calls[0], {**calls[1], "name": "unknown"}], {}, "tool_or_arguments_invalid"),
        ([calls[0], {**calls[1], "arguments": {"case_ref": "CASE-9999", "intent": "INFORMATIONAL"}}], {},
         "out_of_scope_arguments"),
        ([calls[0], {**calls[1], "arguments": {"unexpected": True, "intent": "INFORMATIONAL"}}], {},
         "tool_arguments_invalid"),
        (calls, {"remaining_budget": 1}, "tool_budget_exhausted"),
        ([calls[0], {"id": "terminal", "name": "__final__", "arguments": {}}], {},
         "mixed_terminal_tool_batch"),
    ]
    for batch, overrides, expected in invalid_batches:
        assert validate_tool_call_batch(batch, **(common | overrides)) == expected


def test_tool_batch_rejects_duplicate_arguments_before_execution():
    schema = {"name": "get_case", "inputSchema": {"type": "object",
        "properties": {"case_ref": {"type": "string"}}, "required": ["case_ref"],
        "additionalProperties": False}}
    repeated = [{"id": f"call-{index}", "name": "get_case", "arguments":
                 {"case_ref": "CASE-0001", "intent": "INFORMATIONAL"}}
                for index in range(2)]
    assert validate_tool_call_batch(repeated, [schema], allowed_tool_names={"get_case"},
        authorized_cases={"CASE-0001"}, authorized_entities=set(), remaining_budget=2) == "duplicate_tool_call"
