from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from fraudguard.resolution_agent import (
    OpenRouterResolutionPlanner, ResolutionBudget, ResolutionFinalOutput, ResolutionInputBudgetExceeded,
    ResolutionProposal, ResolutionToolCall, ResolutionAgent, TOOL_DESCRIPTIONS,
    _sanitize_tool_arguments, _sanitize_tool_result,
)
from fraudguard.transport import HttpRequestBudget
from scripts.validate_resolution_live import ExperimentalCostLedger, seed_cost_ledger_from_report


def test_final_proposal_contract_is_strict_and_has_no_tools():
    proposal = {"case_ref": "CASE-0001", "action": "CONTINUE_INVESTIGATION",
        "evidence_refs": ["RES-EV-CASE-0001-SCORES"], "reason_code": "signals_need_review",
        "rationale_codes": ["rule_signal_requires_context"]}
    parsed = ResolutionFinalOutput.model_validate({"proposals": [proposal]})
    assert parsed.proposals[0].case_ref == "CASE-0001"
    with pytest.raises(Exception):
        ResolutionFinalOutput.model_validate({"proposals": [proposal], "tool_calls": []})


def test_mcp_descriptions_explain_dependent_top_by_argument():
    description = TOOL_DESCRIPTIONS["get_risk_group_profile"]
    assert "top_by is REQUIRED" in description
    assert '"top_n":5,"top_by":"model_score"' in description


def test_analytical_result_sanitizer_preserves_verified_nested_statistics():
    result = _sanitize_tool_result({"status": "AVAILABLE", "analysis_tool": "compare_risk_groups",
        "evidence_ref": "RUN-EV-AN-TEST-123", "group_a": {"size": 5},
        "dimensions": {"rules": {"items": [{"rule_id": "R06", "group_a_count": 3,
            "group_a_rate": 0.6, "group_b_count": 2}], "total_distinct_rules": 1},
            "categories": {"items": [{"value": "Sin Anomalía (Falso Positivo)",
                "group_a_proportion": 0.4}]}},
        "untrusted_extra": "must be dropped"})
    assert result["dimensions"]["rules"]["items"][0]["rule_id"] == "R06"
    assert result["dimensions"]["categories"]["items"][0]["value"] == "Sin Anomalía (Falso Positivo)"
    assert "untrusted_extra" not in result


def test_global_ledger_holds_unknown_cost_reservation(tmp_path: Path):
    ledger = ExperimentalCostLedger(tmp_path / "ledger.json", cap_usd=1.00, reservation_usd=0.20)
    ledger.reserve("a" * 32, experiment="A")
    first = ledger.reconcile("a" * 32, actual_cost=None, http_requests=4, completed=False)
    assert first["status"] == "HELD_UNKNOWN_COST"
    assert first["held_reservation_usd"] == 0.20
    for index in range(1, 5):
        identifier = f"{index:032x}"
        ledger.reserve(identifier, experiment="B")
        ledger.reconcile(identifier, actual_cost=None, http_requests=1, completed=False)
    with pytest.raises(RuntimeError, match="experimental_cumulative_budget_insufficient"):
        ledger.reserve("f" * 32, experiment="C")
    saved = json.loads((tmp_path / "ledger.json").read_text())
    assert sum(row["charged_usd"] + row["reserved_usd"] for row in saved["entries"]) <= 1.00


def test_global_ledger_releases_unconsumed_reserved_amount(tmp_path: Path):
    ledger = ExperimentalCostLedger(tmp_path / "ledger.json", cap_usd=1.00, reservation_usd=0.20)
    ledger.reserve("a" * 32, experiment="A")
    settled = ledger.reconcile("a" * 32, actual_cost=0.023, http_requests=3, completed=True)
    assert settled["charged_usd"] == 0.023
    assert settled["held_reservation_usd"] == 0.0
    assert settled["remaining_usd"] == 0.977


def _budget(*, max_bytes=131072, max_http=20):
    return ResolutionBudget(http=HttpRequestBudget(max_http, time.monotonic()+180),
        max_logical=20, max_tools=40, max_iterations=15, max_input_bytes=max_bytes,
        max_cost_usd=0.20, max_output_tokens=4000)


def _json_envelope_of_size(size):
    value={"data":""}
    base=len(json.dumps(value,separators=(",",":"),ensure_ascii=False).encode())
    value["data"]="x"*(size-base)
    assert len(json.dumps(value,separators=(",",":"),ensure_ascii=False).encode())==size
    return value


def test_live_v2_context_growth_reproduces_exact_old_local_limit_and_v3_accepts_it():
    # Recorded V2 first planner envelope plus the three sanitized MCP results: 31,151 + 6,496 bytes.
    first=_json_envelope_of_size(31151)
    mcp_history=[{"content":"x"*2274},{"content":"x"*743},{"content":"x"*3479}]
    next_request={"data":first["data"],"history":mcp_history}
    old=_budget(max_bytes=32000)
    old.reserve_invocation(first,http_required=True)
    with pytest.raises(ResolutionInputBudgetExceeded) as caught:
        old.reserve_invocation(next_request,http_required=True)
    assert caught.value.code=="resolution_input_byte_budget_exhausted"
    assert caught.value.input_bytes>caught.value.limit_bytes==32000
    current=_budget(max_bytes=131072)
    current.reserve_invocation(first,http_required=True)
    current.reserve_invocation(next_request,http_required=True)
    assert current.request_bytes[0]==31151
    assert current.request_bytes[1]>31151+6496
    assert current.max_input_bytes==131072


def test_resolution_live_validation_budget_stays_below_five_cent_cap(monkeypatch):
    from fraudguard.resolution_agent import ResolutionBudget
    from fraudguard.transport import HttpRequestBudget
    import time

    budget = ResolutionBudget(http=HttpRequestBudget(20, time.monotonic()+180),
        max_logical=20, max_tools=40, max_iterations=15, max_input_bytes=131072,
        max_cost_usd=0.05, max_output_tokens=4000)
    envelope = {"stage":"planner","batch":[{"case_ref":"CASE-0004"}],"content":"synthetic"}
    budget.reserve_invocation(envelope, http_required=True)
    assert budget.reserved_cost_usd < 0.05
    # Every subsequent planner call and retry is reserved before emission; the run cap rejects
    # additional exposure rather than relying on observed post-response cost.
    for _ in range(40):
        try:
            budget.reserve_retry(envelope)
        except RuntimeError:
            break
        assert budget.reserved_cost_usd <= 0.05
    else:
        raise AssertionError("budget cap did not stop additional provider reservations")
    assert budget.reserved_cost_usd <= 0.05


def test_http_429_retries_are_bounded_and_counted_in_http_and_price_budgets(monkeypatch):
    import asyncio
    from fraudguard import config
    monkeypatch.setattr(config,"RESOLUTION_HTTP_429_RETRIES",2)
    sleeps=[]
    async def no_wait(seconds): sleeps.append(seconds)
    monkeypatch.setattr(asyncio,"sleep",no_wait)
    events=[]
    budget=_budget(max_http=4); budget.http.event_sink=events.append
    request={"messages":[{"role":"user","content":"synthetic"}]}
    budget.reserve_invocation(request,http_required=True)
    class TooMany(Exception):
        status_code=429
    class Provider:
        def __init__(self,statuses): self.statuses=list(statuses); self.calls=0
        async def ainvoke(self,_messages):
            self.calls+=1
            budget.http.reserve(); seq=budget.http.mark_emitted()
            status=self.statuses.pop(0)
            budget.http.complete(status,seq,{"retry-after":"1","x-request-id":f"request-{seq}"})
            if status==429: raise TooMany("synthetic 429")
            return {"ok":True}
    planner=object.__new__(OpenRouterResolutionPlanner); planner.on_reserve=None
    provider=Provider([429,200])
    value=asyncio.run(planner._invoke_with_429_retries(provider,[],budget=budget,
        request=request,stage="planner"))
    assert value=={"ok":True}
    assert provider.calls==2 and budget.http.snapshot()["http_requests"]==2
    assert budget.reserved_http_requests==2 and budget.logical_calls==1
    # The 429 has unknown exposure and the synthetic 200 response also omits cost metadata.
    assert budget.http_429_retries==1 and budget.unpriced_invocations==2
    assert budget.reserved_cost_usd>0
    assert sleeps==[1]
    response_event=next(e for e in events if e.get("event")=="http_response_completed")
    assert response_event["retry_after_seconds"]==1
    assert response_event["request_id"]=="request-1"


def test_http_429_persistent_stops_after_two_retries(monkeypatch):
    import asyncio
    from fraudguard import config
    monkeypatch.setattr(config,"RESOLUTION_HTTP_429_RETRIES",2)
    async def no_wait(_seconds): return None
    monkeypatch.setattr(asyncio,"sleep",no_wait)
    budget=_budget(max_http=5)
    request={"messages":[{"role":"user","content":"synthetic"}]}
    budget.reserve_invocation(request,http_required=True)
    class TooMany(Exception):
        status_code=429
    class Provider:
        calls=0
        async def ainvoke(self,_messages):
            self.calls+=1
            budget.http.reserve(); seq=budget.http.mark_emitted()
            budget.http.complete(429,seq,{"retry-after":"0"})
            raise TooMany("synthetic 429")
    planner=object.__new__(OpenRouterResolutionPlanner); planner.on_reserve=None
    provider=Provider()
    with pytest.raises(TooMany):
        asyncio.run(planner._invoke_with_429_retries(provider,[],budget=budget,
            request=request,stage="final_synthesis",final_synthesis=True))
    assert provider.calls==3
    assert budget.http_429_retries==2
    assert budget.http.snapshot()["http_requests"]==3
    assert budget.unpriced_invocations==3


def test_provider_metadata_event_is_allowlisted_and_group_filter_lists_survive_sanitizing():
    events=[]
    agent=ResolutionAgent(engine=None,event_sink=events.append)
    agent._emit("provider_response_metadata",stage="planner",metadata={
        "model_effective":"deepseek/model","provider_effective":"Cohere",
        "finish_reason":"tool_calls","request_id":"req-123","reported_input_tokens":42,
        "reasoning":"must not persist","secret":"must not persist"})
    assert events[0]["metadata"]=={"model_effective":"deepseek/model",
        "provider_effective":"Cohere","finish_reason":"tool_calls",
        "request_id":"req-123","reported_input_tokens":42}
    args=_sanitize_tool_arguments({"group_a":{"category":["Requiere Seguimiento Menor"],
        "priority":["Alta"],"top_n":5,"top_by":"model_score","ignored":"x"}},set())
    assert args["group_a"]=={"category":["Requiere Seguimiento Menor"],
        "priority":["Alta"],"top_n":5,"top_by":"model_score"}


def test_resolution_planner_accepts_simulated_multiple_tool_calls_and_records_finish_reason(monkeypatch):
    import asyncio
    import sys
    from types import SimpleNamespace
    from langchain_core.messages import AIMessage
    from fraudguard import config

    response = AIMessage(content="", tool_calls=[
        {"id":"call-a","name":"get_data_availability","args":{"case_refs":["CASE-0001"]},"type":"tool_call"},
        {"id":"call-b","name":"get_selected_case_evidence","args":{"case_refs":["CASE-0001"]},"type":"tool_call"}],
        response_metadata={"finish_reason":"tool_calls","model_name":"deepseek/test","provider":"provider-test"},
        usage_metadata={"input_tokens":20,"output_tokens":10,"total_tokens":30})

    class FakeBound:
        def bind_tools(self, *_args, **_kwargs): return self
        def bind(self, *_args, **_kwargs): return self
        async def ainvoke(self, _messages): return response

    class FakeClient:
        def __init__(self, **kwargs):
            assert kwargs["max_retries"] == 0
            self.client = object()
        def bind_tools(self, *_args, **_kwargs): return FakeBound()

    monkeypatch.setitem(sys.modules, "langchain_openrouter", SimpleNamespace(ChatOpenRouter=FakeClient))
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-test-key")
    monkeypatch.setattr("fraudguard.resolution_agent.install_hard_budget", lambda *_a, **_k: None)
    monkeypatch.setattr("fraudguard.resolution_agent.make_invocation", lambda *_a, **_k: object())
    monkeypatch.setattr("fraudguard.resolution_agent.invocation_scope", lambda _value: __import__("contextlib").nullcontext())
    budget = _budget()
    planner = object.__new__(OpenRouterResolutionPlanner)
    planner.audit = None; planner.run_id = "b" * 12; planner.invocation_id = "c" * 32
    planner.on_reserve = None
    output = asyncio.run(planner.plan(question="synthetic", batch=[{"case_ref":"CASE-0001"}],
        evidence={}, tools=[], history=[], budget=budget))
    assert [call.id for call in output.tool_calls] == ["call-a", "call-b"]
    assert output.provider_metadata["finish_reason"] == "tool_calls"
    assert budget.http.snapshot()["http_requests"] == 0


def test_resolution_planner_schema_error_keeps_type_without_raw_arguments(monkeypatch):
    import asyncio
    import sys
    from types import SimpleNamespace
    from fraudguard import config
    from fraudguard.resolution_agent import ResolutionPlannerContractError

    response = SimpleNamespace(content="private synthetic content", tool_calls=[
        {"id":"call-bad","name":"get_data_availability","args":"private raw arguments","type":"tool_call"}],
        response_metadata={"finish_reason":"tool_calls"}, usage_metadata={})
    class FakeBound:
        def bind_tools(self, *_args, **_kwargs): return self
        def bind(self, *_args, **_kwargs): return self
        async def ainvoke(self, _messages): return response
    class FakeClient:
        def __init__(self, **_kwargs): self.client = object()
        def bind_tools(self, *_args, **_kwargs): return FakeBound()
    monkeypatch.setitem(sys.modules, "langchain_openrouter", SimpleNamespace(ChatOpenRouter=FakeClient))
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-test-key")
    monkeypatch.setattr("fraudguard.resolution_agent.install_hard_budget", lambda *_a, **_k: None)
    monkeypatch.setattr("fraudguard.resolution_agent.make_invocation", lambda *_a, **_k: object())
    monkeypatch.setattr("fraudguard.resolution_agent.invocation_scope", lambda _value: __import__("contextlib").nullcontext())
    planner = object.__new__(OpenRouterResolutionPlanner)
    planner.audit = None; planner.run_id = "b" * 12; planner.invocation_id = "c" * 32
    planner.on_reserve = None
    with pytest.raises(ResolutionPlannerContractError) as caught:
        asyncio.run(planner.plan(question="synthetic", batch=[{"case_ref":"CASE-0001"}],
            evidence={}, tools=[], history=[], budget=_budget()))
    assert caught.value.original_exception_type == "ValidationError"
    assert caught.value.code == "resolution_planner_tool_schema_invalid"
    assert caught.value.safe_errors and "private raw arguments" not in str(caught.value.safe_errors)


def test_cost_ledger_seed_preserves_v2_unknown_cost_reservation(tmp_path: Path):
    source=tmp_path/"v2-report.json"; dest=tmp_path/"v3-runtime.json"
    source.write_text(json.dumps({"cap_usd":1.0,"ledger":{"cap_usd":1.0,"entries":[{
        "investigation_id":"prior","status":"HELD_UNKNOWN_COST","reservation_usd":0.2,
        "reserved_usd":0.2,"charged_usd":0.0,"cost_known":False}]}}))
    result=seed_cost_ledger_from_report(source,dest,1.0)
    assert result["previously_committed_usd"]==0.2
    ledger=ExperimentalCostLedger(dest,1.0,0.2)
    reservation=ledger.reserve("new-investigation",experiment="A")
    assert reservation["committed_after_reserve_usd"]==0.4
    saved=json.loads(dest.read_text())
    assert saved["entries"][0]["investigation_id"]=="prior"
    assert saved["entries"][0]["reserved_usd"]==0.2


def test_cost_ledger_seed_can_extend_cap_without_releasing_unknown_hold(tmp_path: Path):
    source=tmp_path/"prior-ledger.json"; dest=tmp_path/"extended-ledger.json"
    source.write_text(json.dumps({"cap_usd":0.05,"entries":[
        {"investigation_id":"prior","status":"HELD_UNKNOWN_COST","reservation_usd":0.05,
         "reserved_usd":0.05,"charged_usd":0.0,"cost_known":False}]}))
    result=seed_cost_ledger_from_report(source,dest,0.10)
    assert result["previously_committed_usd"]==0.05
    assert result["remaining_before_new_reservation_usd"]==0.05
    ledger=ExperimentalCostLedger(dest,0.10,0.05)
    reservation=ledger.reserve("three-case-run",experiment="A")
    assert reservation["committed_after_reserve_usd"]==0.10
    saved=json.loads(dest.read_text())
    assert saved["entries"][0]["status"]=="HELD_UNKNOWN_COST"
    assert saved["entries"][0]["reserved_usd"]==0.05
