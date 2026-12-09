from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

from fraudguard.investigator import (Investigator, SimulatedPlanner, _aggregate_costs,
                                     PLANNER_PROMPT_VERSION, TOOL_CATALOG_VERSION)


def _context():
    return {
        "case_alias": "CASE-0001",
        "target_entity_alias": "ENTITY-0001",
        "entity_aliases": ["ENTITY-0001"],
        "tools": {
            "get_case": {"status": "AVAILABLE", "evidence_refs": ["CASE-EV-0000"]},
            "get_case_evidence": {"status": "AVAILABLE", "items": [
                {"evidence_ref": "CASE-EV-0001", "summary": "Regla sintética verificada"}],
                "evidence_refs": ["CASE-EV-0001"]},
            **{name: {"status": "UNAVAILABLE", "reason": "synthetic_snapshot_unavailable",
                     "evidence_refs": []} for name in (
                "get_behavior_profile", "get_behavior_changes", "get_network_metrics",
                "get_shared_entities", "get_entity_neighborhood", "get_community",
                "find_relationship_path")},
            "get_data_availability": {"status": "AVAILABLE", "fraud_dna": "OFF",
                "fraud_network": "OFF", "evidence_refs": []},
        },
    }


def _tool(name, arguments, call_id="call-1"):
    return {"id": call_id, "name": name, "arguments": {**arguments, "intent": "ANALYSIS"}}


def _final(refs):
    return {"id": "final", "name": "__final__", "arguments": {
        "status": "ANSWERED" if refs else "INSUFFICIENT", "intent": "ANALYSIS" if refs else "INSUFFICIENT",
        "topics": ["CASE_EVIDENCE"] if refs else ["OTHER"],
        "evidence_refs": refs, "limitation_codes": []}}


class _Audit:
    run_id = "a" * 32

    def __init__(self):
        self.tools = []
        self.finish_args = None
        self.telemetry = []

    def begin(self, *_args, **_kwargs):
        pass

    def log_tool(self, *args):
        self.tools.append(args)

    def record_http_telemetry(self, *args):
        self.telemetry.append(args)

    def finish(self, *args, **kwargs):
        self.finish_args = kwargs


class _TransportPlanner:
    """Mock inference transport; the Investigator still invokes its MCP child by stdio."""
    def __init__(self, plans, costs):
        self.plans = list(plans)
        self.costs = list(costs)
        self.usage = {}
        self.index = 0
        self.audit = None
        self.run_id = None
        self.budget = None

    def bind_query(self, budget, audit, run_id, *, authorized_subject=None):
        self.budget, self.audit, self.run_id = budget, audit, run_id

    async def plan(self, question, tools, history):
        sequence = self.budget.reserve()
        self.budget.mark_emitted()
        self.budget.complete(200)
        cost = self.costs[self.index] if self.index < len(self.costs) else None
        self.usage = {"input_tokens": 10, "output_tokens": 5, "reasoning_tokens": 2,
                      "cost_usd": cost, "effective_model": "synthetic/model",
                      "provider": None, "finish_reason": "tool_calls"}
        self.index += 1
        self.last_observation = {"question": question, "tool_names": {x["name"] for x in tools},
                                 "history": history, "sequence": sequence}
        if self.index <= len(self.plans):
            return self.plans[self.index - 1]
        return []


def _run(planner, *, monkeypatch=None, max_calls=5, max_iterations=4, audit=None,
         question="¿Qué evidencia respalda el caso?"):
    from fraudguard import config
    if monkeypatch:
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", max_calls)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", max_calls)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", max_iterations)
        monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 8)
    return asyncio.run(Investigator(planner=planner, audit=audit,
        max_input_bytes=20_000).investigate(question=question, context=_context(), role="analista"))


def test_f14d_first_iteration_tool_choice_executes_over_real_mcp_stdio():
    planner = SimulatedPlanner([[_tool("get_case_evidence", {"case_ref": "CASE-0001"})],
                                [_final(["CASE-EV-0001"])]] )
    result = _run(planner)
    assert result["status"] == "EVIDENCE_BACKED"
    assert result["findings"] == ["CASE-EV-0001"]
    assert result["budget"]["tool_calls"] == 1


def test_f14d_availability_is_not_evidence_and_planner_recovers_to_relevant_tool():
    planner = SimulatedPlanner([
        [_tool("get_data_availability", {}, "availability-1")],
        [_tool("get_case_evidence", {"case_ref": "CASE-0001"}, "evidence-1")],
        [_final(["CASE-EV-0001"])],
    ])
    result = _run(planner, question="¿Qué reglas y evidencia sustentan la alerta?")
    assert result["status"] == "EVIDENCE_BACKED"
    assert result["budget"]["tool_calls"] == 2


def test_f14d_invalid_final_recovers_within_shared_budget():
    planner = SimulatedPlanner([
        [_tool("get_case_evidence", {"case_ref": "CASE-0001"})],
        [_final(["FAKE-EV-9999"])],
        [_final(["CASE-EV-0001"])],
    ])
    result = _run(planner)
    assert result["status"] == "EVIDENCE_BACKED"
    assert result["budget"]["logical_calls"] == 3


def test_f14d_valid_insufficient_without_prior_tool_allows_one_recovery_decision():
    planner = SimulatedPlanner([
        [{"id": "abstain-1", "name": "__final__", "arguments": {
            "status": "INSUFFICIENT", "evidence_refs": [],
            "limitation_codes": ["insufficient_verified_evidence"]}}],
        [_tool("get_case_evidence", {"case_ref": "CASE-0001"}, "evidence-after-abstain")],
        [_final(["CASE-EV-0001"])],
    ])
    result = _run(planner)
    assert result["status"] == "EVIDENCE_BACKED"
    assert result["budget"]["logical_calls"] == 3
    assert result["budget"]["tool_calls"] == 1


def test_f14d_unverified_reference_abstains_without_exceeding_planner_budget(monkeypatch):
    planner = SimulatedPlanner([
        [_tool("get_data_availability", {})],
        [_final(["FAKE-EV-9999"])],
    ])
    result = _run(planner, monkeypatch=monkeypatch, max_calls=2, max_iterations=2)
    assert result["status"] == "INSUFFICIENT"
    assert result["findings"] == []
    assert result["limitations"] == ["unverified_evidence_reference"]
    assert result["budget"]["logical_calls"] == 2


def test_f14d_unknown_tool_and_out_of_scope_arguments_are_rejected_by_mcp_boundary():
    planner = SimulatedPlanner([
        [_tool("delete_case", {})],
        [_tool("get_case_evidence", {"case_ref": "CASE-9999"}, "out-of-scope")],
        [_final(["FAKE-EV-9999"])],
    ])
    result = _run(planner)
    assert result["status"] == "INSUFFICIENT"
    assert result["findings"] == []


def test_f14d_invented_evidence_is_not_accepted_and_can_recover():
    planner = SimulatedPlanner([
        [_tool("get_case_evidence", {"case_ref": "CASE-0001"})],
        [_final(["FAKE-EV-9999"])],
        [_final(["CASE-EV-0001"])],
    ])
    result = _run(planner)
    assert result["status"] == "EVIDENCE_BACKED"
    assert "FAKE-EV-9999" not in result["findings"]


def test_f14d_duplicate_tool_calls_do_not_execute_twice():
    planner = SimulatedPlanner([
        [_tool("get_case_evidence", {"case_ref": "CASE-0001"}, "dup"),
         _tool("get_case_evidence", {"case_ref": "CASE-0001"}, "dup")],
        [_final(["CASE-EV-0001"])],
    ])
    audit = _Audit()
    result = _run(planner, audit=audit)
    # Repeated IDs in one assistant response violate the wire protocol. Reject the
    # whole batch before executing any tool, so the provider never sees an orphaned result.
    assert result["status"] == "INSUFFICIENT"
    assert result["limitations"] == ["duplicate_tool_call"]
    assert result["budget"]["tool_calls"] == 0
    assert sum(row[3] == "REJECTED" for row in audit.tools) == 1


def test_f14d_cost_is_summed_across_calls_and_missing_cost_stays_unknown(monkeypatch):
    planner = _TransportPlanner([
        [_tool("get_case_evidence", {"case_ref": "CASE-0001"})],
        [_final(["CASE-EV-0001"])],
    ], [0.00012, 0.00008])
    audit = _Audit()
    result = _run(planner, monkeypatch=monkeypatch, audit=audit)
    assert result["budget"]["http_requests"] == 2
    assert result["budget"]["cost_actual_usd"] == 0.0002
    assert audit.finish_args["cost_usd"] == 0.0002
    assert len(audit.telemetry) == 2

    assert _aggregate_costs([{"cost_usd": 0.1}, {"cost_usd": None}]) == {
        "cost_actual_usd": None, "cost_reported_sum_usd": 0.1, "cost_complete": False}
    assert _aggregate_costs([])["cost_actual_usd"] is None


def test_f14d_domain_questions_remain_tool_catalog_driven_not_keyword_forced():
    questions = [
        ("¿Cómo cambió el perfil conductual?", "get_behavior_changes"),
        ("¿Qué conexiones tiene la red?", "get_network_metrics"),
        ("¿Qué evidencia de reglas existe?", "get_case_evidence"),
        ("¿Qué fuentes están disponibles?", "get_data_availability"),
    ]
    for question, selected in questions:
        planner = SimulatedPlanner([[_tool(selected, {
            "get_behavior_changes": {"entity_ref": "ENTITY-0001"},
            "get_network_metrics": {"entity_ref": "ENTITY-0001", "window_days": 30},
            "get_case_evidence": {"case_ref": "CASE-0001"},
            "get_data_availability": {},
        }[selected])], []])
        result = _run(planner, question=question)
        assert result["budget"]["tool_calls"] == 1


def test_f14d_prompt_has_only_primary_scope_aliases_and_current_tool_docs(monkeypatch, tmp_path):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from fraudguard import config
    from fraudguard.investigator import OpenRouterToolPlanner
    from fraudguard.transport import HttpRequestBudget
    import sys

    async def run():
        path = tmp_path / "context.json"
        data = _context()
        data["entity_aliases"] = ["ENTITY-0001", "ENTITY-0002", "ENTITY-0003"]
        path.write_text(json.dumps(data))
        server = StdioServerParameters(command=sys.executable, args=["-m", "fraudguard.mcp_server"],
            env={"PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
                 "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(path),
                 "PYTHONDONTWRITEBYTECODE": "1"})
        async with stdio_client(server) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                tools = [item.model_dump(mode="json") for item in (await client.list_tools()).tools]
        assert all(len(item["description"]) >= 100 for item in tools)
        captured = {}

        class Message:
            usage_metadata = {"input_tokens": 1, "output_tokens": 1}
            response_metadata = {"finish_reason": "tool_calls"}
            tool_calls = [{"id": "call-1", "name": "get_shared_entities",
                           "args": {"entity_ref": "ENTITY-0001"}}]
            content = ""

        async def fake_invoke(_model, _tools, messages, _budget, _audit, _run, _invocation,
                              _max_tokens, **_kwargs):
            captured["roles"] = [message.type for message in messages]
            captured["system"] = messages[0].content
            captured["payload"] = json.loads(messages[1].content)
            return Message()

        monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-key")
        monkeypatch.setattr("fraudguard.llm.invocar_herramientas_openrouter_async", fake_invoke)
        budget = HttpRequestBudget(3, __import__("time").monotonic() + 10)
        planner = OpenRouterToolPlanner()
        planner.bind_query(budget, _Audit(), "a" * 32,
                           authorized_subject={"case_ref": "CASE-0001", "entity_ref": "ENTITY-0001"})
        await planner.plan("¿Qué dispositivos se comparten?", tools, [])
        assert captured["payload"]["authorized_subject"] == {
            "case_ref": "CASE-0001", "entity_ref": "ENTITY-0001"}
        assert captured["roles"] == ["system", "human"]
        assert "history" not in captured["payload"]
        assert "ENTITY-0002" not in json.dumps(captured["payload"])
        assert "ENTITY-0003" not in json.dumps(captured["payload"])
        assert "get_data_availability solo informa" in captured["system"]
        assert captured["payload"]["planner_prompt_version"] == PLANNER_PROMPT_VERSION
        assert captured["payload"]["tool_catalog_version"] == TOOL_CATALOG_VERSION

    asyncio.run(run())


def test_f14d_http_usage_migration_is_idempotent_and_preserves_unknowns(tmp_path):
    from sqlalchemy import select
    from fraudguard.investigator_store import (InvestigatorAuditStore, create_schema,
        investigator_http_requests, investigations, make_engine, schema_available)
    engine = make_engine(f"sqlite:///{tmp_path / 'f14d.sqlite'}")
    create_schema(engine)
    create_schema(engine)
    assert schema_available(engine)
    store = InvestigatorAuditStore(engine)
    store.begin("a" * 32, "b" * 32, "c" * 32, "CASE-0001", "synthetic/model")
    row_id = store.begin_http_request("a" * 32, "d" * 32, "investigator", "synthetic/model", 1)
    store.mark_http_request_emitted(row_id)
    store.finish_http_request(row_id, 200, 1, None)
    store.record_http_telemetry("a" * 32, 1, {"input_tokens": 20, "output_tokens": 4,
        "reasoning_tokens": None, "cost_usd": 0.001, "provider": None})
    store.finish("a" * 32, status="COMPLETED", result_status="INSUFFICIENT", latency_ms=2,
        logical_calls=1, http_requests=1, tool_calls=0, cost_usd=0.001,
        cost_reported_sum_usd=0.001, cost_complete=True)
    with engine.connect() as conn:
        investigation = conn.execute(select(investigations)).mappings().one()
        request = conn.execute(select(investigator_http_requests)).mappings().one()
    assert investigation["cost_usd"] == 0.001
    assert investigation["cost_complete"] is True
    assert request["cost_usd"] == 0.001
    assert request["provider"] is None
    assert request["reasoning_tokens"] is None
    engine.dispose()
