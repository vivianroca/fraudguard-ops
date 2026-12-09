from __future__ import annotations

import asyncio
import json

import pytest
from pydantic import ValidationError


def test_unified_request_disambiguates_case_selection_from_full_execution():
    from fraudguard.schemas import InvestigationUnifiedRequest
    run_id = "a1b2c3d4e5f6"
    assert InvestigationUnifiedRequest(run_id=run_id, case_refs=["CASE-0001"], question="Explain rules")
    assert InvestigationUnifiedRequest(run_id=run_id,
        case_refs=[f"CASE-{index:04d}" for index in range(1, 6)], question="Compare patterns")
    assert InvestigationUnifiedRequest(run_id=run_id, all_cases=True, question="Analyze the full run")
    assert InvestigationUnifiedRequest(run_id=run_id, all_cases=True,
        exclude_case_refs=["CASE-0002"], question="Analyze the full run")
    with pytest.raises(ValidationError):
        InvestigationUnifiedRequest(run_id=run_id, case_refs=[], question="Missing scope")
    with pytest.raises(ValidationError):
        InvestigationUnifiedRequest(run_id=run_id, all_cases=True, case_refs=["CASE-0001"], question="Mixed")
    with pytest.raises(ValidationError):
        InvestigationUnifiedRequest(run_id=run_id, all_cases=True,
            exclude_case_refs=["CASE-0001"] * 21, question="Too many exclusions")


def test_whole_execution_aggregates_are_deterministic_and_compact():
    from fraudguard.investigator_compare import summarize_execution_records
    rows = [
        {"case_ref": "CASE-0001", "category": "Possible Fraud", "priority": "High",
         "model_score": .8, "transaction_count": 5, "human_review": True,
         "rules": [{"rule_id": "R10", "name": "Burst"}, {"rule_id": "R11", "name": "High score"}], "missing_fields": []},
        {"case_ref": "CASE-0002", "category": "Follow-up", "priority": "Medium",
         "model_score": .4, "transaction_count": 3, "human_review": False,
         "rules": [{"rule_id": "R10", "name": "Burst"}], "missing_fields": []},
        {"case_ref": "CASE-0003", "category": "Follow-up", "priority": "Low",
         "model_score": .2, "transaction_count": 4, "human_review": True,
         "rules": [], "missing_fields": ["rule_score"]},
    ]
    result = summarize_execution_records(rows)
    assert result["status"] == "AVAILABLE"
    assert result["case_count"] == 3
    assert result["category_distribution"] == {"Follow-up": 2, "Possible Fraud": 1}
    assert result["priority_distribution"] == {"High": 1, "Low": 1, "Medium": 1}
    assert result["rule_frequency"][0]["rule_id"] == "R10"
    assert result["rule_frequency"][0]["count"] == 2
    assert result["score_distribution"]["median"] == .4
    assert result["human_review"] == {"required": 2, "percentage": pytest.approx(200 / 3)}
    assert result["transaction_count"]["sum"] == 12
    assert result["evidence_refs"] == ["RUN-EV-AGG-0001"]
    assert "cases" not in result


def test_five_case_comparison_reports_common_rules_and_differences():
    from fraudguard.investigator_compare import summarize_execution_records
    rows = [
        {"case_ref": f"CASE-{i:04d}", "category": "Follow-up", "priority": "High" if i < 2 else "Low",
         "model_score": i / 10, "transaction_count": i + 1, "human_review": i == 0,
         "rules": ([{"rule_id": "R04", "name": "Volume"}] if i != 4 else []) +
                  ([{"rule_id": "R07", "name": "Sparse history"}] if i in (0, 1) else []),
         "missing_fields": []}
        for i in range(5)
    ]
    result = summarize_execution_records(rows)
    assert result["case_count"] == 5
    rules = {item["rule_id"]: item["count"] for item in result["rule_frequency"]}
    assert rules == {"R04": 4, "R07": 2}
    assert result["priority_distribution"] == {"High": 2, "Low": 3}
    assert result["human_review"] == {"required": 1, "percentage": 20.0}


def test_compare_question_can_be_answered_from_tool_after_unstructured_planner_final():
    from fraudguard.investigator_compare import compare_case_records, comparison_facts
    from fraudguard.investigator_service import render_investigation_result
    aliases = [f"CASE-{index:04d}" for index in range(1, 6)]
    records = [{"case_ref": alias, "category": "Follow-up", "priority": "High",
        "model_score": .2 * index, "rule_score": .1, "transaction_count": index,
        "human_review": index % 2 == 0,
        "rules": [{"rule_id": "R04", "name": "Volume"}],
        "missing_fields": []} for index, alias in enumerate(aliases, 1)]
    comparison = compare_case_records(records)
    catalog = {f"CMP-EV-{row['case_ref']}": {"source": "case", "summary": row["case_ref"],
        "case_ref": row["case_ref"]} for row in records}
    catalog["CMP-EV-CASE-0001"].update(comparison_facts(comparison))
    result = {"status": "EVIDENCE_BACKED", "intent": "COMPARISON", "topics": ["CASE_COMPARISON"],
        "findings": [f"CMP-EV-{alias}" for alias in aliases], "limitations": [],
        "consulted_tools": [{"tool": "compare_selected_cases", "result": comparison}]}
    status, answer, findings = render_investigation_result(result, {"case_aliases": aliases}, catalog,
        question="¿Qué patrones tienen en común estos cinco casos y qué diferencias relevantes hay entre ellos?")
    assert status == "ANSWERED"
    assert "5 casos" in answer and "R04" in answer
    assert len(findings) == 5


def test_full_execution_context_resolves_scope_and_never_serializes_customer_ids(monkeypatch):
    import fraudguard.investigator_service as service
    run = {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}
    rows = [{"cliente_id": "persistent-client-secret", "categoria": "Follow-up", "prioridad": "High",
        "hallazgos": json.dumps([{"regla_id": "R04", "nombre": "Volume deviation",
                                  "evidencia": "Z=2.1"}]), "score_modelo": .7, "score_reglas": .2,
        "n_tx": 4, "escalado_humano": True},
        {"cliente_id": "another-persistent-client", "categoria": "Follow-up", "prioridad": "Low",
         "hallazgos": "[]", "score_modelo": .1, "score_reglas": .0, "n_tx": 2, "escalado_humano": False}]
    monkeypatch.setattr(service, "_ordered_run_cases", lambda _audit, _run: (run, rows))
    context, alias, catalog = service.build_execution_context(object(), run["run_id"])
    serialized = json.dumps(context)
    assert alias == "RUN-EXECUTION"
    assert context["execution_summary"]["case_count"] == 2
    assert context["case_aliases"] == []
    assert "persistent-client" not in serialized
    assert "RUN-EV-AGG-0001" in catalog
    assert "CMP-EV-CASE-0001" in catalog
    assert context["tools"]["get_execution_summary"]["status"] == "AVAILABLE"


def test_rule_renderer_answers_from_consulted_evidence_and_rule_catalog():
    from fraudguard.investigator_service import render_investigation_result
    refs = ["CASE-EV-0001", "CASE-EV-0002"]
    catalog = {
        refs[0]: {"source": "case", "summary": "Volumen atípico", "rule": "R04",
                  "meaning": "Volumen de transacciones atípico vs. historial (Z-score)", "value": "Z=2.1"},
        refs[1]: {"source": "case", "summary": "Sin historial", "rule": "R07",
                  "meaning": "Cliente sin historial", "value": "0 días"},
    }
    result = {"status": "EVIDENCE_BACKED", "intent": "ANALYSIS", "topics": ["CASE_EVIDENCE"],
        "findings": refs, "limitations": [],
        "consulted_tools": [{"tool": "get_case_evidence", "result": {
            "status": "AVAILABLE", "evidence_refs": refs}}]}
    status, response, findings = render_investigation_result(result, {}, catalog,
        question="¿Qué reglas de negocio activó este caso y qué significan?")
    assert status == "ANSWERED"
    assert "R04" in response and "Z=2.1" in response and "R07" in response
    assert {row["evidence_ref"] for row in findings} == set(refs)
    assert all(row["source"] == "case" for row in findings)


def test_rule_renderer_uses_local_evidence_after_unstructured_planner_final():
    from fraudguard.investigator_service import render_investigation_result
    result = {"status": "INSUFFICIENT", "intent": "INSUFFICIENT", "topics": ["OTHER"],
        "limitations": ["planning_budget_exhausted", "unstructured_final_response"], "consulted_tools": [{"tool": "get_case_evidence", "result": {
            "status": "AVAILABLE", "evidence_refs": ["CASE-EV-0001"]}}]}
    status, answer, findings = render_investigation_result(result, {}, {
        "CASE-EV-0001": {"source": "case", "rule": "R04", "summary": "Deviation evidence",
                         "meaning": "Volume deviation vs. history", "value": "Z=2.1"}},
        question="¿Qué reglas de negocio activó este caso y qué significan?")
    assert status == "INSUFFICIENT"
    assert findings == []


def test_renderer_never_recovers_locally_from_unverified_model_reference():
    from fraudguard.investigator_service import render_investigation_result
    result = {"status": "INSUFFICIENT", "limitations": ["unverified_evidence_reference"],
        "consulted_tools": [{"tool": "get_case_evidence", "result": {
            "status": "AVAILABLE", "evidence_refs": ["CASE-EV-0001"]}}]}
    status, answer, findings = render_investigation_result(result, {}, {
        "CASE-EV-0001": {"source": "case", "summary": "Verified"}},
        question="¿Qué reglas de negocio activó este caso?")
    assert status == "INSUFFICIENT"
    assert findings == []


def test_openrouter_planner_turns_plain_text_into_reference_only_terminal_signal(monkeypatch):
    import asyncio
    from fraudguard import config
    from fraudguard.investigator import OpenRouterToolPlanner
    from fraudguard.transport import HttpRequestBudget
    import time

    class Message:
        content = "Respuesta narrativa con CASE-EV-0001 y una regla explicada."
        tool_calls = []
        usage_metadata = {"input_tokens": 4, "output_tokens": 6}
        response_metadata = {"finish_reason": "stop"}

    async def fake_invoke(*_args, **_kwargs):
        return Message()

    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-key")
    monkeypatch.setattr("fraudguard.llm.invocar_herramientas_openrouter_async", fake_invoke)
    planner = OpenRouterToolPlanner()
    planner.bind_query(HttpRequestBudget(1, time.monotonic() + 10), object(), "a" * 32)
    planned = asyncio.run(planner.plan("Explain rules", [], []))
    assert planned == [{"id": "unstructured-final", "name": "__unstructured_final__",
        "arguments": {"evidence_refs": ["CASE-EV-0001"]}, "source": "assistant_content"}]
    assert "Respuesta narrativa" not in json.dumps(planned)


def test_renderer_does_not_hide_actual_scope_violation_even_if_evidence_exists():
    from fraudguard.investigator_service import render_investigation_result
    result = {"status": "INSUFFICIENT", "limitations": ["tool_scope_violation"],
        "consulted_tools": [{"tool": "get_case_evidence", "result": {
            "status": "AVAILABLE", "evidence_refs": ["CASE-EV-0001"]}}]}
    assert render_investigation_result(result, {},
        {"CASE-EV-0001": {"source": "case", "summary": "Verified"}},
        question="Which rules were activated?")[0] == "INSUFFICIENT"


def test_run_aggregate_renderer_requires_consulted_reference():
    from fraudguard.investigator_service import render_investigation_result
    aggregate = {"status": "AVAILABLE", "case_count": 10,
        "category_distribution": {"Follow-up": 10}, "priority_distribution": {"High": 2},
        "score_distribution": {"minimum": .1, "median": .5, "maximum": .9},
        "rule_frequency": [{"rule_id": "R04", "name": "R04", "count": 8}],
        "human_review": {"required": 6, "percentage": 60.0},
        "evidence_refs": ["RUN-EV-AGG-0001"], "missing_fields": {}}
    result = {"status": "EVIDENCE_BACKED", "intent": "ANALYSIS",
        "topics": ["RULE_FREQUENCY", "HITL_LOAD"], "findings": ["RUN-EV-AGG-0001"],
        "limitations": [],
        "consulted_tools": [{"tool": "get_execution_summary", "result": aggregate}]}
    status, response, findings = render_investigation_result(result,
        {"execution_scope": True}, {"RUN-EV-AGG-0001": {"source": "case", "summary": "Aggregate",
            "case_count": 10, "human_review_required": 6, "human_review_percentage": 60.0,
            "rule_frequency": json.dumps([{"rule_id": "R04", "name": "R04", "count": 8}]),
            "priority_distribution": json.dumps({"High": 2})}},
        question="En la ejecución completa, identifica reglas frecuentes, prioridades y carga de revisión")
    assert status == "ANSWERED"
    assert "R04 (8)" in response and "60.00%" in response
    assert "scores" not in response.lower()
    assert findings[0]["evidence_ref"] == "RUN-EV-AGG-0001"


def test_budget_settlement_charges_known_cost_and_releases_reservation(tmp_path):
    from sqlalchemy import select
    from fraudguard.investigator_store import (InvestigatorAuditStore, create_schema,
        investigator_budget_sessions, make_engine)
    engine = make_engine(f"sqlite:///{tmp_path / 'budget-known.sqlite'}")
    create_schema(engine)
    store = InvestigatorAuditStore(engine)
    reserved = store.reserve_session_budget("session", 2.0, "a" * 32, .25)
    assert reserved["session_remaining_usd"] == pytest.approx(1.75)
    settled = store.settle_session_budget("a" * 32, .00042, 3)
    assert settled["session_spent_usd"] == pytest.approx(.00042)
    assert settled["session_reserved_usd"] == 0
    assert settled["session_remaining_usd"] == pytest.approx(1.99958)
    with engine.connect() as conn:
        ledger = conn.execute(select(investigator_budget_sessions)).mappings().one()
    assert ledger["spent_usd"] == pytest.approx(.00042)
    engine.dispose()


def test_budget_reconciliation_preserves_spend_and_records_authorized_increase(tmp_path):
    from sqlalchemy import select
    from fraudguard.investigator_store import (InvestigatorAuditStore, create_schema,
        investigator_budget_adjustments, investigator_budget_sessions, make_engine)
    engine = make_engine(f"sqlite:///{tmp_path / 'budget-increase.sqlite'}")
    create_schema(engine)
    store = InvestigatorAuditStore(engine)
    store.reserve_session_budget("session", .10, "b" * 32, .02)
    store.settle_session_budget("b" * 32, .0004, 1)
    state = store.get_or_increase_session_budget("session", 2.0, "authorized_high_capacity_increase_f16c4")
    assert state["session_budget_usd"] == 2.0
    assert state["session_spent_usd"] == pytest.approx(.0004)
    assert state["session_reserved_usd"] == 0
    assert state["session_remaining_usd"] == pytest.approx(1.9996)
    with engine.connect() as conn:
        ledger = conn.execute(select(investigator_budget_sessions)).mappings().one()
        adjustments = conn.execute(select(investigator_budget_adjustments)).mappings().all()
    assert ledger["spent_usd"] == pytest.approx(.0004)
    assert len(adjustments) == 1
    assert adjustments[0]["previous_budget_usd"] == pytest.approx(.10)
    assert adjustments[0]["new_budget_usd"] == 2.0
    assert adjustments[0]["reason"] == "authorized_high_capacity_increase_f16c4"
    with pytest.raises(ValueError, match="cannot_shrink"):
        store.get_or_increase_session_budget("session", .5)
    engine.dispose()


def test_configuration_budget_increase_is_explicit_atomic_and_preserves_active_reservations(tmp_path):
    from sqlalchemy import select
    from fraudguard.investigator_store import (InvestigatorAuditStore, create_schema,
        investigator_budget_adjustments, investigator_budget_sessions, make_engine)
    engine = make_engine(f"sqlite:///{tmp_path / 'configuration-budget-increase.sqlite'}")
    create_schema(engine)
    store = InvestigatorAuditStore(engine)
    store.reserve_session_budget("session", .50, "c" * 32, .10)
    before = store.session_budget_status("session", .50)
    assert before == {"session_budget_usd": .50, "session_spent_usd": 0.0,
        "session_reserved_usd": .10, "session_remaining_usd": .40}
    after = store.increase_session_budget("session", .50, .75, .50,
        "Needed for pending investigations", "admin-user")
    assert after["session_budget_usd"] == pytest.approx(.75)
    assert after["session_reserved_usd"] == pytest.approx(.10)
    assert after["session_remaining_usd"] == pytest.approx(.65)
    with pytest.raises(ValueError, match="changed_since_preview"):
        store.increase_session_budget("session", .50, .90, .50, "stale preview", "admin-user")
    with engine.connect() as conn:
        ledger = conn.execute(select(investigator_budget_sessions)).mappings().one()
        adjustments = conn.execute(select(investigator_budget_adjustments)).mappings().all()
    assert ledger["spent_usd"] == pytest.approx(0)
    assert ledger["reserved_usd"] == pytest.approx(.10)
    assert len(adjustments) == 1 and adjustments[0]["reason"].startswith("admin:admin-user | ")
    engine.dispose()


def test_unknown_cost_is_conservative_but_no_emitted_request_releases_reservation(tmp_path):
    from fraudguard.investigator_store import InvestigatorAuditStore, create_schema, make_engine
    engine = make_engine(f"sqlite:///{tmp_path / 'budget-unknown.sqlite'}")
    create_schema(engine)
    store = InvestigatorAuditStore(engine)
    store.reserve_session_budget("session", 2.0, "c" * 32, .25)
    settled = store.settle_session_budget("c" * 32, None, 1)
    assert settled["session_spent_usd"] == pytest.approx(.25)
    store.reserve_session_budget("session", 2.0, "d" * 32, .25)
    no_request = store.settle_session_budget("d" * 32, None, 0)
    assert no_request["session_spent_usd"] == pytest.approx(.25)
    assert no_request["session_reserved_usd"] == 0
    engine.dispose()


def test_execution_mcp_tools_use_stdio_and_do_not_return_raw_rows(tmp_path, monkeypatch):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from fraudguard.investigator import TOOL_NAMES
    from fraudguard.investigator_compare import summarize_execution_records
    from fraudguard.investigator_service import build_execution_context
    run = {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}
    rows = [{"cliente_id": "do-not-export", "categoria": "Follow-up", "prioridad": "High",
        "hallazgos": json.dumps([{"regla_id": "R04", "nombre": "Volume deviation", "evidencia": "Z=2"}]),
        "score_modelo": .8, "score_reglas": .3, "n_tx": 3, "escalado_humano": True},
        {"cliente_id": "also-private", "categoria": "Follow-up", "prioridad": "Low",
        "hallazgos": "[]", "score_modelo": .2, "score_reglas": .1, "n_tx": 1, "escalado_humano": False}]
    import fraudguard.investigator_service as service
    monkeypatch.setattr(service, "_ordered_run_cases", lambda *_: (run, rows))
    context, _, _ = build_execution_context(object(), run["run_id"])
    context_path = tmp_path / "mcp-context.json"
    context_path.write_text(json.dumps(context), encoding="utf-8")
    context_path.chmod(0o600)
    source_root = str(__import__("pathlib").Path(__file__).resolve().parents[1] / "src")
    params = StdioServerParameters(command=__import__("sys").executable,
        args=["-m", "fraudguard.mcp_server"], env={"PYTHONPATH": source_root,
            "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(context_path), "PYTHONDONTWRITEBYTECODE": "1"})
    async def run_mcp():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert {tool.name for tool in tools.tools} == TOOL_NAMES
                hidden = await session.call_tool("get_execution_case_details",
                    arguments={"case_refs": ["CASE-0001"]})
                assert hidden.structuredContent["status"] == "OUT_OF_SCOPE"
                summary = await session.call_tool("get_execution_summary", arguments={})
                payload = summary.structuredContent
                assert payload["case_count"] == 2
                assert payload["rule_frequency"][0]["rule_id"] == "R04"
                assert "cases" not in payload
                details = await session.call_tool("get_execution_case_details",
                    arguments={"case_refs": ["CASE-0001"]})
                assert details.structuredContent["status"] == "AVAILABLE"
                assert "do-not-export" not in json.dumps(details.structuredContent)
                priority = await session.call_tool("get_execution_priority_candidates",
                    arguments={"limit": 2})
                candidates = priority.structuredContent["candidates"]
                assert len(candidates) == 2
                prioritized_details = await session.call_tool("get_execution_case_details",
                    arguments={"case_refs": [candidates[0]["case_ref"]]})
                assert prioritized_details.structuredContent["status"] == "AVAILABLE"
                assert "do-not-export" not in json.dumps(prioritized_details.structuredContent)
    asyncio.run(run_mcp())


def test_investigator_simulated_planner_uses_real_stdio_for_full_run(tmp_path, monkeypatch):
    import asyncio
    import fraudguard.investigator_service as service
    from fraudguard import config
    from fraudguard.investigator import Investigator, SimulatedPlanner
    run = {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}
    rows = [{"cliente_id": "internal-only", "categoria": "Follow-up", "prioridad": "High",
        "hallazgos": json.dumps([{"regla_id": "R04", "nombre": "Volume", "evidencia": "Z=2"}]),
        "score_modelo": .8, "score_reglas": .3, "n_tx": 3, "escalado_humano": True},
        {"cliente_id": "internal-only-2", "categoria": "Follow-up", "prioridad": "Low",
        "hallazgos": "[]", "score_modelo": .2, "score_reglas": .1, "n_tx": 1, "escalado_humano": False}]
    monkeypatch.setattr(service, "_ordered_run_cases", lambda *_: (run, rows))
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 15)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 15)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 12)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 15)
    context, _, catalog = service.build_execution_context(object(), run["run_id"])
    planner = SimulatedPlanner([
        [{"id": "summary", "name": "get_execution_summary", "arguments": {}}],
        [{"id": "final", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": "ANALYSIS",
            "topics": ["RULE_FREQUENCY", "PRIORITY_DISTRIBUTION", "HITL_LOAD"],
            "evidence_refs": ["RUN-EV-AGG-0001"], "limitation_codes": []}}],
    ])
    result = asyncio.run(Investigator(planner=planner).investigate(
        question="Analiza la ejecución completa: reglas frecuentes, prioridades y carga de revisión humana.",
        context=context, role="analista"))
    assert result["status"] == "EVIDENCE_BACKED"
    assert result["consulted_tools"][0]["tool"] == "get_execution_summary"
    status, answer, findings = service.render_investigation_result(result, context, catalog,
        question="Analiza la ejecución completa: reglas frecuentes, prioridades y carga de revisión humana.")
    assert status == "ANSWERED"
    assert "Reglas más frecuentes" in answer and "Prioridades" in answer and "Revisión humana" in answer
    assert findings[0]["evidence_ref"] == "RUN-EV-AGG-0001"
    assert "internal-only" not in json.dumps(result)


def test_unstructured_final_after_real_mcp_aggregate_uses_verified_local_renderer(tmp_path, monkeypatch):
    import asyncio
    import fraudguard.investigator_service as service
    from fraudguard import config
    from fraudguard.investigator import Investigator, SimulatedPlanner
    run = {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}
    rows = [{"cliente_id": "internal-only", "categoria": "Follow-up", "prioridad": "High",
        "hallazgos": json.dumps([{"regla_id": "R04", "nombre": "Volume", "evidencia": "Z=2"}]),
        "score_modelo": .8, "score_reglas": .3, "n_tx": 3, "escalado_humano": True}]
    monkeypatch.setattr(service, "_ordered_run_cases", lambda *_: (run, rows))
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 15)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 15)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 12)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 15)
    context, _, catalog = service.build_execution_context(object(), run["run_id"])
    planner = SimulatedPlanner([
        [{"id": "summary", "name": "get_execution_summary", "arguments": {}}],
        [{"id": "plain", "name": "__unstructured_final__", "arguments": {"evidence_refs": []}}],
        [{"id": "final", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": "ANALYSIS",
            "topics": ["RULE_FREQUENCY", "PRIORITY_DISTRIBUTION", "HITL_LOAD"],
            "evidence_refs": ["RUN-EV-AGG-0001"],
            "limitation_codes": []}}],
    ])
    result = asyncio.run(Investigator(planner=planner).investigate(
        question="Analiza la ejecución completa: reglas frecuentes, prioridades y carga de revisión humana.",
        context=context, role="analista"))
    assert result["status"] == "EVIDENCE_BACKED"
    assert result["budget"]["logical_calls"] == 3
    status, answer, findings = service.render_investigation_result(result, context, catalog,
        question="Analiza la ejecución completa: reglas frecuentes, prioridades y carga de revisión humana.")
    assert status == "ANSWERED"
    assert "Reglas más frecuentes" in answer and "Prioridades" in answer
    assert findings[0]["evidence_ref"] == "RUN-EV-AGG-0001"
