from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest


def ten_case_records():
    return [{"case_ref": f"CASE-{i:04d}",
        "category": "Requiere Seguimiento Menor" if i in {4, 5, 6, 8, 11, 14, 15} else "Otra categoría",
        "priority": "Alta", "model_score": round(1 - i / 20, 4),
        "rule_score": round(i / 20, 4), "transaction_count": 1,
        "human_review": True, "rules": [{"rule_id": "R11", "name": "Score de modelo"}],
        "missing_fields": []} for i in (1, 2, 3, 4, 5, 6, 8, 11, 14, 15)]


def test_derived_group_is_exactly_the_verified_seven_of_ten_and_ignores_fabrication():
    from fraudguard.investigator_analytics import get_risk_group_profile
    from fraudguard.investigator_context import AnalyticalContext, derive_analytical_groups, resolve_referent

    records = ten_case_records()
    namespace = "analytical-memory-fixture"
    profile = get_risk_group_profile(records,
        {"category": ["Requiere Seguimiento Menor"]}, namespace)
    aliases = [row["case_ref"] for row in records if row["category"] == "Requiere Seguimiento Menor"]
    case_refs = [f"CMP-EV-{alias}" for alias in aliases]
    rendered = [{"evidence_ref": profile["evidence_ref"]},
        *[{"evidence_ref": ref} for ref in case_refs]]
    result = {"investigation_id": "a" * 32, "topics": ["RISK_GROUP_PROFILE", "SCORE_DISTRIBUTION"],
        "consulted_tools": [{"tool": "get_risk_group_profile", "result": profile},
            {"tool": "get_selected_case_summaries", "result": {"status": "AVAILABLE",
                "cases": [{"case_ref": alias, "evidence_ref": ref}
                          for alias, ref in zip(aliases, case_refs)], "evidence_refs": case_refs}}]}
    groups = derive_analytical_groups(result=result, rendered_findings=rendered,
        context={"case_records": records, "evidence_namespace": namespace},
        parent_scope_ref="b" * 64, source_turn=2)
    assert len(groups) == 1
    assert set(groups[0]["case_aliases"]) == set(aliases)
    assert len(groups[0]["case_aliases"]) == 7
    assert groups[0]["parent_population_count"] == 10
    assert groups[0]["filters"] == {"category": ["Requiere Seguimiento Menor"]}
    assert {"model_score", "rule_score"} <= set(groups[0]["metrics_discussed"])
    memory = AnalyticalContext(turn_count=2, groups=groups,
        active_group_id=groups[0]["group_id"]).model_dump(mode="json")
    referential = resolve_referent("analiza estos casos usando model_score y rule_score", memory,
        scope_ref="b" * 64, authorized_aliases={row["case_ref"] for row in records},
        previous_turn=2)
    assert referential["status"] == "resolved"
    assert set(referential["group"]["case_aliases"]) == set(aliases)

    tampered = {**profile, "group_count": 10}
    invalid_result = {**result, "consulted_tools": [{"tool": "get_risk_group_profile", "result": tampered}]}
    assert derive_analytical_groups(result=invalid_result, rendered_findings=rendered,
        context={"case_records": records, "evidence_namespace": namespace},
        parent_scope_ref="b" * 64, source_turn=2) == []


def test_referential_resolution_uses_only_current_scope_and_asks_when_ambiguous():
    from fraudguard.investigator_context import AnalyticalContext, AnalyticalGroup, empty_context, resolve_referent

    base = {"group_id": "a" * 24, "name": "Requiere Seguimiento Menor",
        "definition": "Filtro de categoría validado", "case_aliases": [f"CASE-{i:04d}" for i in (4, 5, 6, 8, 11, 14, 15)],
        "filters": {"category": ["Requiere Seguimiento Menor"]}, "parent_population_count": 10,
        "parent_scope_ref": "b" * 64, "metrics_discussed": ["model_score", "rule_score"],
        "evidence_refs": ["RUN-EV-AN-0123456789ABCDEFABCD"],
        "source_investigation_id": "c" * 32, "source_turn": 1,
        "provenance": "validated_analytical_filter"}
    group_a = AnalyticalGroup.model_validate(base)
    group_b = AnalyticalGroup.model_validate({**base, "group_id": "d" * 24,
        "case_aliases": ["CASE-0001", "CASE-0002"], "filters": {"priority": ["Alta"]}})
    all_aliases = {f"CASE-{i:04d}" for i in (1, 2, 3, 4, 5, 6, 8, 11, 14, 15)}
    assert resolve_referent("analiza estos casos", AnalyticalContext(turn_count=1,
        groups=[group_a], active_group_id=group_a.group_id).model_dump(mode="json"),
        scope_ref="b" * 64, authorized_aliases=all_aliases, previous_turn=1)["group"]["group_id"] == group_a.group_id
    ambiguous = resolve_referent("analiza estos casos", AnalyticalContext(turn_count=1,
        groups=[group_a, group_b]).model_dump(mode="json"), scope_ref="b" * 64,
        authorized_aliases=all_aliases, previous_turn=1)
    assert ambiguous == {"status": "ambiguous", "group": None}
    nested = AnalyticalGroup.model_validate({**base, "group_id": "e" * 24,
        "case_aliases": ["CASE-0004", "CASE-0005"], "filters": {"priority": ["Alta"]}})
    assert resolve_referent("analiza esos casos", AnalyticalContext(turn_count=1,
        groups=[group_a, nested]).model_dump(mode="json"), scope_ref="b" * 64,
        authorized_aliases=all_aliases, previous_turn=1) == {"status": "ambiguous", "group": None}
    changed_scope = resolve_referent("analiza estos casos", AnalyticalContext(turn_count=1,
        groups=[group_a]).model_dump(mode="json"), scope_ref="e" * 64,
        authorized_aliases=all_aliases, previous_turn=1)
    assert changed_scope == {"status": "ambiguous", "group": None}
    fabricated_alias = {"CASE-9999"}
    assert resolve_referent("analiza estos casos", AnalyticalContext(turn_count=1,
        groups=[group_a]).model_dump(mode="json"), scope_ref="b" * 64,
        authorized_aliases=fabricated_alias, previous_turn=1) == {"status": "ambiguous", "group": None}
    assert resolve_referent("calcula un promedio", empty_context(), scope_ref="b" * 64,
        authorized_aliases=all_aliases, previous_turn=0) == {"status": "none", "group": None}


def test_analytical_context_storage_is_append_only_scoped_and_optimistic(tmp_path, monkeypatch):
    from fraudguard import config
    from fraudguard.investigator_context import context_digest, empty_context
    from fraudguard.investigator_store import InvestigatorAuditStore, create_schema, make_engine

    monkeypatch.setattr(config, "HASH_SALT", "synthetic-analytical-context-test-salt")
    engine = make_engine(f"sqlite:///{tmp_path / 'context.sqlite'}")
    create_schema(engine)
    store = InvestigatorAuditStore(engine)
    state = empty_context()
    initial_digest = context_digest(state)
    first = store.append_analytical_context("a" * 64, "b" * 32, "c" * 64,
        state, initial_digest, "d" * 32)
    assert first["version"] == 1
    assert store.load_analytical_context("a" * 64, "b" * 32, "c" * 64)["digest"] == first["digest"]
    store.begin("d" * 32, "b" * 32, "c" * 32, "CASE-0001", "offline-fixture")
    store.record_context_event("d" * 32, referent_status="resolved", group_id="a" * 24,
        group_case_count=7, source_turn=1, selected_tool="get_risk_group_profile",
        parse_status="valid", finish_reason="stop", fallback_cause="none")
    from sqlalchemy import inspect
    assert "selected_tool" in {item["name"] for item in inspect(engine).get_columns(
        "investigator_context_events")}
    changed = {**state, "turn_count": 1}
    store.append_analytical_context("a" * 64, "b" * 32, "c" * 64,
        changed, first["digest"], "d" * 32)
    with pytest.raises(ValueError, match="changed_since_read"):
        store.append_analytical_context("a" * 64, "b" * 32, "c" * 64,
            state, first["digest"], "e" * 32)
    assert store.load_analytical_context("a" * 64, "f" * 32, "c" * 64) is None
    engine.dispose()


def test_signed_continuity_token_binds_analytical_context(monkeypatch):
    from fraudguard import config
    from fraudguard.investigator_context import context_digest, empty_context
    from fraudguard.investigator_conversation import issue_continuity_token, verify_continuity_token

    monkeypatch.setattr(config, "HASH_SALT", "synthetic-analytical-context-test-salt")
    state = empty_context()
    digest = context_digest(state)
    signed_context = issue_continuity_token(conversation_id="conversation-fixture", analyst="analyst-fixture",
        scope="scope-fixture", history=[{"role": "user", "content": "identify a group", "evidence_refs": []},
        {"role": "assistant", "content": "Seven cases", "evidence_refs": []}], turn_count=1,
        analytical_context_digest=digest)
    assert verify_continuity_token(signed_context, conversation_id="conversation-fixture", analyst="analyst-fixture",
        scope="scope-fixture", history=[{"role": "user", "content": "identify a group", "evidence_refs": []},
        {"role": "assistant", "content": "Seven cases", "evidence_refs": []}],
        analytical_context_digest=digest) == 1
    with pytest.raises(ValueError, match="analytical_context_mismatch"):
        from fraudguard.investigator_context import AnalyticalContext
        changed_digest = context_digest(AnalyticalContext(turn_count=2))
        verify_continuity_token(signed_context, conversation_id="conversation-fixture", analyst="analyst-fixture",
            scope="scope-fixture", history=[{"role": "user", "content": "identify a group", "evidence_refs": []},
            {"role": "assistant", "content": "Seven cases", "evidence_refs": []}],
            analytical_context_digest=changed_digest)


def test_mcp_uses_exact_resolved_group_and_rejects_population_widening(tmp_path):
    from fraudguard.investigator_analytics import get_risk_group_profile

    records = ten_case_records()
    aliases = [row["case_ref"] for row in records if row["category"] == "Requiere Seguimiento Menor"]
    reference_group = {"group_id": "a" * 24, "name": "Requiere Seguimiento Menor",
        "definition": "Validated category filter", "case_aliases": aliases,
        "filters": {"category": ["Requiere Seguimiento Menor"]}, "parent_population_count": 10,
        "parent_scope_ref": "b" * 64, "metrics_discussed": ["model_score", "rule_score"],
        "evidence_refs": ["RUN-EV-AN-0123456789ABCDEFABCD"],
        "source_investigation_id": "c" * 32, "source_turn": 1,
        "provenance": "validated_analytical_filter"}
    context = {"case_alias": "CASE-0001", "case_aliases": [row["case_ref"] for row in records],
        "case_records": records, "evidence_namespace": "mcp-context-group",
        "analytical_reference_group": reference_group,
        "tools": {"get_data_availability": {"status": "AVAILABLE", "evidence_refs": []}}}
    context_path = tmp_path / "context.json"
    context_path.write_text(json.dumps(context))
    params_env = {"PYTHONPATH": os.pathsep.join([str(Path(__file__).resolve().parents[1] / "src")]),
        "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(context_path), "PYTHONDONTWRITEBYTECODE": "1"}

    async def run():
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        params = StdioServerParameters(command=sys.executable, args=["-m", "fraudguard.mcp_server"], env=params_env)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                profile = await client.call_tool("get_risk_group_profile", {"group": {}})
                assert profile.structuredContent["group_count"] == 7
                assert profile.structuredContent["population_count"] == 7
                selected = await client.call_tool("compare_selected_cases", {"case_refs": aliases})
                assert selected.structuredContent["status"] == "AVAILABLE"
                assert selected.structuredContent["case_count"] == 7
                widened = await client.call_tool("compare_selected_cases", {
                    "case_refs": [row["case_ref"] for row in records]})
                assert widened.structuredContent["status"] == "OUT_OF_SCOPE"
                summaries = await client.call_tool("get_selected_case_summaries", {
                    "case_refs": [row["case_ref"] for row in records]})
                assert summaries.structuredContent["status"] == "OUT_OF_SCOPE"
                whole_run = await client.call_tool("get_execution_summary", {})
                assert whole_run.structuredContent["status"] == "OUT_OF_SCOPE"

    asyncio.run(run())


def test_synthesis_truncation_is_classified_without_provider_calls(monkeypatch):
    from langchain_core.messages import AIMessage
    from fraudguard import config
    from fraudguard.investigator import OpenRouterToolPlanner, SynthesisFailure

    class Budget:
        def snapshot(self): return {"http_requests": 1}

    from types import SimpleNamespace
    async def fake_invoke(*_args, **_kwargs):
        return SimpleNamespace(content="", tool_calls=[],
            usage_metadata={"input_tokens": 10, "output_tokens": 8000,
                "output_token_details": {"reasoning": 7900}},
            response_metadata={"finish_reason": "length", "model_name": "offline-fixture", "cost": 0.0})

    import fraudguard.llm as llm
    monkeypatch.setattr(llm, "invocar_herramientas_openrouter_async", fake_invoke)
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "offline-fixture-key")
    planner = OpenRouterToolPlanner("offline-fixture")
    planner.budget, planner.audit, planner.run_id = Budget(), object(), "f" * 32
    with pytest.raises(SynthesisFailure) as error:
        asyncio.run(planner.synthesize(question="analiza el grupo", intent="ANALYSIS",
            topics=["RISK_GROUP_PROFILE"], evidence=[{"evidence_ref": "RUN-EV-AN-0123456789ABCDEFABCD",
                "source": "investigator_analytics", "summary": "Grupo agregado"}], conversation=[]))
    assert error.value.code == "synthesis_truncated"
    assert planner.synthesis_parse_status == "truncated"


def test_synthesis_compaction_keeps_verified_aggregate_and_member_references_only():
    from fraudguard.investigator_context import compact_evidence_for_synthesis

    evidence = [{"evidence_ref": "RUN-EV-AN-1234567890ABCDEFABCD",
        "source": "investigator_analytics", "summary": "Verified seven-case aggregate",
        "facts": {"case_count": 7, "median": 0.71}},
        *[{"evidence_ref": f"CMP-EV-CASE-{index:04d}", "source": "case",
           "case_ref": f"CASE-{index:04d}", "summary": "sensitive raw detail",
           "facts": {"private_detail": "must not be copied into synthesis"}}
          for index in range(1, 5)]]
    compacted = compact_evidence_for_synthesis(evidence, max_items=4)
    assert compacted[0] == evidence[0]
    assert len(compacted) == 4
    assert [item["evidence_ref"] for item in compacted[1:]] == [
        "CMP-EV-CASE-0001", "CMP-EV-CASE-0002", "CMP-EV-CASE-0003"]
    assert all(set(item) == {"evidence_ref", "case_ref", "source"} for item in compacted[1:])


def test_api_planner_mcp_validation_renderer_keep_referential_group_exact(monkeypatch, tmp_path):
    import json
    from fastapi.testclient import TestClient
    from fraudguard.api import app
    import fraudguard.investigator_service as service
    from fraudguard.schemas import InvestigatorSynthesisDraft
    from test_f16c5e2_fix_conversation import (_setup, ANALYST_TOKEN, RUN_ID)

    _setup(monkeypatch, tmp_path)
    rows = [{"id": index, "cliente_id": f"synthetic-case-{index:04d}",
        "categoria": "Requiere Seguimiento Menor" if index <= 7 else "Otra categoría",
        "prioridad": "High", "hallazgos": json.dumps([{"regla_id": "R11",
            "nombre": "Score de modelo", "evidencia": "fixture"}]),
        "score_modelo": 0.5 + index / 100, "score_reglas": index / 100,
        "n_tx": 2, "escalado_humano": True} for index in range(1, 11)]
    monkeypatch.setattr(service, "_ordered_run_cases", lambda *_: (
        {"run_id": RUN_ID, "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}, rows))

    class AnalyticalPlanner:
        def __init__(self, selector):
            self.selector = selector
            self.step = 0
            self.subject = None
            self.observed_group_result = None

        def bind_query(self, _budget, _audit, _run_id, *, authorized_subject=None, conversation=None):
            self.subject = authorized_subject or {}

        async def plan(self, _question, tools, history):
            if self.step == 0:
                assert "get_risk_group_profile" in {tool["name"] for tool in tools}
                self.step = 1
                return [{"id": "profile", "name": "get_risk_group_profile",
                    "arguments": {"group": self.selector, "intent": "ANALYSIS"}}]
            output = next(item["result"] for item in reversed(history)
                if item.get("_protocol") == "tool" and item.get("tool") == "get_risk_group_profile")
            self.observed_group_result = output
            return [{"id": "final", "name": "__final__", "arguments": {
                "status": "ANSWERED", "intent": "ANALYSIS", "topics": ["RISK_GROUP_PROFILE"],
                "evidence_refs": output["evidence_refs"], "limitation_codes": []}}]

        async def synthesize(self, *, topics, evidence, **_kwargs):
            return InvestigatorSynthesisDraft(claims=[{"kind": "FACT", "topics": topics,
                "evidence_refs": [item["evidence_ref"] for item in evidence],
                "text": "Perfil estadístico verificado."}], limitations=[])

    active = {"planner": None}
    monkeypatch.setattr(service, "Investigator", lambda **kwargs:
        __import__("fraudguard.investigator", fromlist=["Investigator"]).Investigator(
            planner=active["planner"], audit=kwargs["audit"]))
    with TestClient(app) as client:
        first_planner = AnalyticalPlanner({"category": ["Requiere Seguimiento Menor"]})
        active["planner"] = first_planner
        first = client.post("/investigations/unified", json={"run_id": RUN_ID,
            "all_cases": True, "question": "Analiza la categoría Requiere Seguimiento Menor",
        }, headers={"Authorization": f"Bearer {ANALYST_TOKEN}"})
        assert first.status_code == 200, first.text
        first_payload = first.json()
        assert first_payload["status"] == "ANSWERED"
        expected_aliases = {f"CASE-{index:04d}" for index in range(1, 8)}
        assert first_planner.observed_group_result["group_count"] == 7
        assert first_planner.observed_group_result["selection"]["selector"] == {
            "category": ["Requiere Seguimiento Menor"]}

        history = [{"role": "user", "content": "Analiza la categoría Requiere Seguimiento Menor",
                    "evidence_refs": []},
                   {"role": "assistant", "content": first_payload["response"],
                    "evidence_refs": [item["evidence_ref"] for item in first_payload["findings"]]}]
        second_planner = AnalyticalPlanner({})
        active["planner"] = second_planner
        second = client.post("/investigations/unified", json={"run_id": RUN_ID,
            "all_cases": True, "question": "Calcula scores para estos casos",
            "conversation_id": first_payload["conversation_id"],
            "continuity_token": first_payload["continuity_token"], "conversation": history,
        }, headers={"Authorization": f"Bearer {ANALYST_TOKEN}"})
        assert second.status_code == 200, second.text
        second_payload = second.json()
        group = second_planner.subject["analytical_reference_group"]
        assert set(group["case_aliases"]) == expected_aliases
        assert second_planner.observed_group_result["group_count"] == 7
        assert second_planner.observed_group_result["population_count"] == 7
        assert second_payload["status"] == "ANSWERED"
        assert second_payload["response"] == "Perfil estadístico verificado."
        assert second_payload["findings"]
        assert all(len(item["facts"]) <= 20 and len(item["summary"]) <= 500
                   for item in second_payload["findings"])
