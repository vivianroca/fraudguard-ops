from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def sample_records():
    return [
        {"case_ref": "CASE-0001", "category": "Seguimiento", "priority": "Alta",
         "model_score": 0.82, "rule_score": 0.4, "transaction_count": 5, "human_review": True,
         "rules": [{"rule_id": "R09", "name": "Concentración", "evidence": "100% producto C"},
                   {"rule_id": "R11", "name": "Score alto", "evidence": "máximo 0.82"}],
         "missing_fields": []},
        {"case_ref": "CASE-0002", "category": "Posible Fraude", "priority": "Media",
         "model_score": 0.2, "rule_score": 0.1, "transaction_count": 3, "human_review": False,
         "rules": [{"rule_id": "R09", "name": "Concentración", "evidence": "80% producto C"}],
         "missing_fields": []},
    ]


def test_comparison_math_uses_persisted_case_values_only():
    from fraudguard.investigator_compare import compare_case_records
    result = compare_case_records(sample_records(), ["CASE-0001", "CASE-0002"])
    assert result["case_count"] == 2
    assert result["category_distribution"] == {"Posible Fraude": 1, "Seguimiento": 1}
    assert result["priority_distribution"] == {"Alta": 1, "Media": 1}
    assert result["score_distribution"]["minimum"] == 0.2
    assert result["score_distribution"]["maximum"] == 0.82
    assert result["score_distribution"]["median"] == 0.51
    assert result["score_distribution"]["highest_scoring_cases"] == ["CASE-0001"]
    assert result["common_rules"] == ["R09"]
    assert result["rule_frequency"] == [
        {"rule_id": "R09", "name": "Concentración", "count": 2,
         "case_refs": ["CASE-0001", "CASE-0002"]},
        {"rule_id": "R11", "name": "Score alto", "count": 1, "case_refs": ["CASE-0001"]},
    ]
    assert result["human_review"] == {"required": 1, "percentage": 50.0}
    assert "unique customer" in " ".join(result["limitations"])


def test_compare_context_resolves_all_aliases_against_same_run(monkeypatch):
    import fraudguard.investigator_service as service
    from fraudguard import config
    run = {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}
    rows = [{"cliente_id": "persisted-id-1", "categoria": "Seguimiento", "prioridad": "Alta",
             "hallazgos": json.dumps([{"regla_id": "R09", "nombre": "Concentración", "evidencia": "80% C"}]),
             "score_modelo": .8, "score_reglas": .4, "n_tx": 3, "escalado_humano": True},
            {"cliente_id": "persisted-id-2", "categoria": "Seguimiento", "prioridad": "Media",
             "hallazgos": "[]", "score_modelo": .2, "score_reglas": .1, "n_tx": 2,
             "escalado_humano": False}]
    monkeypatch.setattr(service, "_ordered_run_cases", lambda _audit, _run: (run, rows)
        if _run == run["run_id"] else (_ for _ in ()).throw(service.InvestigatorScopeNotFound("not_found")))
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_COMPARE_CASES", 20)
    context, primary, catalog = service.build_compare_case_context(object(), run["run_id"],
        ["CASE-0001", "CASE-0002"])
    assert primary == "CASE-0001"
    assert context["case_aliases"] == ["CASE-0001", "CASE-0002"]
    assert "persisted-id" not in json.dumps(context)
    assert set(context["comparison"]["evidence_refs"]) == set(catalog)
    assert catalog["CMP-EV-CASE-0001"]["category"] == "Seguimiento"
    with __import__("pytest").raises(service.InvestigatorScopeNotFound):
        service.build_compare_case_context(object(), run["run_id"], ["CASE-0001", "CASE-0003"])


def test_resolution_selected_case_evidence_is_catalogued_and_renders_without_model_claims():
    from fraudguard.investigator_service import _resolution_evidence_context, render_investigation_result

    aliases = [f"CASE-{index:04d}" for index in range(2, 7)]
    recommendations = [{"case_ref": alias, "action": "CONTINUE_INVESTIGATION",
        "favorable_evidence": [{"evidence_ref": f"RES-EV-{alias}-RULE-01",
            "source": "operational_rules", "summary": f"Persisted rule evidence for {alias}",
            "metrics": {"rule_id": "R09"}, "limitations": ["synthetic_fixture_only"]}],
        "contradictory_evidence": []} for alias in aliases]
    by_case, catalog = _resolution_evidence_context(recommendations)
    evidence = [row for alias in aliases for row in by_case[alias]]
    refs = [row["evidence_ref"] for row in evidence]
    context = {"case_aliases": aliases}
    result = {"status": "INSUFFICIENT", "intent": "ANALYSIS", "topics": ["CASE_EVIDENCE"],
        "findings": [], "limitations": ["planning_budget_exhausted"],
        "consulted_tools": [{"tool": "get_selected_case_evidence", "result": {
            "status": "AVAILABLE", "evidence": evidence, "evidence_refs": refs, "has_more": False}}]}

    status, answer, findings = render_investigation_result(result, context, catalog,
        question="¿Qué evidencia existe para estos casos?")

    assert status == "ANSWERED"
    assert all(alias in answer for alias in aliases)
    assert [row["evidence_ref"] for row in findings] == refs
    assert all(row["source"] == "investigator_analytics" for row in findings)


def test_selected_case_evidence_fallback_marks_incomplete_alias_scope_partial():
    from fraudguard.investigator_service import _resolution_evidence_context, render_investigation_result

    aliases = ["CASE-0002", "CASE-0003"]
    by_case, catalog = _resolution_evidence_context([{"case_ref": alias, "action": "ABSTAIN",
        "favorable_evidence": [{"evidence_ref": f"RES-EV-{alias}-SUMMARY", "source": "operational_case",
            "summary": f"Persisted summary for {alias}"}], "contradictory_evidence": []} for alias in aliases])
    row = by_case[aliases[0]][0]
    result = {"status": "INSUFFICIENT", "intent": "ANALYSIS", "topics": ["CASE_EVIDENCE"],
        "findings": [], "limitations": ["planning_budget_exhausted"],
        "consulted_tools": [{"tool": "get_selected_case_evidence", "result": {
            "status": "AVAILABLE", "evidence": [row], "evidence_refs": [row["evidence_ref"]],
            "has_more": True}}]}

    status, answer, findings = render_investigation_result(result, {"case_aliases": aliases}, catalog,
        question="¿Qué evidencia existe para estos casos?")

    assert status == "PARTIAL"
    assert "1 de 2" in answer
    assert len(findings) == 1 and findings[0]["facts"]["case_ref"] == aliases[0]


def test_mcp_compare_tools_enforce_selection_scope_and_return_references(tmp_path):
    from fraudguard.investigator_compare import compare_case_records
    records = sample_records()
    comparison = compare_case_records(records)
    resolution_evidence_by_case = {row["case_ref"]: [{
        "case_ref": row["case_ref"], "evidence_ref": f"RES-EV-{row['case_ref']}-RULE-01",
        "source": "operational_rules", "summary": f"Resolution evidence for {row['case_ref']}",
        "metrics": {"rule_id": "R09"}, "limitations": [],
    }] for row in records}
    context = {"case_alias": "CASE-0001", "case_aliases": ["CASE-0001", "CASE-0002"],
        "case_records": records, "tools": {"compare_selected_cases": comparison},
        "entity_aliases": [], "resolution_case_scope": ["CASE-0001", "CASE-0002"],
        "resolution_evidence_by_case": resolution_evidence_by_case}

    async def run():
        context_path = tmp_path / "compare-context.json"
        context_path.write_text(json.dumps(context))
        context_path.chmod(0o600)
        source = Path(__file__).resolve().parents[1] / "src"
        params = StdioServerParameters(command=sys.executable, args=["-m", "fraudguard.mcp_server"],
            env={"PYTHONPATH": os.pathsep.join([str(source)]),
                 "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(context_path),
                 "PYTHONDONTWRITEBYTECODE": "1"})
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                listed = await client.list_tools()
                assert {"get_selected_case_summaries", "compare_selected_cases",
                        "get_selected_case_evidence"} <= {tool.name for tool in listed.tools}
                actual = await client.call_tool("compare_selected_cases",
                    {"case_refs": ["CASE-0001", "CASE-0002"]})
                assert actual.structuredContent["status"] == "AVAILABLE"
                assert actual.structuredContent["common_rules"] == ["R09"]
                assert actual.structuredContent["evidence_refs"] == ["CMP-EV-CASE-0001", "CMP-EV-CASE-0002"]
                out_of_scope = await client.call_tool("get_selected_case_summaries",
                    {"case_refs": ["CASE-0001", "CASE-0099"]})
                assert out_of_scope.structuredContent["status"] == "OUT_OF_SCOPE"
                narrowed = await client.call_tool("compare_selected_cases",
                    {"case_refs": ["CASE-0001"]})
                assert narrowed.isError or narrowed.structuredContent["status"] != "AVAILABLE"
                evidence = await client.call_tool("get_selected_case_evidence",
                    {"case_refs": ["CASE-0001", "CASE-0002"]})
                assert evidence.structuredContent["evidence_refs"] == [
                    "RES-EV-CASE-0001-RULE-01", "RES-EV-CASE-0002-RULE-01"]
                assert evidence.structuredContent["evidence"][0]["source"] == "operational_rules"
                partial = await client.call_tool("get_selected_case_evidence",
                    {"case_refs": ["CASE-0002"]})
                assert partial.structuredContent["status"] == "REJECTED"
                assert partial.structuredContent["reason"] == "selection_must_match_investigation_scope"
    asyncio.run(run())


def test_renderer_renders_only_complete_compared_scope_and_rejects_fabricated_refs():
    from fraudguard.investigator_compare import compare_case_records, comparison_facts
    from fraudguard.investigator_service import render_investigation_result
    records = sample_records()
    comparison = compare_case_records(records)
    aliases = ["CASE-0001", "CASE-0002"]
    catalog = {f"CMP-EV-{row['case_ref']}": {"source": "case", "summary": row["case_ref"],
        "case_ref": row["case_ref"], "category": row["category"], "priority": row["priority"],
        "model_score": row["model_score"], "rules": ",".join(x["rule_id"] for x in row["rules"])}
        for row in records}
    catalog["CMP-EV-CASE-0001"].update(comparison_facts(comparison))
    tools = [{"tool": "compare_selected_cases", "result": comparison}]
    context = {"case_aliases": aliases}
    planner_result = {"status": "INSUFFICIENT", "intent": "COMPARISON", "topics": ["CASE_COMPARISON"],
                      "findings": [], "limitations": ["insufficient_verified_evidence"],
                      "consulted_tools": tools}
    status, answer, findings = render_investigation_result(planner_result, context, catalog,
        question="¿Qué reglas tienen en común estos casos?")
    assert status == "ANSWERED"
    assert "R09" in answer and "50.0%" in answer
    assert len(findings) == 2
    assert all(finding["source"] == "case" for finding in findings)
    fake = {**planner_result, "limitations": ["invalid_or_unverified_final_response"],
        "consulted_tools": [{"tool": "compare_selected_cases", "result": {
            **comparison, "evidence_refs": ["CMP-EV-CASE-0001", "CMP-EV-CASE-9999"]}}]}
    assert render_investigation_result(fake, context, catalog,
        question="¿Qué reglas tienen en común estos casos?")[0] == "INSUFFICIENT"


def test_partial_synthesis_is_completed_from_full_selected_case_comparison():
    from fraudguard.investigator_compare import compare_case_records
    from fraudguard.investigator_service import render_investigation_result

    records = [
        {"case_ref": "CASE-0002", "category": "Seguimiento", "priority": "Alta",
         "model_score": .34, "rule_score": .38, "transaction_count": 5, "human_review": True,
         "rules": [{"rule_id": "R04", "name": "Rule 04", "evidence": "Recorded rule"}], "missing_fields": []},
        {"case_ref": "CASE-0003", "category": "Seguimiento", "priority": "Alta",
         "model_score": .32, "rule_score": .44, "transaction_count": 4, "human_review": True,
         "rules": [{"rule_id": "R05", "name": "Rule 05", "evidence": "Recorded rule"}], "missing_fields": []},
        {"case_ref": "CASE-0004", "category": "Seguimiento", "priority": "Alta",
         "model_score": .30, "rule_score": .58, "transaction_count": 6, "human_review": True,
         "rules": [{"rule_id": "R08", "name": "Rule 08", "evidence": "Recorded rule"},
                   {"rule_id": "R09", "name": "Rule 09", "evidence": "Recorded rule"}], "missing_fields": []},
        {"case_ref": "CASE-0005", "category": "Seguimiento", "priority": "Alta",
         "model_score": .07, "rule_score": .10, "transaction_count": 1, "human_review": True,
         "rules": [{"rule_id": "R07", "name": "Cliente sin historial", "evidence": "Recorded rule"}], "missing_fields": []},
        {"case_ref": "CASE-0006", "category": "Seguimiento", "priority": "Alta",
         "model_score": .07, "rule_score": .35, "transaction_count": 2, "human_review": True,
         "rules": [{"rule_id": "R10", "name": "Rule 10", "evidence": "Recorded rule"}], "missing_fields": []},
    ]
    aliases = [row["case_ref"] for row in records]
    comparison = compare_case_records(records, aliases)
    refs = comparison["evidence_refs"]
    catalog = {f"CMP-EV-{row['case_ref']}": {
        "source": "case", "summary": f"{row['case_ref']}: " + "; ".join(
            rule["rule_id"] + " " + rule["name"] for rule in row["rules"]),
        "case_ref": row["case_ref"], "rules": ",".join(rule["rule_id"] for rule in row["rules"]),
        "category": row["category"], "priority": row["priority"]} for row in records}
    tool_outputs = [{"tool": "compare_selected_cases", "result": comparison}]
    result = {"status": "EVIDENCE_BACKED", "intent": "COMPARISON",
        "topics": ["CASE_COMPARISON", "PRIORITIZATION"],
        "findings": ["CMP-EV-CASE-0002", "CMP-EV-CASE-0004", "CMP-EV-CASE-0005"], "limitations": [],
        "claims": [
            {"kind": "FACT", "text": "R07 solo aparece en CASE-0005; R08 y R09 en CASE-0004.",
             "topics": ["CASE_COMPARISON"],
             "evidence_refs": ["CMP-EV-CASE-0004", "CMP-EV-CASE-0005"]},
            {"kind": "FACT", "text": "999999 operaciones en la selección.",
             "topics": ["CASE_COMPARISON"], "evidence_refs": ["CMP-EV-CASE-0002"]}],
        "consulted_tools": tool_outputs}

    status, _answer, findings = render_investigation_result(result,
        {"case_aliases": aliases}, catalog, question="Resume las reglas de estos casos")

    assert status == "PARTIAL"
    assert all(alias in _answer for alias in aliases)
    assert [item["facts"]["case_ref"] for item in findings] == aliases
    assert [item["evidence_ref"] for item in findings] == refs


def test_investigator_uses_mcp_stdio_and_simulated_planner_for_compare():
    from fraudguard.investigator import Investigator, SimulatedPlanner
    from fraudguard.investigator_service import render_investigation_result
    from fraudguard.investigator_compare import compare_case_records
    records = sample_records()
    comparison = compare_case_records(records)
    refs = comparison["evidence_refs"]
    context = {"case_alias": "CASE-0001", "case_aliases": ["CASE-0001", "CASE-0002"],
        "target_entity_alias": "", "entity_aliases": [], "case_records": records,
        "tools": {"compare_selected_cases": comparison}}
    catalog = {ref: {"source": "case", "summary": alias, "case_ref": alias,
        "category": record["category"], "priority": record["priority"],
        "model_score": record["model_score"], "rules": ",".join(rule["rule_id"] for rule in record["rules"])}
        for alias, record, ref in zip(context["case_aliases"], records, refs)}
    planner = SimulatedPlanner([
        [{"id": "compare", "name": "compare_selected_cases",
          "arguments": {"case_refs": ["CASE-0001", "CASE-0002"]}}],
        [{"id": "final", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": "ANALYSIS", "topics": ["CASE_COMPARISON"],
            "evidence_refs": refs, "limitation_codes": []}}],
    ])
    async def run():
        result = await Investigator(planner=planner).investigate(
            question="¿Qué reglas tienen en común estos casos?", context=context, role="analista")
        status, answer, findings = render_investigation_result(result, context, catalog,
            question="¿Qué reglas tienen en común estos casos?")
        assert result["budget"]["tool_calls"] == 1, result
        assert result["budget"]["http_requests"] == 0
        assert result["consulted_tools"][0]["tool"] == "compare_selected_cases"
        assert status == "ANSWERED" and "R09" in answer
        assert [row["evidence_ref"] for row in findings] == refs
    asyncio.run(run())


def test_compare_request_schema_rejects_duplicate_or_oversized_selection():
    import pytest
    from pydantic import ValidationError
    from fraudguard.schemas import InvestigationCompareRequest
    with pytest.raises(ValidationError):
        InvestigationCompareRequest(run_id="a1b2c3d4e5f6",
            case_refs=["CASE-0001", "CASE-0001"], question="Compare these cases")
    with pytest.raises(ValidationError):
        InvestigationCompareRequest(run_id="a1b2c3d4e5f6",
            case_refs=[f"CASE-{index:04d}" for index in range(1, 22)], question="Compare these cases")
