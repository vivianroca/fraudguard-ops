from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from fraudguard.investigator_analytics import (
    RiskGroupSelector, compare_risk_groups, finding_catalog_entry, get_common_rule_patterns,
    get_risk_group_profile, get_rule_cooccurrence, get_score_distribution,
    verify_analytical_result,
)


def rows():
    return [
        {"case_ref": f"CASE-{i:04d}", "priority": "HIGH" if i <= 4 else "LOW",
         "category": "A" if i % 2 else "B", "human_review": i in (1, 2, 5),
         "model_score": (i - 1) / 10, "rule_score": (i - 1) / 20,
         "transaction_count": i * 2,
         "rules": ([{"rule_id": "R1", "name": "Rule one"}]
                   + ([{"rule_id": "R2", "name": "Rule two"}] if i in (1, 2, 5) else []))}
        for i in range(1, 7)
    ]


def population_27():
    # Controlled fixture: known rule frequencies; never treated as a production truth set.
    frequencies = {"R06": 6, "R07": 6, "R05": 5, "R09": 5, "R08": 4}
    assigned = {rule: set(range(offset, offset + count))
        for (rule, count), offset in zip(frequencies.items(), (1, 7, 13, 18, 23))}
    items = []
    for index in range(1, 28):
        rules = [{"rule_id": rule, "name": rule} for rule, cases in assigned.items()
                 if index in cases]
        items.append({"case_ref": f"CASE-{index:04d}",
            "priority": "High" if index <= 11 else "Medium" if index <= 19 else "Low",
            "category": "synthetic-A" if index % 2 else "synthetic-B",
            "human_review": index <= 13,
            "model_score": round((28-index)/27, 6), "rule_score": round((index-1)/26, 6),
            "transaction_count": 1 + (index % 4), "rules": rules})
    return items


def test_population_profile_and_frequency_are_not_display_shortlist_limited():
    data = get_risk_group_profile(rows(), {"priority": ["HIGH"]}, "abc123")
    assert data["status"] == "AVAILABLE"
    assert data["population_count"] == 6 and data["group_count"] == 4
    r1 = next(item for item in data["rule_frequency"] if item["rule_id"] == "R1")
    assert r1["case_count"] == 4 and r1["denominator_cases"] == 4 and r1["case_rate"] == 1
    assert data["human_review"]["required"] == 2
    assert verify_analytical_result("get_risk_group_profile", data, "abc123")
    altered = {**data, "group_count": 10}
    assert not verify_analytical_result("get_risk_group_profile", altered, "abc123")


def test_group_complement_differences_and_zero_denominators():
    result = compare_risk_groups(rows(), {"priority": ["HIGH"]}, None, True, "ns1")
    assert result["group_a"]["size"] == 4 and result["group_b"]["size"] == 2
    assert result["group_overlap_count"] == 0 and result["groups_disjoint"]
    mean_diff = result["dimensions"]["scores"]["statistics"]["model_score"]["difference_a_minus_b"]["mean"]
    assert mean_diff["absolute_a_minus_b"] == pytest.approx(-0.3)
    assert mean_diff["relative_to_b"] == pytest.approx(-2/3)
    assert result["dimensions"]["coverage"]["group_a"]["population"] == 4
    assert result["dimensions"]["human_review"]["group_a"]["known"] == 4
    r1 = next(item for item in result["dimensions"]["rules"]["items"] if item["rule_id"] == "R1")
    assert r1["group_a_count"] == 4 and r1["group_a_rate"] == 1
    assert r1["group_b_count"] == 2 and r1["group_b_rate"] == 1
    empty = compare_risk_groups(rows(), {"category": ["A"]}, {"category": ["B"]}, False, "ns1")
    assert empty["status"] == "AVAILABLE" and empty["group_overlap_count"] == 0
    assert compare_risk_groups(rows(), {"priority": ["HIGH"]}, None, False, "ns1")["status"] == "INVALID_ARGUMENT"


def test_compact_comparison_preserves_full_population_math_and_stays_under_global_limit():
    from fraudguard.investigator_analytics import COMPARISON_DIMENSIONS
    result = compare_risk_groups(population_27(), {"priority": ["High"]}, None, True, "compact-27")
    encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert result["population_count"] == 27
    assert result["group_a"]["size"] == 11 and result["group_b"]["size"] == 16
    assert set(result["dimensions"]) == set(COMPARISON_DIMENSIONS)
    assert len(encoded) < 6000
    assert verify_analytical_result("compare_risk_groups", result, "compact-27")
    assert finding_catalog_entry("compare_risk_groups", result, "compact-27")

    # Independent frequency and HITL calculations over the source fixture.
    rules = result["dimensions"]["rules"]
    r06 = next(item for item in rules["items"] if item["rule_id"] == "R06")
    assert r06["group_a_count"] == 6 and r06["group_a_rate"] == pytest.approx(6/11)
    hitl = result["dimensions"]["human_review"]
    assert hitl["group_a"]["required"] == 11 and hitl["group_a"]["percentage"] == 100
    assert hitl["group_b"]["required"] == 2 and hitl["group_b"]["known"] == 16
    model_delta = result["dimensions"]["scores"]["statistics"]["model_score"]["difference_a_minus_b"]
    rule_delta = result["dimensions"]["scores"]["statistics"]["rule_score"]["difference_a_minus_b"]
    assert model_delta["mean"]["absolute_a_minus_b"] == pytest.approx(0.5)
    assert rule_delta["mean"]["absolute_a_minus_b"] == pytest.approx(-13.5/26)
    rule_counts = {item["rule_id"]: (item["group_a_count"], item["group_b_count"])
                   for item in rules["items"]}
    assert rule_counts == {"R06": (6, 0), "R07": (5, 1), "R05": (0, 5),
                           "R09": (0, 5), "R08": (0, 4)}
    category_counts = {item["value"]: (item["group_a_count"], item["group_b_count"])
                       for item in result["dimensions"]["categories"]["items"]}
    assert category_counts == {"synthetic-A": (6, 8), "synthetic-B": (5, 8)}

    categories_only = compare_risk_groups(population_27(), {"priority": ["High"]}, None,
        True, "compact-27", ["categories"])
    assert list(categories_only["dimensions"]) == ["categories"]
    first_page = compare_risk_groups(population_27(), {"priority": ["High"]},
        {"priority": ["Medium", "Low"]}, False, "compact-27", ["rules"], rule_offset=0, rule_limit=2)
    second_page = compare_risk_groups(population_27(), {"priority": ["High"]},
        {"priority": ["Medium", "Low"]}, False, "compact-27", ["rules"], rule_offset=2, rule_limit=2)
    assert first_page["dimensions"]["rules"]["total_distinct_rules"] == 5
    assert first_page["dimensions"]["rules"]["has_more"]
    assert second_page["dimensions"]["rules"]["offset"] == 2
    assert first_page["evidence_ref"] != second_page["evidence_ref"]
    assert verify_analytical_result("compare_risk_groups", first_page, "compact-27")
    assert verify_analytical_result("compare_risk_groups", second_page, "compact-27")
    assert not verify_analytical_result("compare_risk_groups", {**first_page,
        "dimensions": {"rules": {"items": []}}}, "compact-27")
    assert compare_risk_groups(population_27(), {}, None, True, "compact-27",
        ["other"])["status"] == "INVALID_ARGUMENT"


def test_compact_comparison_evidence_renders_and_validates_catalog_entry():
    from fraudguard.investigator_service import render_investigation_result
    namespace = "compact-render-v1"
    data = compare_risk_groups(population_27(), {"priority": ["High"]}, None, True, namespace)
    entry = finding_catalog_entry("compare_risk_groups", data, namespace)
    assert entry is not None
    result = {"status": "EVIDENCE_BACKED", "findings": [data["evidence_ref"]],
        "intent": "COMPARISON", "topics": ["RISK_GROUP_COMPARISON"], "claims": [],
        "consulted_tools": [{"tool": "compare_risk_groups", "result": data}]}
    status, response, findings = render_investigation_result(result,
        {"evidence_namespace": namespace}, {data["evidence_ref"]: entry})
    assert status == "ANSWERED"
    assert "grupo A n=11" in response and "grupo B n=16" in response
    assert "R06 6/11" in response
    assert findings[0]["source"] == "investigator_analytics"
    assert verify_analytical_result("compare_risk_groups", data, namespace)


def test_cooccurrence_and_score_distribution_manual_values():
    co = get_rule_cooccurrence(rows(), {}, 1, 10, "ns2")
    pair = next(item for item in co["pairs"] if (item["rule_a"], item["rule_b"]) == ("R1", "R2"))
    assert pair["joint_case_count"] == 3
    assert pair["support"] == 0.5
    assert pair["confidence_a_to_b"] == 0.5
    assert pair["confidence_b_to_a"] == 1
    assert pair["lift"] == 1
    dist = get_score_distribution(rows(), "model_score", {}, "ns2")["distribution"]
    assert dist["available"] == 6 and dist["missing"] == 0
    assert dist["mean"] == 0.25 and dist["median"] == 0.25
    assert dist["quartiles"]["p25"] == 0.125 and dist["quartiles"]["p75"] == 0.375


def test_empty_groups_missing_values_and_strict_selector():
    assert get_risk_group_profile(rows(), {"priority": ["UNKNOWN"]}, "ns") ["status"] == "UNAVAILABLE"
    incomplete = rows(); incomplete[0]["model_score"] = None
    score = get_score_distribution(incomplete, "model_score", {}, "ns")["distribution"]
    assert score["available"] == 5 and score["missing"] == 1
    assert sum(item["count"] for item in score["histogram"]) == score["available"]
    missing_rules = rows(); missing_rules[0]["missing_fields"] = ["rules"]
    known = get_common_rule_patterns(missing_rules, {}, None, 15, "ns")
    r1 = next(item for item in known["patterns"] if item["rule_id"] == "R1")
    assert r1["denominator_cases"] == 5
    compared = compare_risk_groups(missing_rules, {"priority": ["HIGH"]}, None, True, "ns")
    assert compared["dimensions"]["coverage"]["group_a"]["rules"]["available_cases"] == 3
    try:
        RiskGroupSelector.model_validate({"priority": ["HIGH"], "sql": "select 1"})
    except Exception:
        pass
    else:
        raise AssertionError("unexpected selector field accepted")
    try:
        RiskGroupSelector.model_validate({"top_n": 3})
    except Exception:
        pass
    else:
        raise AssertionError("top_n without criterion accepted")


def test_analytical_tools_execute_over_real_mcp_stdio_with_whole_population(tmp_path):
    async def run():
        source = Path(__file__).resolve().parents[1] / "src"
        ctx = {"case_alias": "RUN-EXECUTION", "case_aliases": [], "execution_scope": True,
            "case_records": rows(), "evidence_namespace": "mcp123", "tools": {
                name: {"status": "AVAILABLE", "evidence_refs": []} for name in (
                    "get_risk_group_profile", "compare_risk_groups", "get_common_rule_patterns",
                    "get_rule_cooccurrence", "get_score_distribution")}}
        p = tmp_path / "context.json"; p.write_text(json.dumps(ctx)); p.chmod(0o600)
        params = StdioServerParameters(command=sys.executable, args=["-m", "fraudguard.mcp_server"],
            env={"PYTHONPATH": str(source), "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(p),
                 "PYTHONDONTWRITEBYTECODE": "1"})
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                listed = await client.list_tools()
                names = {tool.name for tool in listed.tools}
                assert {"get_risk_group_profile", "compare_risk_groups", "get_common_rule_patterns",
                        "get_rule_cooccurrence", "get_score_distribution"} <= names
                result = (await client.call_tool("get_risk_group_profile", {"group": {"priority": ["HIGH"]}})).structuredContent
                assert result["group_count"] == 4 and result["population_count"] == 6
                assert verify_analytical_result("get_risk_group_profile", result, "mcp123")
                patterns = (await client.call_tool("get_common_rule_patterns", {
                    "group": {"priority": ["HIGH"]}, "top_k": 15})).structuredContent
                assert patterns["status"] == "AVAILABLE" and patterns["group_count"] == 4
                compared = (await client.call_tool("compare_risk_groups", {
                    "group_a": {"priority": ["HIGH"]}, "complement": True})).structuredContent
                assert compared["status"] == "AVAILABLE"
                assert compared["group_a"]["size"] == 4 and compared["group_b"]["size"] == 2
                assert len(json.dumps(compared, separators=(",", ":")).encode()) < 6000
                assert verify_analytical_result("compare_risk_groups", compared, "mcp123")
                denied = await client.call_tool("get_risk_group_profile", {
                    "group": {"priority": ["HIGH"]}, "sql": "select *"})
                assert denied.isError or (denied.structuredContent or {}).get("status") in {
                    "REJECTED", "INVALID_ARGUMENT"}
        # Population tools are explicitly unavailable to a single-case scope.
        ctx["execution_scope"] = False; ctx["case_aliases"] = ["CASE-0001"]
        p.write_text(json.dumps(ctx))
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                denied = (await client.call_tool("get_risk_group_profile", {"group": {}})).structuredContent
                assert denied["status"] == "OUT_OF_SCOPE"
    asyncio.run(run())


def test_compact_compare_27_case_fixture_roundtrips_through_mcp_stdio(tmp_path):
    async def run():
        population = population_27()
        source = Path(__file__).resolve().parents[1] / "src"
        context = {"case_alias": "RUN-EXECUTION", "case_aliases": [], "execution_scope": True,
            "case_records": population, "evidence_namespace": "compact-mcp-27", "tools": {
                "compare_risk_groups": {"status": "AVAILABLE", "evidence_refs": []}}}
        context_path = tmp_path / "compact-context.json"
        context_path.write_text(json.dumps(context))
        context_path.chmod(0o600)
        params = StdioServerParameters(command=sys.executable, args=["-m", "fraudguard.mcp_server"],
            env={"PYTHONPATH": str(source), "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(context_path),
                 "PYTHONDONTWRITEBYTECODE": "1"})
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                response = await client.call_tool("compare_risk_groups", {
                    "group_a": {"priority": ["High"]}, "complement": True})
                result = response.structuredContent
                assert result["status"] == "AVAILABLE"
                assert result["population_count"] == 27
                assert result["group_a"]["size"] == 11 and result["group_b"]["size"] == 16
                assert result["dimensions"]["rules"]["group_a_denominator"] == 11
                assert len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()) < 6000
                assert verify_analytical_result("compare_risk_groups", result, "compact-mcp-27")
                assert finding_catalog_entry("compare_risk_groups", result, "compact-mcp-27")
    asyncio.run(run())


def test_full_population_27_case_known_aggregates_are_compact_and_complete():
    data = population_27()
    profile = get_risk_group_profile(data, {"priority": ["High"]}, "full27")
    assert profile["population_count"] == 27 and profile["group_count"] == 11
    common = get_common_rule_patterns(data, {}, None, 15, "full27")
    observed = {item["rule_id"]: item["case_count"] for item in common["patterns"]}
    assert observed == {"R06": 6, "R07": 6, "R05": 5, "R09": 5, "R08": 4}
    encoded = json.dumps(common, separators=(",", ":"), ensure_ascii=False).encode()
    assert len(encoded) < 6000
    assert common["group_count"] == 27
    assert common["patterns"][0]["denominator_cases"] == 27


def test_common_rule_patterns_reference_includes_rules_only_in_reference_group():
    data = [
        {"case_ref": "A1", "priority": "HIGH", "rules": [{"rule_id": "R_A", "name": "A"}]},
        {"case_ref": "A2", "priority": "HIGH", "rules": [{"rule_id": "R_A", "name": "A"}]},
        {"case_ref": "B1", "priority": "LOW", "rules": [{"rule_id": "R_B", "name": "B"}]},
        {"case_ref": "B2", "priority": "LOW", "rules": []},
    ]
    result = get_common_rule_patterns(data, {"priority": ["HIGH"]},
                                     {"priority": ["LOW"]}, 10, "ref-union")
    by_rule = {item["rule_id"]: item for item in result["patterns"]}
    assert by_rule["R_A"]["reference_count"] == 0
    assert by_rule["R_A"]["reference_rate"] == 0
    assert by_rule["R_B"]["case_count"] == 0
    assert by_rule["R_B"]["case_rate"] == 0
    assert by_rule["R_B"]["reference_count"] == 1
    assert by_rule["R_B"]["case_rate_difference"] == -0.5


def test_common_rule_patterns_zero_rule_denominator_is_not_reported_as_zero_rate():
    data = [
        {"case_ref": "A1", "priority": "HIGH", "rules": [], "missing_fields": ["rules"]},
        {"case_ref": "B1", "priority": "LOW", "rules": [{"rule_id": "R_B"}]},
    ]
    result = get_common_rule_patterns(data, {"priority": ["HIGH"]},
                                     {"priority": ["LOW"]}, 10, "zero-denom")
    assert result["patterns"][0]["case_rate"] is None
    assert result["patterns"][0]["case_rate_difference"] is None


def test_analytic_evidence_is_compatible_with_strict_renderer_and_reference_catalog():
    from fraudguard.investigator_service import render_investigation_result
    namespace = "renderer-v1"
    data = get_common_rule_patterns(population_27(), {}, None, 15, namespace)
    finding = finding_catalog_entry("get_common_rule_patterns", data, namespace)
    assert finding and finding["source"] == "investigator_analytics"
    result = {"status": "EVIDENCE_BACKED", "findings": [data["evidence_ref"]],
        "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"], "claims": [],
        "consulted_tools": [{"tool": "get_common_rule_patterns", "result": data}]}
    catalog = {data["evidence_ref"]: finding}
    status, answer, findings = render_investigation_result(result,
        {"evidence_namespace": namespace}, catalog)
    assert status == "ANSWERED" and "R06: 6 casos de 27 (22.2%)" in answer
    assert findings[0]["source"] == "investigator_analytics"
    result["findings"] = ["RUN-EV-AN-fake"]
    assert render_investigation_result(result, {"evidence_namespace": namespace}, catalog)[0] == "INSUFFICIENT"


def test_mocked_openrouter_planner_selects_analytical_tool_then_real_mcp_and_verified_renderer(monkeypatch):
    from fraudguard import config
    from fraudguard.investigator import Investigator, OpenRouterToolPlanner
    from fraudguard.investigator_compare import summarize_execution_records
    from fraudguard.investigator_service import render_investigation_result
    from fraudguard.investigator_analytics import get_common_rule_patterns
    from test_f16c5b_tool_protocol import _Audit

    population = population_27()
    namespace = "integrated-mock-v1"
    ref = get_common_rule_patterns(population, {"priority": ["High"]}, None, 15,
        namespace)["evidence_ref"]
    requests = []

    async def handler(request):
        payload = json.loads(request.content)
        requests.append(payload)
        if len(requests) == 1:
            message = {"role": "assistant", "content": None, "tool_calls": [{
                "id": "analytic-tool-1", "type": "function", "function": {
                    "name": "get_common_rule_patterns", "arguments": json.dumps({
                        "group": {"priority": ["High"]}, "top_k": 15, "intent": "ANALYSIS"})}}]}
        elif len(requests) == 2:
            message = {"role": "assistant", "content": None, "tool_calls": [{
                "id": "terminal-1", "type": "function", "function": {
                    "name": "__final__", "arguments": json.dumps({"status": "ANSWERED",
                        "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY"],
                        "evidence_refs": [ref], "limitation_codes": []})}}]}
        else:
            message = {"role": "assistant", "content": None, "tool_calls": [{
                "id": "synthesis-1", "type": "function", "function": {
                    "name": "__synthesis__", "arguments": json.dumps({"limitations": [],
                        "claims": [{"kind": "FACT", "topics": ["RULE_FREQUENCY"],
                            "evidence_refs": [ref], "text": "R06 aparece en 6 casos del grupo."}]})}}]}
        return httpx.Response(200, json={"id": f"mock-{len(requests)}", "object": "chat.completion",
            "created": 1, "system_fingerprint": None, "model": "deepseek/deepseek-v4.1-flash-1017",
            "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30}}, request=request)

    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-test-key")
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 6)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 6)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 8)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 6)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_OUTPUT_TOKENS", 2000)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_INPUT_BYTES_UTF8", 64_000)
    summary = summarize_execution_records(population)
    context = {"case_alias": "RUN-EXECUTION", "case_aliases": [], "execution_scope": True,
        "case_records": population, "execution_summary": summary, "evidence_namespace": namespace,
        "run_as_of": "2026-01-01T00:00:00Z", "target_entity_alias": "", "entity_aliases": [],
        "tools": {"get_execution_summary": summary,
            "get_execution_case_details": {"status": "AVAILABLE", "evidence_refs": []},
            "get_execution_priority_candidates": {"status": "AVAILABLE", "evidence_refs": []},
            **{name: {"status": "AVAILABLE", "evidence_refs": []} for name in (
                "get_risk_group_profile", "compare_risk_groups", "get_common_rule_patterns",
                "get_rule_cooccurrence", "get_score_distribution")}}}
    audit = _Audit()
    planner = OpenRouterToolPlanner(async_transport=httpx.MockTransport(handler))

    async def execute():
        result = await Investigator(planner=planner, audit=audit, max_input_bytes=64_000).investigate(
            question="¿Qué reglas son frecuentes en el grupo de prioridad alta?",
            context=context, role="analista", investigation_id="e" * 32)
        return result
    result = asyncio.run(execute())
    assert result["status"] == "EVIDENCE_BACKED", (
        f"requests={len(requests)} result={json.dumps(result, ensure_ascii=False)}")
    assert "get_common_rule_patterns" in {call["function"]["name"] for call in requests[0]["tools"]}
    assert len(requests) == 3
    assert [message["role"] for message in requests[1]["messages"]] == ["system", "user", "assistant", "tool"]
    assert requests[1]["messages"][-1]["tool_call_id"] == "analytic-tool-1"
    assert ref in result["findings"] and result["budget"]["tool_calls"] == 1
    status, answer, findings = render_investigation_result(result, context,
        context["evidence_catalog"])
    assert status == "ANSWERED" and "6 casos" in answer
    assert findings[0]["source"] == "investigator_analytics"
