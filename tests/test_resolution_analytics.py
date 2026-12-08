from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from fraudguard import resolution_analytics as analytics
from fraudguard.resolution_evidence import _stable_availability_for_fingerprint
from fraudguard.investigator import Investigator, SimulatedPlanner


def sample_rows():
    return [
        {"case_ref": "CASE-0001", "action": "CONTINUE_INVESTIGATION",
         "operational_category": "Requiere Seguimiento Menor", "recommendation_origin": "GENERATIVE_ENRICHED",
         "proposal_validation_status": "ACCEPTED", "proposal_rejection_reasons": [],
         "information_limitations": ["dna_unavailable"], "residual_risk_signals": ["active_rule"],
         "deterministic_action": "CONTINUE_INVESTIGATION", "generative_evidence_refs": ["DNA-EV-0001"],
         "deterministic_rationale": {"evidence_refs": ["CASE-EV-0001"]},
         "favorable_evidence": [{"evidence_ref": "CASE-EV-0001", "source": "operational_case",
             "metrics": {"model_score": 0.2, "rule_ids": ["R05"]}}], "contradictory_evidence": []},
        {"case_ref": "CASE-0002", "action": "ABSTAIN",
         "operational_category": "Posible Fraude", "recommendation_origin": "DETERMINISTIC_ONLY",
         "proposal_validation_status": "NOT_PROPOSED", "proposal_rejection_reasons": [],
         "information_limitations": ["history_insufficient"], "residual_risk_signals": [],
         "deterministic_action": "ABSTAIN", "generative_evidence_refs": [],
         "deterministic_rationale": None, "favorable_evidence": [], "contradictory_evidence": []},
    ]


def test_resolution_analytics_filters_denominators_and_distributions(monkeypatch):
    monkeypatch.setattr(analytics, "_validated_run", lambda *_: SimpleNamespace(resolution_run_id="a"*32))
    monkeypatch.setattr(analytics, "_rows", lambda *_args, **_kwargs: sample_rows())
    result = analytics.candidates(object(), "a"*32, limit=10, offset=0, action="ABSTAIN")
    assert result["total"] == 1 and result["items"][0]["case_ref"] == "CASE-0002"
    distribution = analytics.distribution(object(), "a"*32)
    assert distribution["scores_by_action"]["CONTINUE_INVESTIGATION"]["available"] == 1
    assert distribution["scores_by_action"]["ABSTAIN"]["missing"] == 1
    impact = analytics.generative_impact_from_rows(sample_rows())
    assert impact["accepted"] == 1 and impact["new_evidence_refs"] == 1


def test_filtered_distribution_and_blockers_use_all_matching_persisted_cases(monkeypatch):
    monkeypatch.setattr(analytics, "_validated_run", lambda *_: SimpleNamespace(resolution_run_id="a"*32))
    monkeypatch.setattr(analytics, "_rows", lambda *_args, **_kwargs: sample_rows())
    filtered = analytics.filtered_distribution(object(), "a"*32, action="ABSTAIN")
    assert filtered["population_scope"] == "FILTERED_POPULATION"
    assert filtered["population_cases"] == 1
    assert filtered["filters"] == {"action": "ABSTAIN"}
    assert set(filtered["scores_by_action"]) == {"ABSTAIN"}
    assert filtered["scores_by_action"]["ABSTAIN"]["missing"] == 1
    blocked = analytics.filtered_blockers(object(), "a"*32, category="Posible Fraude")
    assert blocked["population_cases"] == 1
    assert blocked["actions"] == {"ABSTAIN": 1}


def test_filtered_distribution_empty_population_is_explicit_and_scope_checked(monkeypatch):
    monkeypatch.setattr(analytics, "_validated_run", lambda *_: SimpleNamespace(resolution_run_id="a"*32))
    monkeypatch.setattr(analytics, "_rows", lambda *_args, **_kwargs: sample_rows())
    empty = analytics.filtered_distribution(object(), "a"*32, action="CLOSURE_CANDIDATE")
    assert empty["population_cases"] == 0
    assert empty["population_scope"] == "FILTERED_POPULATION"
    with pytest.raises(PermissionError):
        analytics.distribution(object(), "a"*32, case_refs=["CASE-9999"])


def test_resolution_candidate_sort_uses_requested_score_not_filter_score(monkeypatch):
    rows = sample_rows()
    rows[0]["favorable_evidence"][0]["metrics"]["rule_score"] = 0.91
    rows[1]["favorable_evidence"] = [{"source": "risk_model", "metrics": {"model_score": 0.1,
        "rule_score": 0.2}}]
    monkeypatch.setattr(analytics, "_validated_run", lambda *_: SimpleNamespace())
    monkeypatch.setattr(analytics, "_rows", lambda *_args, **_kwargs: rows)
    result = analytics.candidates(object(), "a" * 32, score_type="model_score",
                                  order_by="rule_score", descending=True)
    assert result["items"][0]["case_ref"] == "CASE-0001"


def test_score_exploration_bands_have_exclusive_and_inclusive_edges(monkeypatch):
    import copy
    values = [0.0, 0.3, 0.7, 1.0, None]
    rows = []
    for index, value in enumerate(values, 1):
        row = copy.deepcopy(sample_rows()[0])
        row["case_ref"] = f"CASE-{index:04d}"
        row["favorable_evidence"] = [] if value is None else [{"source": "risk_model", "metrics": {"model_score": value}}]
        rows.append(row)
    monkeypatch.setattr(analytics, "_validated_run", lambda *_: SimpleNamespace())
    monkeypatch.setattr(analytics, "_rows", lambda *_args, **_kwargs: rows)
    low = analytics.candidates(object(), "a" * 32, score_min=0, score_max=0.3 - 2e-16)
    medium = analytics.candidates(object(), "a" * 32, score_min=0.3, score_max=0.7 - 2e-16)
    high = analytics.candidates(object(), "a" * 32, score_min=0.7, score_max=1)
    assert [row["case_ref"] for row in low["items"]] == ["CASE-0001"]
    assert [row["case_ref"] for row in medium["items"]] == ["CASE-0002"]
    assert [row["case_ref"] for row in high["items"]] == ["CASE-0003", "CASE-0004"]


def test_resolution_group_compare_rejects_cross_scope_and_overlaps(monkeypatch):
    monkeypatch.setattr(analytics, "_validated_run", lambda *_: SimpleNamespace())
    monkeypatch.setattr(analytics, "_rows", lambda *_args, **_kwargs: sample_rows())
    result = analytics.compare_groups(object(), "b"*32, ["CASE-0001"], ["CASE-0002"])
    assert result["group_a"]["count"] == 1 and result["group_b"]["count"] == 1
    with pytest.raises(ValueError):
        analytics.compare_groups(object(), "b"*32, ["CASE-0001"], ["CASE-0001"])
    with pytest.raises(PermissionError):
        analytics.compare_groups(object(), "b"*32, ["CASE-9999"])


def test_source_fingerprint_ignores_volatile_selection_timing_only():
    first = {"CASE-0001": {"fraud_dna": {"status": "AVAILABLE", "selection_elapsed_ms": 1.2,
        "selected_snapshot_count": 2}, "fraud_network": {"status": "UNAVAILABLE", "reason": "no_snapshot"}}}
    second = {"CASE-0001": {"fraud_dna": {"status": "AVAILABLE", "selection_elapsed_ms": 8.9,
        "selected_snapshot_count": 2}, "fraud_network": {"status": "UNAVAILABLE", "reason": "no_snapshot"}}}
    assert _stable_availability_for_fingerprint(first) == _stable_availability_for_fingerprint(second)
    second["CASE-0001"]["fraud_dna"]["selected_snapshot_count"] = 3
    assert _stable_availability_for_fingerprint(first) != _stable_availability_for_fingerprint(second)


def test_resolution_mcp_tools_use_stdio_and_enforce_scope(tmp_path):
    rows = sample_rows()
    context = {"case_alias": "CASE-0001", "case_aliases": ["CASE-0001", "CASE-0002"],
        "resolution_run_id": "a"*32, "resolution_case_scope": ["CASE-0001", "CASE-0002"],
        "resolution_groups": {"group_a": ["CASE-0001"], "group_b": ["CASE-0002"]},
        "resolution_recommendations": rows,
        "resolution_ref_by_case": {"CASE-0001": "RES-EV-0123456789-CASE-0001",
                                    "CASE-0002": "RES-EV-0123456789-CASE-0002"},
        "resolution_run_summary": {"status": "COMPLETED", "eligible_cases": 2,
            "processed_cases": 2, "policy_version": "resolution-policy-v3"},
        "resolution_policy_comparison": {"status": "AVAILABLE", "profiles": {}}, "tools": {}}
    async def run():
        context_path = tmp_path / "context.json"
        context_path.write_text(json.dumps(context))
        context_path.chmod(0o600)
        src = Path(__file__).resolve().parents[1] / "src"
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        params = StdioServerParameters(command=sys.executable, args=["-m", "fraudguard.mcp_server"],
            env={"PYTHONPATH": str(src), "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(context_path),
                 "PYTHONDONTWRITEBYTECODE": "1"})
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                tools = await client.list_tools()
                names = {item.name for item in tools.tools}
                assert {"get_resolution_summary", "get_resolution_candidates", "explain_resolution",
                    "get_resolution_blockers", "get_resolution_distribution", "compare_resolution_groups",
                    "compare_resolution_policies", "get_resolution_generative_impact",
                    "get_resolution_performance"} <= names
                summary = (await client.call_tool("get_resolution_summary", {})).structuredContent
                assert summary["recommendation_distribution"]["ABSTAIN"] == 1
                explain = (await client.call_tool("explain_resolution", {"case_ref": "CASE-0001"})).structuredContent
                assert explain["status"] == "AVAILABLE"
                assert explain["evidence_refs"] == ["RES-EV-0123456789-CASE-0001"]
                denied = (await client.call_tool("explain_resolution", {"case_ref": "CASE-9999"})).structuredContent
                assert denied["status"] == "OUT_OF_SCOPE"
                comparison = (await client.call_tool("compare_resolution_groups", {
                    "group_a": ["CASE-0001"], "group_b": ["CASE-0002"]})).structuredContent
                assert comparison["status"] == "AVAILABLE"
                changed = (await client.call_tool("compare_resolution_groups", {
                    "group_a": ["CASE-0002"], "group_b": ["CASE-0001"]})).structuredContent
                assert changed["status"] == "OUT_OF_SCOPE"
    asyncio.run(run())


def test_investigator_planner_uses_resolution_mcp_evidence_end_to_end(tmp_path):
    async def run():
        data = {"case_alias": "CASE-0001", "case_aliases": ["CASE-0001"],
            "resolution_run_id": "a"*32, "resolution_case_scope": ["CASE-0001"],
            "resolution_ref_by_case": {"CASE-0001": "RES-EV-0123456789-CASE-0001"},
            "resolution_run_evidence_ref": "RES-EV-0123456789-RUN",
            "resolution_scope_case_count": 1, "resolution_recommendations": sample_rows()[:1],
            "resolution_run_summary": {"status": "COMPLETED", "eligible_cases": 1,
                "processed_cases": 1, "policy_version": "resolution-policy-v3"},
            "resolution_policy_comparison": {"status": "AVAILABLE", "profiles": {}},
            "tools": {"get_resolution_summary": {"status": "AVAILABLE"},
                      "explain_resolution": {"status": "AVAILABLE"}}}
        planner = SimulatedPlanner([
            [{"id": "resolution-explain", "name": "explain_resolution",
              "arguments": {"case_ref": "CASE-0001"}}],
            [{"id": "final", "name": "__final__", "arguments": {
                "evidence_refs": ["RES-EV-0123456789-CASE-0001"],
                "status": "ANSWERED", "limitation_codes": []}}],
        ])
        result = await Investigator(planner=planner).investigate(
            question="Explica la recomendación experimental", context=data, role="analista")
        assert result["status"] == "EVIDENCE_BACKED"
        assert result["findings"] == ["RES-EV-0123456789-CASE-0001"]
        assert result["budget"]["tool_calls"] == 1
    asyncio.run(run())
