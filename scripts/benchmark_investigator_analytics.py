"""Offline MCP round-trip comparison: shortlist/detail versus population aggregation."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def fixture():
    frequencies = {"R06": 6, "R07": 6, "R05": 5, "R09": 5, "R08": 4}
    starts = {"R06": 1, "R07": 7, "R05": 13, "R09": 18, "R08": 23}
    records = []
    for index in range(1, 28):
        rules = [{"rule_id": rule, "name": rule} for rule, start in starts.items()
                 if start <= index < start + frequencies[rule]]
        records.append({"case_ref": f"CASE-{index:04d}",
            "priority": "High" if index <= 11 else "Medium" if index <= 19 else "Low",
            "category": "synthetic-A" if index % 2 else "synthetic-B",
            "human_review": index <= 13, "model_score": round((28-index)/27, 6),
            "rule_score": round((index-1)/26, 6), "transaction_count": 1 + index % 4,
            "rules": rules, "missing_fields": []})
    return records


async def main():
    from fraudguard.investigator_compare import prioritize_execution_records, summarize_execution_records
    records = fixture()
    summary = summarize_execution_records(records)
    context = {"case_alias": "RUN-EXECUTION", "case_aliases": [], "execution_scope": True,
        "case_records": records, "execution_summary": summary, "evidence_namespace": "perf-fixture-v1",
        "tools": {"get_execution_summary": summary,
            "get_execution_priority_candidates": {"status": "AVAILABLE", "evidence_refs": []},
            "get_execution_case_details": {"status": "AVAILABLE", "evidence_refs": []},
            **{name: {"status": "AVAILABLE", "evidence_refs": []} for name in (
                "get_risk_group_profile", "compare_risk_groups", "get_common_rule_patterns",
                "get_rule_cooccurrence", "get_score_distribution")}}}
    with tempfile.TemporaryDirectory(prefix="fraudguard-analytics-") as directory:
        ctx_path = Path(directory) / "context.json"
        ctx_path.write_text(json.dumps(context, ensure_ascii=False))
        ctx_path.chmod(0o600)
        env = {"PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
               "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(ctx_path),
               "PYTHONDONTWRITEBYTECODE": "1"}
        params = StdioServerParameters(command=sys.executable, args=["-m", "fraudguard.mcp_server"], env=env)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize(); await client.list_tools()
                measurements = {}
                begin = time.perf_counter()
                candidates = (await client.call_tool("get_execution_priority_candidates", {"limit": 10})).structuredContent
                summary_result = (await client.call_tool("get_execution_summary", {})).structuredContent
                details = (await client.call_tool("get_execution_case_details", {
                    "case_refs": [item["case_ref"] for item in candidates["candidates"][:3]]})).structuredContent
                old_elapsed = (time.perf_counter() - begin) * 1000
                old_bytes = sum(len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode())
                                for item in (candidates, summary_result, details))
                begin = time.perf_counter()
                analytical = (await client.call_tool("get_common_rule_patterns", {
                    "group": {}, "top_k": 15})).structuredContent
                new_elapsed = (time.perf_counter() - begin) * 1000
                new_bytes = len(json.dumps(analytical, ensure_ascii=False, separators=(",", ":")).encode())
                expected = {"R06": 6, "R07": 6, "R05": 5, "R09": 5, "R08": 4}
                observed = {item["rule_id"]: item["case_count"] for item in analytical["patterns"]}
                output = {"measurement_scope": "synthetic 27-case fixture; local MCP stdio; no LLM/provider",
                    "expected_rule_frequencies": expected, "observed_rule_frequencies": observed,
                    "correct": expected == observed,
                    "legacy_shortlist_plus_summary_plus_details": {"mcp_calls": 3,
                        "candidate_limit": 10, "details_limit": 3, "response_bytes_total": old_bytes,
                        "mcp_round_trip_ms": round(old_elapsed, 3),
                        "population_coverage": "partial for high-priority case detail"},
                    "analytical_aggregation": {"mcp_calls": 1, "population_count": analytical["group_count"],
                        "response_bytes": new_bytes, "mcp_round_trip_ms": round(new_elapsed, 3),
                        "population_coverage": "complete for case rule-frequency aggregate"},
                    "external_http_requests": 0, "provider_tokens": None, "provider_cost_usd": None,
                    "timing_note": "Single-run local elapsed time is descriptive, not a stable latency benchmark."}
                print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
