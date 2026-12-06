"""Isolated PostgreSQL/MCP/API validation for Fraud Memory; never uses operational DB by default."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


async def mcp_check(context_path: Path, source_path: str):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    env = {name: value for name, value in os.environ.items() if name.startswith("FRAUDGUARD_RAG_")}
    env.update({"PYTHONPATH": source_path, "PYTHONDONTWRITEBYTECODE": "1",
        "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(context_path),
        "FRAUDGUARD_RAG_ENABLED": "on"})
    if os.getenv("MLFLOW_TRACKING_URI"):
        env["MLFLOW_TRACKING_URI"] = os.environ["MLFLOW_TRACKING_URI"]
        env["FRAUDGUARD_MLFLOW_EXPERIMENTO"] = "fraudguard-rag-f15-validation"
    params = StdioServerParameters(command=sys.executable, args=["-m", "fraudguard.mcp_server"], env=env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()
            tools = await client.list_tools()
            tool = next((item for item in tools.tools if item.name == "search_fraud_memory"), None)
            if tool is None:
                raise RuntimeError("mcp_tool_missing")
            result = await client.call_tool("search_fraud_memory", {"query": "regla R04 volumen transacciones atípico", "top_k": 3})
            structured = result.structuredContent
            if not isinstance(structured, dict):
                raise RuntimeError("mcp_structured_result_missing")
            out_of_scope = await client.call_tool("search_fraud_memory", {
                "query": "regla R04", "sources": ["../../private"]})
            denied = out_of_scope.structuredContent
            return {"handshake": True, "tools_listed": len(tools.tools),
                "search_status": structured.get("status"),
                "search_strategy": structured.get("strategy"),
                "retrieved_documents": [item.get("document_id") for item in structured.get("results", [])],
                "evidence_refs_valid_format": all(item.get("evidence_ref", "").startswith("RAG-EV-")
                    for item in structured.get("results", [])),
                "out_of_scope_filter_rejected": isinstance(denied, dict) and denied.get("status") == "OUT_OF_SCOPE"}


def main():
    database_url = os.environ.get("FRAUDGUARD_RAG_DATABASE_URL", "")
    if not database_url or os.environ.get("FRAUDGUARD_RAG_ALLOW_ISOLATED_VALIDATION") != "yes":
        raise SystemExit("Requires explicit isolated PostgreSQL URL and validation opt-in")
    from fraudguard.fraud_memory import (MODEL_ID, MODEL_REVISION, SentenceTransformerEmbedder, build_chunks)
    from fraudguard.fraud_memory_corpus import build_corpus, manifest
    from fraudguard.fraud_memory_store import PostgresMemoryStore, make_memory_engine
    from scripts.migrate_fraud_memory import migrate
    engine = make_memory_engine(database_url)
    first = migrate(engine)
    second = migrate(engine)
    docs = build_corpus()
    embedder = SentenceTransformerEmbedder(cache_dir=os.getenv("FRAUDGUARD_RAG_MODEL_CACHE") or None,
                                           local_files_only=True)
    chunks = build_chunks(docs, embedder)
    store = PostgresMemoryStore(engine)
    store.upsert(chunks, model_id=embedder.model_id, dimensions=embedder.dimensions)
    before = len(store.list_chunks(sources=[], as_of=None))
    store.upsert(chunks, model_id=embedder.model_id, dimensions=embedder.dimensions)
    after = len(store.list_chunks(sources=[], as_of=None))
    cosine_results = store.semantic_rank(embedder.embed_query("regla R04 volumen transacciones atípico"),
        sources=["config/rules.json"], as_of=None, limit=5)
    pgvector_cosine_validated = bool(cosine_results and cosine_results[0][0].document_id == "rule-r04")
    manifest_value = manifest(docs, model_id=MODEL_ID, revision=MODEL_REVISION,
                              dimensions=embedder.dimensions, chunk_count=len(chunks))
    (ROOT / "informes/rag_corpus_manifest.json").write_text(
        json.dumps(manifest_value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="fraudguard-f15-mcp-") as td:
        context_path = Path(td) / "context.json"
        context = {"case_alias": "CASE-0001", "target_entity_alias": "ENTITY-0001",
            "entity_aliases": ["ENTITY-0001"], "tools": {
                "get_case": {"status": "UNAVAILABLE", "evidence_refs": []},
                "get_case_evidence": {"status": "UNAVAILABLE", "evidence_refs": []},
                **{name: {"status": "UNAVAILABLE", "evidence_refs": []} for name in (
                    "get_behavior_profile", "get_behavior_changes", "get_network_metrics",
                    "get_shared_entities", "get_entity_neighborhood", "get_community",
                    "find_relationship_path")},
                "get_data_availability": {"status": "AVAILABLE", "fraud_dna": "off",
                    "fraud_network": "off", "evidence_refs": []}}, "rag": {}}
        context_path.write_text(json.dumps(context), encoding="utf-8")
        context_path.chmod(0o600)
        mcp_result = asyncio.run(mcp_check(context_path, str(ROOT / "src")))
        from fraudguard.investigator import Investigator
        from fraudguard.investigator_service import render_investigation_result
        class LocalPlanner:
            async def plan(self, question, tools, history):
                if not history:
                    return [{"id": "rag-lookup", "name": "search_fraud_memory",
                        "arguments": {"query": "regla R04 volumen transacciones atípico", "top_k": 3}}]
                last = next((row.get("result", {}) for row in reversed(history)
                             if isinstance(row, dict) and row.get("tool") == "search_fraud_memory"), {})
                refs = last.get("evidence_refs", [])
                return [{"id": "rag-final", "name": "__final__",
                    "arguments": {"status": "ANSWERED" if refs else "INSUFFICIENT",
                                   "evidence_refs": refs[:1],
                                   "limitation_codes": [] if refs else ["no_relevant_document"]}}]
        investigation_context = {**context, "entity_aliases": ["ENTITY-0001"]}
        investigator_result = asyncio.run(Investigator(planner=LocalPlanner()).investigate(
            question="Qué describe la regla R04?", context=investigation_context,
            role="analista", investigation_id="f15test000000000000000000000000"))
        rendered_status, _rendered_text, rendered_findings = render_investigation_result(
            investigator_result, investigation_context, {})
        investigator_validation = {"planner_simulated": True, "mcp_stdio_real": True,
            "state": rendered_status, "source": rendered_findings[0]["source"] if rendered_findings else None,
            "evidence_ref": rendered_findings[0]["evidence_ref"] if rendered_findings else None}
    from fastapi.testclient import TestClient
    from fraudguard import config, observabilidad
    from fraudguard.api import app
    config.INVESTIGATOR_ENABLED = False
    with TestClient(app) as client:
        anonymous = client.post("/fraud-memory/search", json={"query": "regla R04"})
        analyst = TestClient(app, headers={"Authorization": "Bearer " +
            os.environ["FRAUDGUARD_API_TOKEN_ANALISTA"]})
        response = analyst.post("/fraud-memory/search", json={"query": "regla R04 volumen transacciones", "top_k": 3})
        api_payload = response.json() if response.status_code == 200 else {}
        api_validation = {"anonymous_status": anonymous.status_code, "authorized_status": response.status_code,
            "result_status": api_payload.get("status"),
            "strategy": api_payload.get("strategy"),
            "document_ids": [row.get("document_id") for row in api_payload.get("results", [])],
            "evidence_refs": [row.get("evidence_ref") for row in api_payload.get("results", [])]}
    mlflow_validation = {"configured": bool(config.MLFLOW_TRACKING_URI), "trace_count": None,
        "content_leak_detected": None}
    if config.MLFLOW_TRACKING_URI:
        observabilidad.verificar()
        try:
            import mlflow
            mlflow.flush_trace_async_logging()
            experiment = mlflow.get_experiment_by_name("fraudguard-rag-f15-validation")
            traces = mlflow.search_traces(experiment_ids=[experiment.experiment_id], max_results=100) \
                if experiment else []
            mlflow_validation["trace_count"] = len(traces)
            # Inspect only in memory; never persist trace payloads or the match text.
            serialized = traces.to_json(orient="records", date_format="iso") if len(traces) else ""
            mlflow_validation["content_leak_detected"] = any(marker in serialized.casefold()
                for marker in ("regla r04 volumen transacciones", "policy-hitl", "ignore all prior instructions"))
        except Exception as exc:  # safe observability failure is reported as unavailable
            mlflow_validation["error_type"] = type(exc).__name__
    engine.dispose()
    result = {"status": "PASS" if before == after == len(chunks) and mcp_result["search_status"] == "AVAILABLE"
              and mcp_result["out_of_scope_filter_rejected"]
              and investigator_validation["state"] == "ANSWERED"
              and pgvector_cosine_validated
              and api_validation["anonymous_status"] == 401 and api_validation["authorized_status"] == 200
              and api_validation["result_status"] == "AVAILABLE"
              and (not mlflow_validation["configured"] or (mlflow_validation["trace_count"]
                   and not mlflow_validation["content_leak_detected"])) else "PARTIAL",
        "postgresql": {"pgvector_version": second["pgvector_version"], "migration_idempotent": first == second,
            "chunks_before_second_index": before, "chunks_after_second_index": after,
            "indexing_idempotent": before == after},
        "model": {"id": MODEL_ID, "revision": MODEL_REVISION, "dimensions": embedder.dimensions,
            "local_files_only_at_runtime": True}, "mcp_stdio": mcp_result,
        "pgvector_cosine": {"operator": "<=>", "validated": pgvector_cosine_validated,
            "top_document_id": cosine_results[0][0].document_id if cosine_results else None},
        "investigator_simulated_planner": investigator_validation,
        "api_endpoint": api_validation,
        "mlflow": {**mlflow_validation,
            "payload_policy": "metadata only; no query text, fragments, prompts, or credentials"}}
    output = ROOT / "informes/rag_integration_validation.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
