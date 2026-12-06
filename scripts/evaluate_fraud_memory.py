"""Evaluate frozen synthetic queries using lexical, semantic and RRF hybrid retrieval."""
from __future__ import annotations

import json
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fraudguard.fraud_memory import (MODEL_REVISION, SentenceTransformerEmbedder, FraudMemoryRetriever,
                                     RetrievalRequest)
from fraudguard.fraud_memory_store import PostgresMemoryStore, make_memory_engine
from fraudguard import config


def reciprocal_rank(relevants, ids):
    for rank, item in enumerate(ids, 1):
        if item in relevants:
            return 1 / rank
    return 0.0


def main():
    database_url = os.environ.get("FRAUDGUARD_RAG_DATABASE_URL", "")
    if not database_url:
        raise SystemExit("FRAUDGUARD_RAG_DATABASE_URL is required")
    fixture = json.loads((ROOT / "evaluacion/rag_queries.json").read_text(encoding="utf-8"))
    embedder = SentenceTransformerEmbedder(cache_dir=os.getenv("FRAUDGUARD_RAG_MODEL_CACHE") or None,
                                           local_files_only=True)
    engine = make_memory_engine(database_url)
    store = PostgresMemoryStore(engine)
    retriever = FraudMemoryRetriever(store, embedder,
        min_score=config.RAG_MIN_SEMANTIC_SCORE,
        min_lexical_score=config.RAG_MIN_LEXICAL_SCORE,
        max_results=config.RAG_MAX_RESULTS)
    k = fixture["cutoff_k"]
    results = {"version": fixture["evaluation_version"], "query_fixture_hash": __import__("hashlib").sha256(
        (ROOT / "evaluacion/rag_queries.json").read_bytes()).hexdigest(),
        "embedding_model": embedder.model_id, "embedding_revision": MODEL_REVISION,
        "dimensions": embedder.dimensions, "k": k,
        "operational_strategy_default": config.RAG_STRATEGY,
        "retrieval_thresholds": {"semantic_min_cosine": config.RAG_MIN_SEMANTIC_SCORE,
            "lexical_min_bm25_query_coverage": config.RAG_MIN_LEXICAL_SCORE,
            "hybrid_uses_lexical_scope_gate": True}, "strategies": {}}
    for strategy in ("lexical", "semantic", "hybrid"):
        rows, times = [], []
        for query in fixture["queries"]:
            start = time.perf_counter()
            response = retriever.search(RetrievalRequest(query=query["query"], top_k=k), strategy=strategy)
            times.append((time.perf_counter() - start) * 1000)
            ids = [item.document_id for item in response.results]
            expected = set(query["relevant_document_ids"])
            hits = len(expected.intersection(ids))
            rows.append({"query_id": query["id"], "retrieved_document_ids": ids,
                "expected_document_ids": sorted(expected), "precision_at_k": hits / k,
                "recall_at_k": hits / len(expected) if expected else None,
                "mrr": reciprocal_rank(expected, ids) if expected else None,
                "hit_rate_at_k": bool(hits), "correct_abstention": not expected and not ids,
                "status": response.status, "latency_ms": round(times[-1], 3)})
        answerable = [r for r in rows if r["expected_document_ids"]]
        no_answer = [r for r in rows if not r["expected_document_ids"]]
        results["strategies"][strategy] = {"queries": rows,
            "mean_precision_at_k": statistics.mean(r["precision_at_k"] for r in answerable),
            "mean_recall_at_k": statistics.mean(r["recall_at_k"] for r in answerable),
            "mean_mrr": statistics.mean(r["mrr"] for r in answerable),
            "hit_rate_at_k": statistics.mean(r["hit_rate_at_k"] for r in answerable),
            "correct_abstention_rate": (sum(r["correct_abstention"] for r in no_answer) / len(no_answer)
                                        if no_answer else None),
            "median_latency_ms": statistics.median(times),
            "latency_range_ms": [min(times), max(times)]}
    output = ROOT / "informes/rag_retrieval_benchmark.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    engine.dispose()
    print(json.dumps({key: {name: value for name, value in stats.items() if name != "queries"}
                      for key, stats in results["strategies"].items()}, ensure_ascii=False))


if __name__ == "__main__":
    main()
