"""Lazy runtime factory shared by the authenticated API and the local MCP process."""
from __future__ import annotations

from functools import lru_cache

from fraudguard import config


@lru_cache(maxsize=1)
def _runtime():
    if not config.RAG_ENABLED:
        raise RuntimeError("fraud_memory_disabled")
    if not config.RAG_DATABASE_URL:
        raise RuntimeError("fraud_memory_store_not_configured")
    from fraudguard.fraud_memory import FraudMemoryRetriever, SentenceTransformerEmbedder
    from fraudguard.fraud_memory_store import PostgresMemoryStore, make_memory_engine
    if config.RAG_EMBEDDING_MODEL != "intfloat/multilingual-e5-small":
        raise RuntimeError("unsupported_embedding_model")
    engine = make_memory_engine(config.RAG_DATABASE_URL)
    embedder = (SentenceTransformerEmbedder(cache_dir=config.RAG_MODEL_CACHE or None,
                                            local_files_only=True)
                if config.RAG_STRATEGY == "hybrid" else None)
    retriever = FraudMemoryRetriever(PostgresMemoryStore(engine), embedder,
        min_score=config.RAG_MIN_SEMANTIC_SCORE,
        min_lexical_score=config.RAG_MIN_LEXICAL_SCORE,
        max_results=config.RAG_MAX_RESULTS)
    return engine, retriever


def get_retriever():
    return _runtime()[1]


def close_runtime():
    if _runtime.cache_info().currsize:
        engine, _ = _runtime()
        engine.dispose()
        _runtime.cache_clear()
