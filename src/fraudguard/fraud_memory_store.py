"""PostgreSQL + pgvector store for Fraud Memory. No operational tables are touched."""
from __future__ import annotations

import json
from datetime import date

from sqlalchemy import create_engine, text

from fraudguard.fraud_memory import MODEL_DIMENSIONS, StoredChunk


class PostgresMemoryStore:
    def __init__(self, engine):
        self.engine = engine

    def upsert(self, chunks: list[StoredChunk], *, model_id: str, dimensions: int) -> None:
        if dimensions != MODEL_DIMENSIONS:
            raise ValueError("unsupported_embedding_dimensions")
        statement = text("""
            INSERT INTO fraud_memory_chunks
              (chunk_id, document_id, source, source_version, document_type, provenance,
               content_hash, content, valid_from, valid_to, embedding_model,
               embedding_dimensions, embedding)
            VALUES
              (:chunk_id, :document_id, :source, :source_version, :document_type, :provenance,
               :content_hash, :content, :valid_from, :valid_to, :embedding_model,
               :embedding_dimensions, CAST(:embedding AS vector))
            ON CONFLICT (chunk_id) DO UPDATE SET
              document_id=EXCLUDED.document_id, source=EXCLUDED.source,
              source_version=EXCLUDED.source_version, document_type=EXCLUDED.document_type,
              provenance=EXCLUDED.provenance, content_hash=EXCLUDED.content_hash,
              content=EXCLUDED.content, valid_from=EXCLUDED.valid_from,
              valid_to=EXCLUDED.valid_to, embedding_model=EXCLUDED.embedding_model,
              embedding_dimensions=EXCLUDED.embedding_dimensions, embedding=EXCLUDED.embedding
        """)
        rows = [{"chunk_id": row.chunk_id, "document_id": row.document_id, "source": row.source,
            "source_version": row.source_version, "document_type": row.document_type,
            "provenance": row.provenance, "content_hash": row.content_hash,
            "content": row.content, "valid_from": row.valid_from, "valid_to": row.valid_to,
            "embedding_model": model_id, "embedding_dimensions": dimensions,
            "embedding": "[" + ",".join(format(x, ".9g") for x in row.embedding) + "]"}
            for row in chunks]
        if rows:
            with self.engine.begin() as conn:
                conn.execute(statement, rows)

    def list_chunks(self, *, sources: list[str], as_of: date | None) -> list[StoredChunk]:
        clauses = ["(valid_from IS NULL OR valid_from <= :as_of)",
                   "(valid_to IS NULL OR valid_to >= :as_of)"]
        params: dict = {"as_of": as_of or date.today()}
        if sources:
            clauses.append("source LIKE ANY(:sources)")
            params["sources"] = [f"{item}%" for item in sources]
        query = text("SELECT chunk_id, document_id, source, source_version, document_type, provenance, "
            "content_hash, content, valid_from, valid_to, embedding::text AS embedding "
            "FROM fraud_memory_chunks WHERE " + " AND ".join(clauses) + " ORDER BY chunk_id")
        with self.engine.connect() as conn:
            rows = conn.execute(query, params).mappings().all()
        result = []
        for row in rows:
            vector = json.loads(row["embedding"])
            result.append(StoredChunk(chunk_id=row["chunk_id"], document_id=row["document_id"],
                source=row["source"], source_version=row["source_version"],
                document_type=row["document_type"], provenance=row["provenance"],
                content_hash=row["content_hash"], content=row["content"],
                valid_from=row["valid_from"], valid_to=row["valid_to"], embedding=vector))
        return result

    def semantic_rank(self, query_embedding: list[float], *, sources: list[str],
                      as_of: date | None, limit: int) -> list[tuple[StoredChunk, float]]:
        """Exact cosine ranking performed by pgvector (`<=>` cosine distance)."""
        if len(query_embedding) != MODEL_DIMENSIONS:
            raise ValueError("embedding_dimension_mismatch")
        clauses = ["(valid_from IS NULL OR valid_from <= :as_of)",
                   "(valid_to IS NULL OR valid_to >= :as_of)"]
        params: dict = {"as_of": as_of or date.today(), "embedding": "[" + ",".join(
            format(x, ".9g") for x in query_embedding) + "]", "limit": max(1, min(limit, 10000))}
        if sources:
            clauses.append("source LIKE ANY(:sources)")
            params["sources"] = [f"{item}%" for item in sources]
        statement = text("SELECT chunk_id, 1 - (embedding <=> CAST(:embedding AS vector)) AS cosine "
            "FROM fraud_memory_chunks WHERE " + " AND ".join(clauses) +
            " ORDER BY embedding <=> CAST(:embedding AS vector), chunk_id LIMIT :limit")
        with self.engine.connect() as conn:
            rows = conn.execute(statement, params).all()
        chunks = {chunk.chunk_id: chunk for chunk in self.list_chunks(sources=sources, as_of=as_of)}
        return [(chunks[row.chunk_id], float(row.cosine)) for row in rows if row.chunk_id in chunks]


def make_memory_engine(database_url: str):
    return create_engine(database_url, future=True, pool_pre_ping=True)
