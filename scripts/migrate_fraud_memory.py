"""Apply the additive Fraud Memory schema to the explicitly supplied isolated PostgreSQL DB."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from sqlalchemy import create_engine, inspect, text

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def migrate(engine):
    with engine.begin() as conn:
        conn.exec_driver_sql("CREATE EXTENSION IF NOT EXISTS vector")
        conn.exec_driver_sql("""
            CREATE TABLE IF NOT EXISTS fraud_memory_chunks (
              chunk_id VARCHAR(64) PRIMARY KEY,
              document_id VARCHAR(96) NOT NULL,
              source VARCHAR(160) NOT NULL,
              source_version VARCHAR(64) NOT NULL,
              document_type VARCHAR(40) NOT NULL,
              provenance VARCHAR(80) NOT NULL,
              content_hash CHAR(64) NOT NULL,
              content TEXT NOT NULL,
              valid_from DATE,
              valid_to DATE,
              embedding_model VARCHAR(160) NOT NULL,
              embedding_dimensions INTEGER NOT NULL CHECK (embedding_dimensions = 384),
              embedding vector(384) NOT NULL,
              indexed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
              CHECK (valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from)
            )
        """)
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_fraud_memory_source_validity "
                             "ON fraud_memory_chunks (source, valid_from, valid_to)")
        # Exact cosine ranking is sufficient for this small corpus; no approximate index is needed.
    tables = set(inspect(engine).get_table_names())
    if "fraud_memory_chunks" not in tables:
        raise RuntimeError("fraud_memory_migration_failed")
    with engine.connect() as conn:
        version = conn.execute(text("SELECT extversion FROM pg_extension WHERE extname='vector'")).scalar_one()
    return {"table": "fraud_memory_chunks", "pgvector_version": version,
            "idempotent_table": True, "idempotent_index": True}


if __name__ == "__main__":
    url = os.environ.get("FRAUDGUARD_RAG_DATABASE_URL", "")
    if not url:
        raise SystemExit("FRAUDGUARD_RAG_DATABASE_URL is required; active DB URL is not used")
    engine = create_engine(url, future=True, pool_pre_ping=True)
    print(migrate(engine))
    engine.dispose()
