"""Compatibilidad PostgreSQL real, ejecutada aparte con FRAUDGUARD_TEST_POSTGRES=1.

Usa una tabla TEMP dentro de una transacción revertida para no alterar el esquema ni los datos.
"""
from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, text

from fraudguard import config


@pytest.mark.skipif(os.getenv("FRAUDGUARD_TEST_POSTGRES") != "1",
                    reason="requiere PostgreSQL local explícitamente habilitado")
def test_postgres_accepts_long_guardrail_reason_after_text_migration():
    assert config.DB_URL.startswith(("postgresql://", "postgresql+psycopg://", "postgresql+psycopg2://"))
    engine = create_engine(config.DB_URL, pool_pre_ping=True)
    try:
        with engine.connect() as conn:
            tx = conn.begin()
            try:
                conn.execute(text("CREATE TEMP TABLE f09b4_stop_reason_probe (stop_reason VARCHAR(32))"))
                conn.execute(text("ALTER TABLE f09b4_stop_reason_probe ALTER COLUMN stop_reason TYPE TEXT"))
                label = "guardrail:invalid_or_mismatched_response"
                conn.execute(text("INSERT INTO f09b4_stop_reason_probe (stop_reason) VALUES (:label)"),
                             {"label": label})
                actual = conn.execute(text("SELECT stop_reason FROM f09b4_stop_reason_probe")).scalar_one()
                type_name = conn.execute(text(
                    "SELECT data_type FROM information_schema.columns "
                    "WHERE table_schema LIKE 'pg_temp_%' AND table_name='f09b4_stop_reason_probe' "
                    "AND column_name='stop_reason'"
                )).scalar_one()
                assert actual == label and type_name == "text"
            finally:
                tx.rollback()
    finally:
        engine.dispose()
