"""Optional PostgreSQL integration for the additive Fraud DNA schema.

Only run with FRAUDGUARD_TEST_POSTGRES=1 and FRAUDGUARD_DNA_MIGRATION_DB_URL set to a disposable DB.
"""
from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, inspect, text

from fraudguard.fraud_dna import FraudDnaConfig, FraudDnaEngine
from fraudguard.fraud_dna_store import create_schema, persist_shadow
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest
from scripts.generate_fraud_dna_data import generate


@pytest.mark.skipif(os.getenv("FRAUDGUARD_TEST_POSTGRES") != "1",
                    reason="requiere FRAUDGUARD_DNA_MIGRATION_DB_URL a PostgreSQL aislado")
def test_additive_schema_and_shadow_persistence_on_postgresql():
    url = os.getenv("FRAUDGUARD_DNA_MIGRATION_DB_URL", "")
    assert url.startswith(("postgresql://", "postgresql+psycopg://", "postgresql+psycopg2://"))
    engine = create_engine(url, pool_pre_ping=True)
    try:
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE IF NOT EXISTS f12b_preserved_probe (value TEXT)"))
            conn.execute(text("INSERT INTO f12b_preserved_probe (value) VALUES ('keep')"))
        create_schema(engine)
        create_schema(engine)  # additive/idempotent
        inspector = inspect(engine)
        assert {"fraud_dna_events", "fraud_dna_profiles", "f12b_preserved_probe"} <= set(
            inspector.get_table_names())
        event_rows, target_rows, _, manifest_raw = generate(seed=1207, days=120, entities=14)
        events = [FraudDnaEvent.model_validate(row) for row in event_rows]
        targets = [FraudDnaEvent.model_validate(row) for row in target_rows]
        manifest = FraudDnaSourceManifest.model_validate(manifest_raw)
        output = FraudDnaEngine(FraudDnaConfig(min_observations=5, window_min_observations=2)).assess(
            events, manifest, targets[:1])
        assert output.status == "AVAILABLE"
        first = persist_shadow(engine, events, targets[:1], output.assessments)
        second = persist_shadow(engine, events, targets[:1], output.assessments)
        assert first > 0 and second == 0
        with engine.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM fraud_dna_events")).scalar_one() == len(events) + 1
            assert conn.execute(text("SELECT COUNT(*) FROM fraud_dna_profiles")).scalar_one() == 4
            assert conn.execute(text("SELECT COUNT(*) FROM f12b_preserved_probe WHERE value='keep'")).scalar_one() == 1
    finally:
        engine.dispose()
