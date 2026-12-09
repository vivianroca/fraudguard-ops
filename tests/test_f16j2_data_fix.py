from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, insert
from sqlalchemy.pool import StaticPool

from fraudguard.fraud_dna import FEATURE_VERSION, PROFILE_VERSION
from fraudguard.fraud_dna_store import create_schema, fraud_dna_profiles
from fraudguard.fraud_network_store import (create_schema as create_network_schema,
    fraud_network_snapshots)
from fraudguard.resolution_evidence import (_select_relevant_dna_snapshots, _DnaSnapshotLimit,
    _select_relevant_network_snapshots)


UTC = timezone.utc


def _row(snapshot_id, entity, as_of, window, *, source_version="unified-v1.2-600d"):
    return {"snapshot_id": snapshot_id, "entity_id": entity, "as_of": as_of.isoformat(),
        "window_days": window, "profile_version": PROFILE_VERSION, "feature_version": FEATURE_VERSION,
        "source_id": "unified-fraud-20261207", "source_version": source_version,
        "identifier_namespace": "synthetic_fraud_dna", "pseudonymization_version": "synthetic_sha256_v1",
        "key_version": "synthetic-seed-v1-20261207", "profile_state": "ACTIVE", "n_observations": 40,
        "payload_json": "{}", "created_at": datetime.now(UTC).isoformat()}


@pytest.fixture
def engine():
    value = create_engine("sqlite://", future=True, connect_args={"check_same_thread": False},
        poolclass=StaticPool)
    create_schema(value)
    yield value
    value.dispose()


def test_dna_limit_is_applied_after_entity_lineage_asof_freshness_and_version_filters(engine):
    as_of = datetime(2026, 12, 1, tzinfo=UTC)
    lineage = {("unified-fraud-20261207", "unified-v1.2-600d", "synthetic_fraud_dna",
        "synthetic_sha256_v1", "synthetic-seed-v1-20261207")}
    rows = []
    for day in range(6, 0, -1):
        point = as_of - timedelta(days=day)
        for window in (7, 30, 90, 180):
            rows.append(_row(f"snapshot-{day}-{window}", "entity-1", point, window))
    rows.extend([
        _row("future", "entity-1", as_of + timedelta(hours=1), 7),
        _row("stale", "entity-1", as_of - timedelta(days=90), 7),
        _row("other-entity", "entity-2", as_of - timedelta(days=1), 7),
        _row("other-lineage", "entity-1", as_of - timedelta(days=1), 7, source_version="unrelated-v1"),
    ])
    with engine.begin() as connection:
        connection.execute(insert(fraud_dna_profiles), rows)
    selected, counts = _select_relevant_dna_snapshots(engine, "entity-1", as_of, lineage, max_snapshots=24)
    assert len(selected) == 24
    assert counts["entity_snapshot_count"] == 27
    assert counts["strict_as_of_count"] == 26
    assert counts["compatible_lineage_count"] == 25
    assert counts["fresh_eligible_count"] == 24
    assert counts["excluded_by_reason"]["stale"] == 1
    assert all(row["entity_id"] == "entity-1" and row["source_version"] == "unified-v1.2-600d"
        and datetime.fromisoformat(row["as_of"]) < as_of for row in selected)


def test_dna_limit_reports_overflow_without_silently_dropping_snapshots(engine):
    as_of = datetime(2026, 12, 1, tzinfo=UTC)
    lineage = {("unified-fraud-20261207", "unified-v1.2-600d", "synthetic_fraud_dna",
        "synthetic_sha256_v1", "synthetic-seed-v1-20261207")}
    rows = [_row(f"snapshot-{index}-{window}", "entity-1",
        as_of - timedelta(days=index + 1), window)
        for index in range(7) for window in (7, 30, 90, 180)]
    with engine.begin() as connection:
        connection.execute(insert(fraud_dna_profiles), rows)
    with pytest.raises(_DnaSnapshotLimit) as error:
        _select_relevant_dna_snapshots(engine, "entity-1", as_of, lineage, max_snapshots=24)
    assert error.value.counts["fresh_eligible_count"] == 28
    assert error.value.counts["limit_exceeded"] is True


def test_network_selection_filters_lineage_and_caps_after_selecting_latest_per_window(engine):
    create_network_schema(engine)
    as_of = datetime(2026, 12, 1, tzinfo=UTC)
    lineage = {("unified-fraud-20261207", "unified-v1.2-600d", "synthetic_fraud_dna",
        "synthetic_sha256_v1", "synthetic-seed-v1-20261207")}
    rows = []
    for index in range(24):
        rows.append({"snapshot_id": f"unrelated-{index:02d}-snapshot", "as_of":
            (as_of - timedelta(days=index + 2)).isoformat(), "window_days": (7, 30, 90, 180)[index % 4],
            "graph_version": "fraud-network-v1", "feature_version": "fraud-network-features-v1",
            "source_id": f"unrelated-source-{index:02d}", "source_version": "unrelated-v1",
            "identifier_namespace": "synthetic_fraud_dna", "pseudonymization_version": "synthetic_sha256_v1",
            "key_version": "unrelated-key", "node_count": 0, "edge_count": 0, "payload_json": "{}",
            "created_at": as_of.isoformat()})
    for window in (7, 30, 90, 180):
        rows.append({"snapshot_id": f"compatible-{window}-snapshot", "as_of":
            (as_of - timedelta(days=1)).isoformat(), "window_days": window,
            "graph_version": "fraud-network-v1", "feature_version": "fraud-network-features-v1",
            "source_id": "unified-fraud-20261207", "source_version": "unified-v1.2-600d",
            "identifier_namespace": "synthetic_fraud_dna", "pseudonymization_version": "synthetic_sha256_v1",
            "key_version": "synthetic-seed-v1-20261207", "node_count": 0, "edge_count": 0,
            "payload_json": "{}", "created_at": as_of.isoformat()})
    with engine.begin() as connection:
        connection.execute(insert(fraud_network_snapshots), rows)
    selected, counts = _select_relevant_network_snapshots(engine, as_of, lineage, max_snapshots=4)
    assert len(selected) == 4
    assert counts["eligible_before_freshness"] == 4
    assert {row["window_days"] for row in selected} == {7, 30, 90, 180}
    assert all(row["source_id"] == "unified-fraud-20261207" for row in selected)
