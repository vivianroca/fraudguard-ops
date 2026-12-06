"""Known-answer structural, temporal, privacy, limits and persistence tests for Fraud Network."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, inspect, text

from fraudguard.fraud_network import (
    NetworkLimitExceeded, analyze_windows, build_snapshot, get_community, get_entity_metrics,
    compare_snapshots, get_neighbors, shortest_path, shared_entities, source_quality,
)
from fraudguard.fraud_network_store import create_schema, persist_snapshot, SnapshotConflict
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest
from scripts.generate_fraud_network_fixtures import generate


@pytest.fixture(scope="module")
def data():
    rows, manifest_raw, labels = generate()
    events = [FraudDnaEvent.model_validate(row) for row in rows]
    manifest = FraudDnaSourceManifest.model_validate(manifest_raw)
    as_of = manifest.coverage_end_at
    return events, manifest, labels, as_of


def customer_id(name: str) -> str:
    import hashlib
    return "syn_ent_" + hashlib.sha256(f"f13-1313|ent|{name}".encode()).hexdigest()[:24]


def test_complete_synthetic_fixture_and_shared_relations(data):
    events, manifest, labels, as_of = data
    unique, gate = source_quality(events, manifest)
    assert gate.eligible and len(unique) == 840 and gate.entities_seen == 7
    assert len(labels["fixtures"]) >= 5
    graph = build_snapshot(events, manifest, as_of, 90)
    assert len(graph.nodes) > 0 and len(graph.edges) > 0
    # Legitimate family share is visible as structure only; no fraud verdict exists in graph output.
    shared = shared_entities(graph, customer_id("c1"), "device")
    assert customer_id("c2") in shared and customer_id("c3") in shared
    assert not hasattr(graph, "fraud_probability")


def test_shared_card_bridge_components_and_shortest_path(data):
    events, manifest, _, as_of = data
    graph = build_snapshot(events, manifest, as_of, 90)
    assert customer_id("c3") in shared_entities(graph, customer_id("c2"), "card")
    path = shortest_path(graph, customer_id("c1"), customer_id("c6"))
    assert path is not None and len(path) == 7
    c7_metrics = get_entity_metrics(graph, customer_id("c7"))
    assert c7_metrics is not None and c7_metrics.component_size == 2
    bridge = [metric for metric in graph.metrics if metric.node_id.startswith(("DEVICE:", "CARD:"))]
    assert max(metric.betweenness_centrality for metric in bridge) > 0


def test_deterministic_communities_and_query_bounds(data):
    events, manifest, _, as_of = data
    first = build_snapshot(events, manifest, as_of, 90, seed=42)
    second = build_snapshot(events, manifest, as_of, 90, seed=42)
    assert [(m.node_id, m.community_id) for m in first.metrics] == [
        (m.node_id, m.community_id) for m in second.metrics]
    assert get_community(first, customer_id("c1")) == get_community(second, customer_id("c1"))
    memberships = {name: next(m.community_id for m in first.metrics
                               if m.node_id.endswith(":" + customer_id(name)))
                   for name in ("c1", "c2", "c3", "c4", "c5", "c6")}
    assert len({memberships[n] for n in ("c1", "c2", "c3")}) == 1
    assert len({memberships[n] for n in ("c4", "c5", "c6")}) == 1
    assert memberships["c1"] != memberships["c4"]
    assert len(get_neighbors(first, customer_id("c1"), 2).node_ids) >= 3
    with pytest.raises(NetworkLimitExceeded):
        get_neighbors(first, customer_id("c1"), 2, max_depth=1)
    with pytest.raises(NetworkLimitExceeded):
        build_snapshot(events, manifest, as_of, 90, max_nodes=2)
    with pytest.raises(NetworkLimitExceeded):
        build_snapshot(events, manifest, as_of, 90, max_edges=2)
    with pytest.raises(NetworkLimitExceeded):
        build_snapshot(events, manifest, as_of, 90, max_response_bytes=64)
    with pytest.raises(NetworkLimitExceeded):
        build_snapshot(events, manifest, as_of, 90, max_runtime_seconds=1e-12)


def test_window_coverage_and_future_tie_exclusion(data):
    events, manifest, _, _ = data
    as_of = manifest.coverage_start_at + timedelta(days=100)
    base = build_snapshot(events, manifest, as_of, 90)
    tie = events[0].model_copy(update={"event_id": "syn_evt_" + "a" * 24, "event_time": as_of})
    future = events[1].model_copy(update={"event_id": "syn_evt_" + "b" * 24,
                                         "event_time": as_of + timedelta(days=1)})
    altered_manifest = manifest.model_copy(update={"declared_event_count": manifest.declared_event_count + 2})
    expanded = build_snapshot([*events, tie, future], altered_manifest, as_of, 90)
    assert expanded.model_dump() == base.model_dump()
    result = analyze_windows(events, manifest, manifest.coverage_end_at, enabled=True)
    by_window = {window.window_days: window.status for window in result.windows}
    assert by_window == {7: "AVAILABLE", 30: "AVAILABLE", 90: "AVAILABLE", 180: "SOURCE_UNAVAILABLE"}


def test_duplicate_idempotency_and_conflict_rejection(data):
    events, manifest, _, as_of = data
    duplicate_manifest = manifest.model_copy(update={"declared_event_count": len(events) + 1})
    unique, gate = source_quality([*events, events[0]], duplicate_manifest)
    assert gate.eligible and len(unique) == len(events)
    conflicting = events[0].model_copy(update={"amount": events[0].amount + 1})
    assert source_quality([*events, conflicting], duplicate_manifest)[0] is None
    assert build_snapshot([*events, events[0]], duplicate_manifest, as_of, 90).event_count == 90 * 7
    assert build_snapshot(events, manifest, as_of, 90).model_dump() == \
        build_snapshot(list(reversed(events)), manifest, as_of, 90).model_dump()


def test_missing_attributes_do_not_create_shared_null_nodes_and_labels_are_not_inputs(data):
    events, manifest, labels, as_of = data
    graph = build_snapshot(events, manifest, as_of, 90)
    assert all(node.node_id != "DEVICE:null" and node.node_id != "CARD:null" for node in graph.nodes)
    # Labels are a separate object and are never accepted by the event schema.
    assert "labels" not in FraudDnaEvent.model_fields
    assert "expected" in json.dumps(labels)


def test_incomplete_source_is_unavailable(data):
    events, manifest, _, as_of = data
    incomplete = manifest.model_copy(update={"event_stream_complete": False})
    result = analyze_windows(events, incomplete, as_of, enabled=True)
    assert result.status == "SOURCE_UNAVAILABLE"
    assert "source_not_declared_complete" in result.reason


def test_temporal_snapshot_comparison_emits_new_relationship_only(data):
    events, manifest, _, _ = data
    new_device_event = events[-1].model_copy(update={
        "event_id": "syn_evt_" + "c" * 24,
        "event_time": manifest.coverage_start_at + timedelta(days=115, hours=20),
        "device_id": "syn_device_" + "d" * 24,
    })
    expired_device_event = events[-1].model_copy(update={
        "event_id": "syn_evt_" + "e" * 24,
        "event_time": manifest.coverage_start_at + timedelta(days=80, hours=20),
        "device_id": "syn_device_" + "f" * 24,
    })
    expanded_manifest = manifest.model_copy(update={"declared_event_count": manifest.declared_event_count + 2})
    changed_events = [*events, new_device_event, expired_device_event]
    earlier = build_snapshot(changed_events, expanded_manifest,
                              manifest.coverage_start_at + timedelta(days=100), 30)
    later = build_snapshot(changed_events, expanded_manifest,
                           manifest.coverage_end_at, 30)
    changes = compare_snapshots(earlier, later)
    assert {item.signal_type for item in changes} == {"new_connection", "structural_change"}
    assert all(item.evidence_refs for item in changes)


def test_snapshot_persistence_is_additive_immutable_and_idempotent(data, tmp_path):
    events, manifest, _, as_of = data
    snapshot = build_snapshot(events, manifest, as_of, 90)
    engine = create_engine(f"sqlite:///{tmp_path / 'network.sqlite'}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE historical (value TEXT)"))
        conn.execute(text("INSERT INTO historical VALUES ('preserve')"))
    create_schema(engine)
    assert persist_snapshot(engine, snapshot) is True
    assert persist_snapshot(engine, snapshot) is False
    names = set(inspect(engine).get_table_names())
    assert {"historical", "fraud_network_snapshots"} <= names
    with engine.connect() as conn:
        assert conn.execute(text("SELECT value FROM historical")).scalar_one() == "preserve"
        assert conn.execute(text("SELECT COUNT(*) FROM fraud_network_snapshots")).scalar_one() == 1
    changed = snapshot.model_copy(update={"event_count": snapshot.event_count + 1})
    with pytest.raises(SnapshotConflict):
        persist_snapshot(engine, changed)


def test_disabled_feature_returns_explicit_status(data):
    events, manifest, _, as_of = data
    assert analyze_windows(events, manifest, as_of, enabled=False).status == "DISABLED"


def test_auditor_decisions_are_identical_with_network_shadow_enabled(data, tmp_path, monkeypatch):
    import csv
    from fraudguard import config
    from fraudguard.agents import AuditorAgent, ClasificadorAgent
    from fraudguard.audit import AuditLog
    from fraudguard.schemas import CasoSegmentado, IngestaOutput, Transaccion
    from fraudguard.fraud_network_store import create_schema as create_network_schema

    events, manifest, _, as_of = data
    event_file, manifest_file = tmp_path / "events.csv", tmp_path / "manifest.json"
    with event_file.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(FraudDnaEvent.model_fields))
        writer.writeheader(); writer.writerows(e.model_dump(mode="json") for e in events)
    manifest_file.write_text(manifest.model_dump_json(), encoding="utf-8")
    customer = customer_id("c1")
    tx = Transaccion(transaction_id=456, fecha_hora=as_of, cliente_id=customer,
                     monto=40, producto="goods", segmento_tx="Bajo")
    payload = IngestaOutput(id_alerta="ALR-F13-SYNTH", corte="12:00", n_transacciones=1,
                            pii_removida=[], casos=[CasoSegmentado(cliente_id=customer, segmento="Bajo",
                            n_tx=1, monto_total=40, transacciones=[tx])],
                            id_provenance="synthetic_sha256_v1")
    profiles = __import__("pandas").DataFrame(
        columns=["dias_activos", "tx_diarias_media", "tx_diarias_std", "tx_total", "monto_medio",
                 "monto_std", "monto_max"]).rename_axis("cliente_id")
    lists = {"clientes": set(), "tarjetas": set(), "dispositivos": set(), "dominios_email_riesgo": set()}
    audit = AuditLog(tmp_path / "audit.sqlite")
    create_network_schema(audit.engine)
    monkeypatch.setattr(config, "DNA_EVENTS_PATH", str(event_file))
    monkeypatch.setattr(config, "DNA_MANIFEST_PATH", str(manifest_file))
    monkeypatch.setattr(config, "NETWORK_ENABLED", False)
    disabled = AuditorAgent(audit, "f13-off", profiles, lists, usar_modelo=False,
                            fraud_dna_enabled=False).run(payload)
    monkeypatch.setattr(config, "NETWORK_ENABLED", True)
    enabled = AuditorAgent(audit, "f13-on", profiles, lists, usar_modelo=False,
                           fraud_dna_enabled=False).run(payload)
    assert enabled.fraud_network.status == "AVAILABLE"
    assert disabled.casos == enabled.casos
    assert ClasificadorAgent(audit, "f13-off", llm=None).run(disabled) == \
        ClasificadorAgent(audit, "f13-on", llm=None).run(enabled)
    log_input = ClasificadorAgent(audit, "f13-check", llm=None)._loggable_input(enabled)
    assert "fraud_network" not in log_input and "fraud_dna" not in log_input
