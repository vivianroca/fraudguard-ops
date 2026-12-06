#!/usr/bin/env python3
"""Validate F14-B stores and context assembly against an explicitly isolated PostgreSQL database."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import insert, select

from fraudguard import config
from fraudguard.audit import AuditLog, casos, ejecuciones, now
from fraudguard.fraud_dna import FraudDnaEngine
from fraudguard.fraud_dna_store import (create_schema as create_dna_schema,
                                        fraud_dna_events, fraud_dna_profiles, persist_shadow)
from fraudguard.fraud_network import build_snapshot
from fraudguard.fraud_network_store import (create_schema as create_network_schema,
                                            fraud_network_snapshots, persist_snapshot)
from fraudguard.investigator_service import build_case_context
from fraudguard.investigator_store import (InvestigatorAuditStore, create_schema as create_inv_schema,
                                           investigations, investigator_tool_calls, make_engine,
                                           schema_available)
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest


def hid(label: str) -> str:
    return hmac.new(b"synthetic-only-f14b-key", label.encode(), hashlib.sha256).hexdigest()


def main() -> None:
    url = os.environ["FRAUDGUARD_TEST_DATABASE_URL"]
    config.DB_URL = url
    engine = make_engine(url)
    create_dna_schema(engine); create_network_schema(engine); create_inv_schema(engine)
    create_dna_schema(engine); create_network_schema(engine); create_inv_schema(engine)
    assert schema_available(engine)
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    end = start + timedelta(days=120)
    alpha, beta, shared_device = hid("customer-alpha"), hid("customer-beta"), hid("shared-device")
    # key_version is provenance metadata for synthetic fixtures, not key material. gitleaks:allow
    source, version, key_version = "f14b-synthetic-longitudinal", "v1", "f14b-hmac-v1"  # gitleaks:allow
    events = []
    for day in range(120):
        when = start + timedelta(days=day, hours=10)
        for name, entity in (("alpha", alpha), ("beta", beta)):
            events.append(FraudDnaEvent(
                event_id=hid(f"event-{day}-{name}"), entity_id=entity, event_time=when,
                amount=20.0 if name == "alpha" else 30.0, product="goods",
                card_id=hid(f"card-{name}"), device_id=shared_device,
                identifier_namespace="fraudguard_customer", pseudonymization_version="hmac_sha256_v1",
                key_version=key_version, source_id=source, source_version=version))
    manifest = FraudDnaSourceManifest(
        source_id=source, source_version=version, provenance="approved_complete_stream",
        selection_policy="all_events", event_stream_complete=True,
        coverage_start_at=start, coverage_end_at=end, timezone="UTC",
        identifier_namespace="fraudguard_customer", pseudonymization_version="hmac_sha256_v1",
        key_version=key_version, generated_seed=1402, declared_event_count=len(events),
        declared_entity_count=2, ground_truth_separate=True)
    target = FraudDnaEvent(
        event_id=hid("event-target-alpha"), entity_id=alpha, event_time=end - timedelta(minutes=1),
        amount=20.0, product="goods", card_id=hid("card-alpha"), device_id=shared_device,
        identifier_namespace="fraudguard_customer", pseudonymization_version="hmac_sha256_v1",
        key_version=key_version, source_id=source, source_version=version)
    assessed = FraudDnaEngine().assess(events, manifest, [target])
    assert assessed.status == "AVAILABLE", assessed.reason
    first_event_insert = persist_shadow(engine, events, [target], assessed.assessments)
    assert persist_shadow(engine, events, [target], assessed.assessments) == 0
    dna_count = len(engine.connect().execute(select(fraud_dna_events)).all())
    profile_count = len(engine.connect().execute(select(fraud_dna_profiles)).all())
    assert dna_count == len(events) + 1 and profile_count >= 3

    graph = build_snapshot(events, manifest, end, 90)
    first_snapshot_insert = persist_snapshot(engine, graph)
    assert persist_snapshot(engine, graph) is False
    recovered = engine.connect().execute(select(fraud_network_snapshots).where(
        fraud_network_snapshots.c.snapshot_id == graph.snapshot_id)).mappings().one()
    assert json.loads(recovered["payload_json"])["snapshot_id"] == graph.snapshot_id

    audit = AuditLog(url)
    run_id = uuid.uuid4().hex
    run_as_of = end + timedelta(days=1)
    audit._exec(insert(ejecuciones).values(run_id=run_id, inicio=run_as_of.isoformat(), estado="completada"))
    case_result = audit._exec(insert(casos).values(run_id=run_id, id_alerta="SYN-F14B-0001", cliente_id=alpha,
        categoria="Requiere Seguimiento Menor", confianza=0.8, escalado_humano=True,
        score_reglas=0.6, n_tx=1, monto_total=20.0, hallazgos="[]"))
    case_id = int(case_result.inserted_primary_key[0])
    config.DNA_ENABLED = True
    config.NETWORK_ENABLED = True
    context, case_alias, _catalog = build_case_context(audit, run_id, case_id)
    assert case_alias == "CASE-0001"
    assert context["tools"]["get_data_availability"]["fraud_dna"] == "AVAILABLE"
    assert context["tools"]["get_data_availability"]["fraud_network"] == "AVAILABLE"
    assert alpha not in json.dumps(context["tools"])
    assert beta in context["network"]["alias_to_entity"].values()
    assert graph.as_of < run_as_of

    investigator_store = InvestigatorAuditStore(engine)
    iid = uuid.uuid4().hex
    investigator_store.begin(iid, hid("analyst")[:32], hid("case-scope")[:32], "CASE-0001", None)
    investigator_store.log_tool(iid, "get_shared_entities", "get_shared_entities", "AVAILABLE", None,
                                1.0, ["NET-EV-0001"])
    investigator_store.finish(iid, status="COMPLETED", result_status="EVIDENCE_BACKED",
        latency_ms=5.0, logical_calls=0, http_requests=0, tool_calls=1, stop_reason="completed")
    with engine.connect() as connection:
        assert connection.execute(select(investigations).where(
            investigations.c.investigation_id == iid)).first() is not None
        assert connection.execute(select(investigator_tool_calls).where(
            investigator_tool_calls.c.investigation_id == iid)).first() is not None
    print(json.dumps({"postgres_version": engine.dialect.server_version_info,
        "migrations_idempotent": True, "dna_events_persisted": dna_count,
        "dna_first_insert_rows": first_event_insert,
        "dna_profiles_persisted": profile_count, "network_snapshots_persisted": 1,
        "network_first_insert": first_snapshot_insert,
        "investigations_persisted": 1, "mcp_tool_calls_persisted": 1,
        "source_lineage": {"source_id": source, "source_version": version,
            "identifier_namespace": manifest.identifier_namespace,
            "pseudonymization_version": manifest.pseudonymization_version,
            "key_version": key_version}, "as_of_strictly_prior": graph.as_of < run_as_of,
        "shared_device_entities": 2, "ids_exposed_in_tool_payload": False}, default=str))
    engine.dispose()


if __name__ == "__main__":
    main()
