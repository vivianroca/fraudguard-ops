#!/usr/bin/env python3
"""Validate additive F14-D/D2 storage and sanitized telemetry on isolated PostgreSQL/MLflow."""
from __future__ import annotations

import json
import os
import uuid

from sqlalchemy import select

from fraudguard import config, observabilidad
from fraudguard.fraud_dna_store import create_schema as create_dna_schema
from fraudguard.fraud_network_store import (create_schema as create_network_schema,
                                            fraud_network_snapshots, persist_snapshot)
from fraudguard.investigator_store import (InvestigatorAuditStore, create_schema as create_inv_schema,
    investigations, investigator_findings, investigator_http_requests, investigator_tool_calls,
    make_engine, schema_available)
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest
from scripts.generate_fraud_network_fixtures import generate
from fraudguard.fraud_network import build_snapshot


def main() -> None:
    url = os.environ["FRAUDGUARD_TEST_DATABASE_URL"]
    tracking_uri = os.environ["MLFLOW_TRACKING_URI"]
    engine = make_engine(url)
    # Run the exact addivitive schema operations twice; no active DB URL is accepted by this harness.
    for _ in range(2):
        create_dna_schema(engine)
        create_network_schema(engine)
        create_inv_schema(engine)
    assert schema_available(engine)

    api_result_path = os.getenv("FRAUDGUARD_TEST_API_RESULT_PATH")
    api_investigation_id = None
    if api_result_path:
        api_result = json.loads(open(api_result_path, encoding="utf-8").read())
        api_investigation_id = api_result["investigation_id"]
        with engine.connect() as connection:
            api_row = connection.execute(select(investigations).where(
                investigations.c.investigation_id == api_investigation_id)).mappings().one()
            api_http_rows = connection.execute(select(investigator_http_requests).where(
                investigator_http_requests.c.investigation_id == api_investigation_id)).mappings().all()
            api_findings = connection.execute(select(investigator_findings).where(
                investigator_findings.c.investigation_id == api_investigation_id)).mappings().all()
        assert api_result["result_status"] == api_row["result_status"] == "ANSWERED"
        assert api_row["http_requests"] == api_result["http_requests"] == 0
        assert not api_http_rows and api_findings and all(
            row["source"] == "fraud_network" for row in api_findings)

    rows, manifest_raw, _labels = generate()
    events = [FraudDnaEvent.model_validate(row) for row in rows]
    manifest = FraudDnaSourceManifest.model_validate(manifest_raw)
    snapshot = build_snapshot(events, manifest, manifest.coverage_end_at, 90)
    assert snapshot.snapshot_id == "398c3d6de46ac890649ce2bc7fd59e57"
    first_insert = persist_snapshot(engine, snapshot)
    second_insert = persist_snapshot(engine, snapshot)
    assert first_insert is True and second_insert is False
    investigation_id = uuid.uuid4().hex
    store = InvestigatorAuditStore(engine)
    store.begin(investigation_id, "a" * 32, "b" * 32, "CASE-0001",
                "deepseek/deepseek-v4.1-flash-1017")
    store.log_tool(investigation_id, "get_shared_entities", "get_shared_entities", "AVAILABLE",
                   None, 1.0, ["NET-EV-0001", "NET-EV-0002"])
    row1 = store.begin_http_request(investigation_id, uuid.uuid4().hex, "investigator",
                                    "deepseek/deepseek-v4.1-flash-1017", 1)
    row2 = store.begin_http_request(investigation_id, uuid.uuid4().hex, "investigator",
                                    "deepseek/deepseek-v4.1-flash-1017", 2)
    for row in (row1, row2):
        store.mark_http_request_emitted(row)
    store.finish_http_request(row1, 200, 10, None)
    store.finish_http_request(row2, 503, 20, "provider_error")
    store.record_http_telemetry(investigation_id, 1, {"input_tokens": 50, "output_tokens": 20,
        "reasoning_tokens": 3, "cost_usd": 0.001, "effective_model": "deepseek/deepseek-v4.1-flash-1017",
        "provider": None, "finish_reason": "tool_calls"})
    store.record_http_telemetry(investigation_id, 2, {"input_tokens": None, "output_tokens": None,
        "reasoning_tokens": None, "cost_usd": None, "effective_model": None,
        "provider": None, "finish_reason": None})
    rendered = [{"evidence_ref": "NET-EV-0001", "source": "fraud_network",
        "summary": "Relación sintética observada; no es conclusión de fraude.",
        "facts": {"artifact_alias": "ARTIFACT-0001", "related_entity_alias": "ENTITY-0002",
                  "window_days": 90, "as_of": snapshot.as_of.isoformat()}}]
    store.persist_findings(investigation_id, rendered)
    store.finish(investigation_id, status="COMPLETED", result_status="ANSWERED", latency_ms=30,
        logical_calls=2, http_requests=2, tool_calls=1, input_tokens=None, output_tokens=None,
        reasoning_tokens=None, cost_usd=None, cost_reported_sum_usd=0.001, cost_complete=False,
        effective_model="deepseek/deepseek-v4.1-flash-1017", finish_reason=None)

    with engine.connect() as connection:
        snapshot_rows = connection.execute(select(fraud_network_snapshots)).mappings().all()
        http_rows = connection.execute(select(investigator_http_requests).where(
            investigator_http_requests.c.investigation_id == investigation_id).order_by(
                investigator_http_requests.c.sequence)).mappings().all()
        finding_rows = connection.execute(select(investigator_findings).where(
            investigator_findings.c.investigation_id == investigation_id)).mappings().all()
        tool_rows = connection.execute(select(investigator_tool_calls).where(
            investigator_tool_calls.c.investigation_id == investigation_id)).mappings().all()
        summary = connection.execute(select(investigations).where(
            investigations.c.investigation_id == investigation_id)).mappings().one()
    assert len(snapshot_rows) == 1 and snapshot_rows[0]["snapshot_id"] == snapshot.snapshot_id
    assert len(http_rows) == 2 and [row["cost_usd"] for row in http_rows] == [0.001, None]
    assert len(finding_rows) == 1 and finding_rows[0]["source"] == "fraud_network"
    assert len(tool_rows) == 1
    assert summary["cost_usd"] is None and summary["cost_reported_sum_usd"] == 0.001
    assert summary["cost_complete"] is False and summary["result_status"] == "ANSWERED"

    config.MLFLOW_TRACKING_URI = tracking_uri
    config.MLFLOW_EXPERIMENTO = "f14d2-network-evidence-isolated"
    observabilidad._estado.update(configurado=False, ultimo=False, ping=(0.0, False, ""))
    observabilidad.verificar()
    if not observabilidad.activo():
        raise RuntimeError("isolated_mlflow_unavailable")
    canary = "F14D2-PRIVATE-CANARY-MUST-NOT-BE-LOGGED"
    with observabilidad.span("investigator_mcp_tool", True, investigation_id=investigation_id,
            herramienta="get_shared_entities", case_ref="CASE-0001", prompt=canary,
            credential=canary) as span:
        observabilidad.salidas(span, tool_status="AVAILABLE", evidence_ref_count=2,
            cost_usd=0.001, input_tokens=50, output_tokens=20)
    with observabilidad.span("investigator_summary", True, investigation_id=investigation_id,
            case_ref="CASE-0001") as span:
        observabilidad.salidas(span, investigator_status="ANSWERED", http_requests=2,
            tool_calls=1, cost_usd=None)
    import mlflow
    flush = getattr(mlflow, "flush_trace_async_logging", None)
    if flush:
        flush()
    experiment = mlflow.get_experiment_by_name(config.MLFLOW_EXPERIMENTO)
    traces = mlflow.search_traces(experiment_ids=[experiment.experiment_id])
    serialized = traces.to_json(orient="records") if not traces.empty else ""
    assert len(traces) >= 1
    if api_investigation_id:
        assert api_investigation_id in serialized
    assert canary not in serialized
    assert "FRAUDGUARD" not in serialized
    print(json.dumps({"postgres_version": engine.dialect.server_version_info,
        "mlflow_version": mlflow.__version__, "schema_migrations_repeated": 2,
        "migrations_idempotent": True, "snapshot_persisted_once": len(snapshot_rows) == 1,
        "investigator_findings_persisted": len(finding_rows), "mcp_tool_rows": len(tool_rows),
        "http_telemetry_rows": len(http_rows), "unknown_cost_is_null": http_rows[1]["cost_usd"] is None,
        "summary_cost_is_null_when_incomplete": summary["cost_usd"] is None,
        "reported_cost_subtotal_usd": summary["cost_reported_sum_usd"],
        "cost_complete": summary["cost_complete"], "mlflow_traces": len(traces),
        "api_investigation_id_correlated_across_postgres_mlflow": bool(api_investigation_id),
        "sensitive_canary_absent": True, "fixture_snapshot_id": snapshot.snapshot_id}, default=str))
    engine.dispose()


if __name__ == "__main__":
    main()
