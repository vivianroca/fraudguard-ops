from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from fraudguard.fraud_network import build_snapshot, get_neighbors
from fraudguard.investigator import Investigator, SimulatedPlanner
from fraudguard.investigator_service import render_investigation_result
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest
from scripts.generate_fraud_network_fixtures import generate


def _entity_id(customer: str) -> str:
    return f"syn_ent_{hashlib.sha256(f'f13-1313|ent|{customer}'.encode()).hexdigest()[:24]}"


def _fixture_context(*, variant: str = "f13"):
    rows, manifest_raw, _labels = generate()
    manifest = FraudDnaSourceManifest.model_validate(manifest_raw)
    events = [FraudDnaEvent.model_validate(row) for row in rows]
    if variant == "multi_mixed":
        target, other = _entity_id("c1"), _entity_id("c4")
        second_device = f"syn_device_{hashlib.sha256(b'f14d2|device|second').hexdigest()[:24]}"
        card_two = next(e.card_id for e in events if e.entity_id == _entity_id("c2"))
        card_four = next(e.card_id for e in events if e.entity_id == _entity_id("c4"))
        changed = []
        for event in events:
            day = event.event_time.timetuple().tm_yday
            values = {}
            if event.entity_id == target and day % 2 == 0:
                values["device_id"] = second_device
            if event.entity_id == other and day % 2 == 0:
                values["device_id"] = second_device
            if event.entity_id == target and day % 3 == 0:
                values["card_id"] = card_two if day % 2 == 0 else card_four
            changed.append(event.model_copy(update=values) if values else event)
        events = changed
    as_of = manifest.coverage_end_at
    snapshot = build_snapshot(events, manifest, as_of, 90)
    if variant == "f13":
        assert snapshot.snapshot_id == "398c3d6de46ac890649ce2bc7fd59e57"
    target_id = _entity_id("c7" if variant == "isolated" else "c1")
    neighborhood = get_neighbors(snapshot, target_id, 2)
    in_scope = set(neighborhood.node_ids)
    alias_to_entity = {"CASE-0001": target_id, "ENTITY-0001": target_id}
    entity_alias_by_id = {target_id: "ENTITY-0001"}
    node_to_alias = {}
    allowed = {"ENTITY-0001"}
    next_entity, next_artifact = 2, 1
    for node in snapshot.nodes:
        if node.node_id not in in_scope:
            continue
        if node.node_type == "CUSTOMER":
            entity = node.node_id.split(":", 2)[-1]
            alias = entity_alias_by_id.get(entity)
            if alias is None:
                alias = f"ENTITY-{next_entity:04d}"
                next_entity += 1
                entity_alias_by_id[entity] = alias
                alias_to_entity[alias] = entity
                allowed.add(alias)
        else:
            alias = f"ARTIFACT-{next_artifact:04d}"
            next_artifact += 1
            allowed.add(alias)
        node_to_alias[node.node_id] = alias
    edge_ids = set(neighborhood.edge_ids)
    edge_to_ref = {edge.edge_id: f"NET-EV-{index:04d}"
                    for index, edge in enumerate((edge for edge in snapshot.edges if edge.edge_id in edge_ids), 1)}
    node_types = {node.node_id: node.node_type for node in snapshot.nodes}
    network_catalog = {}
    for edge in snapshot.edges:
        ref = edge_to_ref.get(edge.edge_id)
        if not ref:
            continue
        network_catalog[ref] = {"source": "fraud_network", "summary": "Relación sintética observada",
            "entity_alias": node_to_alias[edge.source], "artifact_alias": node_to_alias[edge.target],
            "artifact_type": node_types[edge.target], "relation": edge.relation,
            "event_count": edge.event_count, "window_days": edge.window_days,
            "as_of": snapshot.as_of.isoformat(), "first_seen_at": edge.first_seen_at.isoformat(),
            "last_seen_at": edge.last_seen_at.isoformat(),
            "limitation": "relación descriptiva; no concluye fraude"}
    evidence_by_alias = {alias: sorted({edge_to_ref[edge_id] for edge_id in neighborhood.edge_ids
                                        if edge_id in edge_to_ref and any(
                                            edge.edge_id == edge_id and alias in {
                                                node_to_alias.get(edge.source), node_to_alias.get(edge.target)}
                                            for edge in snapshot.edges)})
                         for alias in allowed}
    tools = {"get_shared_entities": {"status": "AVAILABLE", "evidence_refs": []},
             "get_data_availability": {"status": "AVAILABLE", "fraud_network": "AVAILABLE",
                                       "fraud_dna": "OFF", "evidence_refs": []}}
    context = {"case_alias": "CASE-0001", "target_entity_alias": "ENTITY-0001",
        "entity_aliases": sorted(allowed), "tools": tools,
        "network": {"snapshots": {"90": snapshot.model_dump(mode="json")},
            "alias_to_entity": alias_to_entity, "entity_alias_by_id": entity_alias_by_id,
            "node_to_alias": node_to_alias, "edge_to_ref": edge_to_ref,
            "node_evidence_refs": {}, "metric_evidence_refs": evidence_by_alias,
            "shared_evidence_refs": evidence_by_alias, "community_evidence_refs": evidence_by_alias,
            "target_alias": "ENTITY-0001", "allowed_aliases": sorted(allowed),
            "network_evidence_catalog": network_catalog}}
    case_catalog = {"CASE-EV-0000": {"source": "case", "summary": "Resumen de caso sintético"}}
    return context, case_catalog, snapshot


def _mcp_shared(context, tmp_path, *, entity_ref="ENTITY-0001"):
    async def run():
        path = tmp_path / "context.json"
        path.write_text(json.dumps(context), encoding="utf-8")
        path.chmod(0o600)
        source = str(Path(__file__).resolve().parents[1] / "src")
        params = StdioServerParameters(command=sys.executable, args=["-m", "fraudguard.mcp_server"],
            env={"PYTHONPATH": os.pathsep.join([source]),
                 "FRAUDGUARD_INVESTIGATOR_CONTEXT_PATH": str(path),
                 "PYTHONDONTWRITEBYTECODE": "1"})
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                tools = await client.list_tools()
                assert len(tools.tools) == len(__import__("fraudguard.mcp_server", fromlist=["TOOL_NAMES"]).TOOL_NAMES)
                return (await client.call_tool("get_shared_entities", {"entity_ref": entity_ref})).structuredContent
    return asyncio.run(run())


def test_f14d2_original_f13_fixture_has_two_other_entities_and_device_only(tmp_path):
    context, _, snapshot = _fixture_context()
    result = _mcp_shared(context, tmp_path)
    assert result["status"] == "AVAILABLE"
    assert result["snapshot_id"] == "398c3d6de46ac890649ce2bc7fd59e57"
    assert result["related_entity_count"] == 2
    assert result["target_alias"] == "ENTITY-0001"
    assert result["source_complete"] is True
    assert result["window_days"] == 90
    assert datetime.fromisoformat(result["as_of"].replace("Z", "+00:00")) == snapshot.as_of
    assert result["device_related_entity_count"] == 2
    assert result["card_related_entity_count"] == 0
    assert len(result["relations"]) == 1
    relation = result["relations"][0]
    assert relation["artifact_type"] == "DEVICE"
    assert relation["artifact_alias"].startswith("ARTIFACT-")
    assert {item["entity_alias"] for item in relation["related_entities"]} == {"ENTITY-0002", "ENTITY-0003"}
    assert "ENTITY-0001" not in {item["entity_alias"] for item in relation["related_entities"]}
    assert all(len(item["evidence_refs"]) == 2 for item in relation["related_entities"])


def test_f14d2_multiple_devices_cards_and_duplicate_related_entities_are_counted_once(tmp_path):
    context, _, _ = _fixture_context(variant="multi_mixed")
    result = _mcp_shared(context, tmp_path)
    assert result["status"] == "AVAILABLE"
    assert result["device_related_entity_count"] == 3
    assert result["card_related_entity_count"] == 3
    assert result["related_entity_count"] == 3
    assert len([r for r in result["relations"] if r["artifact_type"] == "DEVICE"]) == 2
    assert len([r for r in result["relations"] if r["artifact_type"] == "CARD"]) == 2
    all_related = {link["entity_alias"] for relation in result["relations"]
                   for link in relation["related_entities"]}
    assert len(all_related) == result["related_entity_count"]


def test_f14d2_no_relationships_and_out_of_scope_are_explicit(tmp_path):
    context, _, _ = _fixture_context(variant="isolated")
    result = _mcp_shared(context, tmp_path)
    assert result["status"] == "NO_RELATIONS"
    assert result["related_entity_count"] == 0
    assert result["evidence_refs"] == []
    denied = _mcp_shared(context, tmp_path, entity_ref="ENTITY-9999")
    assert denied["status"] == "OUT_OF_SCOPE"


def test_f14d2_renderer_emits_network_source_and_local_deterministic_facts(tmp_path):
    context, case_catalog, _ = _fixture_context()
    result = _mcp_shared(context, tmp_path)
    refs = result["evidence_refs"]
    planner_result = {"status": "EVIDENCE_BACKED", "intent": "ANALYSIS",
        "topics": ["NETWORK_RELATIONSHIPS"], "findings": refs,
        "consulted_tools": [{"tool": "get_shared_entities", "result": result}]}
    catalog = {**case_catalog, **context["network"]["network_evidence_catalog"]}
    status, answer, findings = render_investigation_result(planner_result, context, catalog)
    assert status == "ANSWERED"
    assert "2 entidades adicionales únicas" in answer
    assert "no constituyen por sí solas una conclusión de fraude" in answer
    assert findings and all(row["source"] == "fraud_network" for row in findings)
    assert {row["facts"]["related_entity_count_total"] for row in findings} == {2}
    assert all("fraude" not in row["summary"].lower() for row in findings)


def test_f14d2_renderer_rejects_invented_or_incomplete_network_refs(tmp_path):
    context, case_catalog, _ = _fixture_context()
    result = _mcp_shared(context, tmp_path)
    catalog = {**case_catalog, **context["network"]["network_evidence_catalog"]}
    invented = {"status": "EVIDENCE_BACKED", "intent": "ANALYSIS", "topics": ["NETWORK_RELATIONSHIPS"],
        "findings": [*result["evidence_refs"], "NET-EV-9999"],
        "consulted_tools": [{"tool": "get_shared_entities", "result": result}]}
    assert render_investigation_result(invented, context, catalog)[0] == "INSUFFICIENT"
    partial = {"status": "EVIDENCE_BACKED", "intent": "ANALYSIS", "topics": ["NETWORK_RELATIONSHIPS"],
        "findings": result["evidence_refs"][:1],
        "consulted_tools": [{"tool": "get_shared_entities", "result": result}]}
    partial_status, partial_answer, partial_findings = render_investigation_result(partial, context, catalog)
    assert partial_status == "ANSWERED"
    assert "2 entidades adicionales únicas" in partial_answer
    assert partial_findings and all(row["source"] == "fraud_network" for row in partial_findings)
    no_tool = {"status": "EVIDENCE_BACKED", "intent": "ANALYSIS", "topics": ["NETWORK_RELATIONSHIPS"],
        "findings": result["evidence_refs"], "consulted_tools": []}
    assert render_investigation_result(no_tool, context, catalog)[0] == "INSUFFICIENT"


def test_f14d2_fastapi_testclient_persists_source_typed_network_findings(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from fraudguard import config
    from fraudguard.api import app
    import fraudguard.investigator_service as service
    from fraudguard.investigator_store import (create_schema, investigator_findings,
        investigations, make_engine)
    from sqlalchemy import select

    context, case_catalog, _ = _fixture_context()
    # The simulation uses preregistered fixture refs; production still asks the model to select tools.
    planned_result = _mcp_shared(context, tmp_path)
    refs = planned_result["evidence_refs"]
    from fraudguard.investigator import SimulatedPlanner

    class FakeAudit:
        engine = None
        def query(self, *_args):
            return []

    def fake_build(_audit, _run_id, _case_id):
        return context, "CASE-0001", case_catalog | context["network"]["network_evidence_catalog"]

    def make_investigator(*, planner, audit):
        return Investigator(planner=SimulatedPlanner([
            [{"id": "shared", "name": "get_shared_entities",
              "arguments": {"entity_ref": "ENTITY-0001"}}],
            [{"id": "final", "name": "__final__", "arguments": {
                "status": "ANSWERED", "intent": "ANALYSIS", "topics": ["NETWORK_RELATIONSHIPS"],
                "evidence_refs": refs, "limitation_codes": []}}],
        ]), audit=audit)

    db_path = tmp_path / "f14d2-api.sqlite"
    # The same TestClient check can target the disposable PostgreSQL service in the
    # isolated persistence run, while remaining self-contained for normal pytest.
    db_url = os.getenv("FRAUDGUARD_TEST_DATABASE_URL") or f"sqlite:///{db_path}"
    engine = make_engine(db_url)
    create_schema(engine); create_schema(engine); engine.dispose()
    monkeypatch.setattr(config, "INVESTIGATOR_ENABLED", True)
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-only-key")
    monkeypatch.setattr(config, "DB_URL", db_url)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 3)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_COST_USD", 0.25)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_COST_PER_RUN_USD", 0.25)
    monkeypatch.setattr(config, "INVESTIGATOR_SESSION_BUDGET_USD", 0.50)
    monkeypatch.setattr(config, "INVESTIGATOR_SESSION_ID", "f16-test-session")
    tracking_uri = os.getenv("MLFLOW_TRACKING_URI")
    if tracking_uri:
        from fraudguard import observabilidad
        monkeypatch.setattr(config, "MLFLOW_TRACKING_URI", tracking_uri)
        monkeypatch.setattr(config, "MLFLOW_EXPERIMENTO", "f14d2-network-evidence-isolated")
        observabilidad._estado.update(configurado=False, ultimo=False, ping=(0.0, False, ""))
        observabilidad.verificar()
    monkeypatch.setattr(service, "AuditLog", FakeAudit)
    monkeypatch.setattr(service, "build_case_context", fake_build)
    monkeypatch.setattr(service, "Investigator", make_investigator)
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    client = TestClient(app)
    response = client.post("/investigations", json={"run_id": "a" * 12, "case_ref": "CASE-0001",
        "question": "¿Qué dispositivos comparte esta entidad y cuántas se vinculan?"},
        headers={"Authorization": "Bearer synthetic-analyst-token"})
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["status"] == "ANSWERED"
    assert payload["response_mode"] == "DETERMINISTIC_VERIFIED"
    assert payload["findings"] and all(item["source"] == "fraud_network" for item in payload["findings"])
    assert "2 entidades adicionales únicas" in payload["response"]
    assert "no constituyen por sí solas una conclusión de fraude" in payload["response"]

    engine = make_engine(db_url)
    with engine.connect() as connection:
        saved = connection.execute(select(investigator_findings)).mappings().all()
        investigation = connection.execute(select(investigations)).mappings().one()
    assert len(saved) == len(payload["findings"])
    assert {row["source"] for row in saved} == {"fraud_network"}
    assert investigation["result_status"] == "ANSWERED"
    assert investigation["response_mode"] == "DETERMINISTIC_VERIFIED"
    api_investigation_id = investigation["investigation_id"]
    engine.dispose()
    result_path = os.getenv("FRAUDGUARD_TEST_API_RESULT_PATH")
    if result_path:
        Path(result_path).write_text(json.dumps({"investigation_id": api_investigation_id,
            "result_status": investigation["result_status"], "http_requests": investigation["http_requests"]}),
            encoding="utf-8")
    if tracking_uri:
        import mlflow
        flush = getattr(mlflow, "flush_trace_async_logging", None)
        if flush:
            flush()
        experiment = mlflow.get_experiment_by_name("f14d2-network-evidence-isolated")
        traces = mlflow.search_traces(experiment_ids=[experiment.experiment_id])
        assert api_investigation_id in traces.to_json(orient="records")
