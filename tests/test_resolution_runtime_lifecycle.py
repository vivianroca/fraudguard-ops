from __future__ import annotations

import json
import inspect

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select
from sqlalchemy.pool import StaticPool
from sqlalchemy import create_engine

from fraudguard import config
from fraudguard.audit import casos, ejecuciones, meta as operational_meta
from fraudguard.configuration_store import (active_configuration, apply_changes,
    create_schema as create_configuration_schema, ensure_bootstrap)
from fraudguard.resolution_store import (active_run_exists, create_schema, get_run,
    resolution_execution_events)
from fraudguard.human_review_store import create_schema as create_human_review_schema


def test_background_event_sink_argument_belongs_to_agent_constructor():
    from fraudguard.resolution_agent import ResolutionAgent
    assert "event_sink" in inspect.signature(ResolutionAgent).parameters
    assert "event_sink" not in inspect.signature(ResolutionAgent.execute).parameters
    with pytest.raises(TypeError, match="unexpected keyword argument 'event_sink'"):
        ResolutionAgent(engine=object()).execute(event_sink=lambda _event: None)


@pytest.fixture
def engine():
    value = create_engine("sqlite://", future=True, connect_args={"check_same_thread": False},
                          poolclass=StaticPool)
    operational_meta.create_all(value)
    create_schema(value)
    create_human_review_schema(value)
    create_configuration_schema(value)
    ensure_bootstrap(value)
    yield value
    value.dispose()


def seed_operational_run(engine, run_id="a" * 12, count=2):
    with engine.begin() as conn:
        conn.execute(insert(ejecuciones).values(run_id=run_id, archivo="synthetic-runtime.csv",
            inicio="2026-12-08T00:00:00+00:00", estado="completado", n_casos=count))
        conn.execute(insert(casos), [{"run_id": run_id, "cliente_id": f"synthetic-customer-{i:04d}",
            "id_alerta": f"synthetic-alert-{i:04d}", "categoria": config.CAT_SEGUIMIENTO,
            "prioridad": "Media", "score_modelo": 0.4 + i * 0.1, "score_reglas": 0.3,
            "escalado_humano": False, "n_tx": 2, "monto_total": 25.0 + i,
            "reglas_activadas": json.dumps(["R05"]),
            "hallazgos": json.dumps([{"regla_id": "R05", "nombre": "Synthetic R05",
                "dura": False, "peso": 0.2, "evidencia": "synthetic fixture"}])}
            for i in range(count)])
    return run_id


def patch_api_engine(monkeypatch, api_module, engine):
    class Audit:
        def __init__(self): self.engine = engine
        def query(self, statement):
            with engine.connect() as conn:
                return [dict(row) for row in conn.execute(statement).mappings().all()]
    monkeypatch.setattr(api_module, "_audit", Audit)


def set_active_runtime(engine):
    current = active_configuration(engine)
    return apply_changes(engine, expected_version_id=current["version_id"],
        changes={"resolution.max_cases_per_batch": 3, "resolution.max_cost_usd": 0.20},
        actor_ref="synthetic-admin", reason="Offline Resolution lifecycle fixture")


def test_start_persists_created_before_queue_and_consumes_active_runtime(engine, monkeypatch):
    from fraudguard import api as api_module

    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_SHADOW_MODE", True)
    monkeypatch.setattr(config, "LLM_MODE", "off")
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "")
    run_id = seed_operational_run(engine)
    changed = set_active_runtime(engine)
    patch_api_engine(monkeypatch, api_module, engine)
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "synthetic-analyst")

    real_background = api_module._resolution_start_background
    captured = {}
    def capture_background(*args):
        captured["args"] = args
        created = get_run(engine, args[0])
        captured["created"] = created
        assert created is not None and created.status == "CREATED"
    monkeypatch.setattr(api_module, "_resolution_start_background", capture_background)
    client = TestClient(api_module.app)
    headers = {"Authorization": "Bearer synthetic-analyst-token"}
    body = {"operational_run_id": run_id, "policy_profile": "BALANCED",
        "execution_mode": "deterministic", "shadow_mode": True}
    response = client.post("/resolution/runs/start", json=body, headers=headers)
    assert response.status_code == 202
    run_id_created = response.json()["resolution_run_id"]
    assert captured["created"].resolution_run_id == run_id_created
    assert captured["created"].config_version == changed["version_id"]
    assert captured["created"].configuration_snapshot["resolution"]["max_cases_per_batch"] == 3
    assert captured["created"].performance_metrics["limit_max_cost_usd"] == 0.20
    assert active_run_exists(engine, owner_ref="synthetic-analyst", operational_run_id=run_id)

    real_background(*captured["args"])
    completed = get_run(engine, run_id_created)
    assert completed is not None and completed.status in {"COMPLETED", "PARTIAL"}
    assert completed.config_version == changed["version_id"]
    assert completed.configuration_snapshot["resolution"]["max_cases_per_batch"] == 3
    assert completed.performance_metrics["limit_max_cases_per_batch"] == 3
    assert completed.performance_metrics["limit_max_cost_usd"] == 0.20
    assert completed.performance_metrics["execution_mode"] == "deterministic"
    with engine.connect() as conn:
        assert not any(event["event_name"] == "http_transport" for event in conn.execute(
            select(resolution_execution_events).where(
                resolution_execution_events.c.resolution_run_id == run_id_created)).mappings())


def test_start_rejects_http_202_if_initial_row_was_not_persisted(engine, monkeypatch):
    from fraudguard import api as api_module
    from fraudguard.resolution_store import list_runs

    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_SHADOW_MODE", True)
    monkeypatch.setattr(config, "LLM_MODE", "off")
    run_id = seed_operational_run(engine)
    patch_api_engine(monkeypatch, api_module, engine)
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "synthetic-analyst")
    from fraudguard import resolution_service
    monkeypatch.setattr(resolution_service, "start_resolution", lambda *_args: False)

    before = list_runs(engine, owner_ref="synthetic-analyst", operational_run_id=run_id,
                       status=None, limit=50, offset=0)[1]
    response = TestClient(api_module.app).post("/resolution/runs/start", json={
        "operational_run_id": run_id, "policy_profile": "BALANCED",
        "execution_mode": "deterministic", "shadow_mode": True},
        headers={"Authorization": "Bearer synthetic-analyst-token"})
    after = list_runs(engine, owner_ref="synthetic-analyst", operational_run_id=run_id,
                      status=None, limit=50, offset=0)[1]
    assert response.status_code == 503
    assert before == after


def test_background_error_before_engine_marks_run_failed_with_sanitized_location(engine, monkeypatch, caplog):
    from fraudguard import api as api_module
    from fraudguard.resolution_agent import ResolutionAgent
    from fraudguard.resolution_evidence import COMPONENT_VERSION
    from fraudguard.resolution_policy import build_policy_snapshot
    from fraudguard.resolution_service import start_resolution
    from fraudguard.configuration_store import active_configuration
    import uuid
    from datetime import datetime, timezone
    from fraudguard.schemas import ResolutionRun

    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_SHADOW_MODE", True)
    run_id = seed_operational_run(engine)
    active = active_configuration(engine)
    policy = build_policy_snapshot(actor_ref="synthetic-analyst", profile="BALANCED")
    resolution_id = uuid.uuid4().hex
    created = ResolutionRun(resolution_run_id=resolution_id, operational_run_id=run_id,
        owner_ref="synthetic-analyst", status="CREATED", started_at=datetime.now(timezone.utc),
        finished_at=None, eligible_cases=2, processed_cases=0, recommendation_count=0,
        abstention_count=0, error_count=0, component_version=COMPONENT_VERSION,
        policy_version=policy.policy_version, config_version=active["version_id"],
        trace_id=uuid.uuid4().hex, policy_snapshot=policy, configuration_snapshot=active["payload"],
        performance_metrics={"execution_mode": "deterministic"}, shadow_mode=True)
    assert start_resolution(engine, created)
    patch_api_engine(monkeypatch, api_module, engine)
    active_key = (run_id, "synthetic-analyst")
    api_module._resolution_start_inflight.add(active_key)

    async def fail_before_engine(self, **kwargs):
        raise TypeError("synthetic private diagnostic message")
    monkeypatch.setattr(ResolutionAgent, "execute", fail_before_engine)
    api_module._resolution_start_background(resolution_id, run_id, "synthetic-analyst",
        "BALANCED", {}, "deterministic", active["payload"], active["version_id"])

    failed = get_run(engine, resolution_id)
    assert failed is not None and failed.status == "FAILED"
    assert failed.finished_at is not None and failed.error_count == failed.eligible_cases
    assert failed.performance_metrics["failure_error_type"] == "TypeError"
    assert failed.performance_metrics["failure_code"] == "typeerror"
    assert failed.performance_metrics["failure_stage"] == "resolution_engine"
    with engine.connect() as conn:
        event = conn.execute(select(resolution_execution_events).where(
            resolution_execution_events.c.resolution_run_id == resolution_id)).mappings().one()
    payload = json.loads(event["payload_json"])
    assert payload["event"] == "resolution_background_failed"
    assert payload["failure_function"] == "fail_before_engine"
    assert payload["failure_line"] > 0 and payload["failure_file"] == "test_resolution_runtime_lifecycle.py"
    assert "synthetic private diagnostic message" not in caplog.text
    assert active_key not in api_module._resolution_start_inflight


def test_global_llm_off_disables_generative_resolution_even_with_key(monkeypatch):
    from fraudguard import api as api_module
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "LLM_MODE", "off")
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-configured-key")
    assert api_module._resolution_generative_available("administrador") is False
    assert api_module._resolution_generative_available("analista") is False
