import json

import pytest
from sqlalchemy import create_engine, func, select

from fraudguard.investigator_store import (
    InvestigatorAuditStore,
    create_schema,
    investigator_export_events,
    investigator_http_requests,
    schema_available,
)


@pytest.fixture
def export_store():
    engine = create_engine("sqlite:///:memory:", future=True)
    create_schema(engine)
    store = InvestigatorAuditStore(engine)
    yield store, engine
    engine.dispose()


def _seed(store):
    store.begin("a" * 32, "actor-hash-1", "scope-hash-1", "CASE-0001", "model-safe",
                operational_run_id="b" * 32, resolution_run_id="c" * 32)
    store.finish("a" * 32, status="COMPLETED", result_status="PARTIAL",
        latency_ms=1250, logical_calls=2, http_requests=2, tool_calls=1,
        input_tokens=1000, output_tokens=200, reasoning_tokens=90,
        cost_usd=None, cost_reported_sum_usd=0.002, cost_complete=False,
        effective_model="provider/model", provider="provider", finish_reason="stop")
    store.log_tool("a" * 32, "get_case_evidence", "get_case_evidence", "OK", None,
                   12.5, ["CASE-EV-0001"])
    store.persist_findings("a" * 32, [{"evidence_ref": "CASE-EV-0001", "source": "case",
        "summary": "Finding summary", "facts": {"rule_id": "R04", "value": 4.7}}])


def test_export_records_returns_sanitized_owned_metadata_and_logs_without_transcript(export_store):
    store, engine = export_store
    assert schema_available(engine)
    _seed(store)
    result = store.export_records(["a" * 32], {"a" * 32: "actor-hash-1"},
        actor_ref="hashed-actor", conversation_ref="d" * 64)

    assert result["export_audited"] is True
    assert result["transcript_persisted"] is False
    assert result["records"][0]["operational_run_id"] == "b" * 32
    assert result["records"][0]["resolution_run_id"] == "c" * 32
    assert "analyst_ref" not in result["records"][0]
    assert "case_scope_ref" not in result["records"][0]
    assert result["tools"][0]["executed_tool"] == "get_case_evidence"
    assert result["findings"][0]["facts"]["rule_id"] == "R04"
    assert "question" not in json.dumps(result)
    with engine.connect() as conn:
        count = conn.execute(select(func.count()).select_from(investigator_export_events)).scalar_one()
    assert count == 1


def test_export_rejects_foreign_investigation_atomically(export_store):
    store, engine = export_store
    _seed(store)
    with pytest.raises(PermissionError):
        store.export_records(["a" * 32], {"a" * 32: "another-actor"},
            actor_ref="hashed-actor", conversation_ref=None)
    with engine.connect() as conn:
        count = conn.execute(select(func.count()).select_from(investigator_export_events)).scalar_one()
    assert count == 0


def test_export_accepts_empty_transcript_and_audits_export_event(export_store):
    store, engine = export_store
    result = store.export_records([], {}, actor_ref="hashed-actor", conversation_ref=None)
    assert result["records"] == []
    assert result["analytical_context"] is None
    with engine.connect() as conn:
        count = conn.execute(select(func.count()).select_from(investigator_export_events)).scalar_one()
    assert count == 1


def test_export_rejects_duplicate_or_invalid_ids(export_store):
    store, engine = export_store
    for ids in (["a" * 32, "a" * 32], ["not-an-id"]):
        refs = {item: "actor-hash-1" for item in ids}
        with pytest.raises(ValueError):
            store.export_records(list(ids), refs, actor_ref="hashed-actor", conversation_ref=None)
    with engine.connect() as conn:
        count = conn.execute(select(func.count()).select_from(investigator_export_events)).scalar_one()
    assert count == 0


def test_export_api_authenticates_and_returns_only_the_owning_analyst_record(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from fraudguard import config
    from fraudguard.api import app

    database = tmp_path / "export-api.sqlite"
    monkeypatch.setattr(config, "DB_URL", f"sqlite:///{database}")
    monkeypatch.setattr(config, "HASH_SALT", "synthetic-export-api-salt")
    monkeypatch.setattr(config, "INVESTIGATOR_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", False)
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-export-owner-token")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ADMIN", "synthetic-export-other-token")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_AIRFLOW", "synthetic-export-airflow-token")

    engine = create_engine(f"sqlite:///{database}", future=True)
    create_schema(engine)
    owner_ref = __import__("hmac").new(b"synthetic-export-api-salt", b"analista-local", __import__("hashlib").sha256).hexdigest()[:32]
    InvestigatorAuditStore(engine).begin("e" * 32, owner_ref, "scope-hash", "CASE-0001", "model")
    engine.dispose()

    with TestClient(app) as client:
        unauthorized = client.post("/investigations/export-records", json={"investigation_ids": ["e" * 32],
            "format": "html"})
        assert unauthorized.status_code == 401
        foreign = client.post("/investigations/export-records", json={"investigation_ids": ["e" * 32],
            "format": "html"}, headers={"Authorization": "Bearer synthetic-export-other-token"})
        assert foreign.status_code == 404
        own = client.post("/investigations/export-records", json={"investigation_ids": ["e" * 32],
            "format": "html"}, headers={"Authorization": "Bearer synthetic-export-owner-token"})
        assert own.status_code == 200
        assert own.json()["records"][0]["investigation_id"] == "e" * 32
        assert "analyst_ref" not in own.json()["records"][0]


def test_authenticated_session_reports_effective_server_resolved_role(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from fraudguard import config
    from fraudguard.api import app

    monkeypatch.setattr(config, "DB_URL", f"sqlite:///{tmp_path / 'session-role.sqlite'}")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-session-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ADMIN", "synthetic-session-admin-token")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_AIRFLOW", "synthetic-session-airflow-token")
    with TestClient(app) as client:
        assert client.get("/auth/session").status_code == 401
        admin = client.get("/auth/session", headers={"Authorization": "Bearer synthetic-session-admin-token"})
        analyst = client.get("/auth/session", headers={"Authorization": "Bearer synthetic-session-analyst-token"})
        assert admin.status_code == analyst.status_code == 200
        assert admin.json() == {"role": "administrador"}
        assert analyst.json() == {"role": "analista"}
