import json
from datetime import datetime, timezone

from sqlalchemy import Column, Integer, MetaData, String, Text, create_engine, insert, update
from sqlalchemy import Table

from fraudguard.governance import governance_summary, governance_traces
from fraudguard.investigator_store import INVESTIGATOR_METADATA, investigations, investigator_tool_calls


def _engine():
    engine = create_engine("sqlite://")
    INVESTIGATOR_METADATA.create_all(engine)
    with engine.begin() as conn:
        conn.execute(insert(investigations), [
            {"investigation_id": "a" * 32, "analyst_ref": "analyst-1", "case_scope_ref": "scope",
             "case_alias": "CASE-0001", "status": "COMPLETED", "result_status": "ANSWERED",
             "response_mode": "deterministic", "started_at": "2026-12-08T12:00:00+00:00",
             "finished_at": "2026-12-08T12:00:01+00:00", "latency_ms": 100.0,
             "llm_model": "m1", "effective_model": "m1", "provider": "p1", "logical_calls": 1,
             "http_requests": 1, "tool_calls": 1, "input_tokens": 10, "output_tokens": 8,
             "reasoning_tokens": 2, "cost_usd": 0.001, "cost_reported_sum_usd": 0.001,
             "cost_complete": True},
            {"investigation_id": "b" * 32, "analyst_ref": "analyst-2", "case_scope_ref": "scope",
             "case_alias": "CASE-0002", "status": "COMPLETED", "result_status": "INSUFFICIENT",
             "response_mode": "deterministic", "started_at": "2026-12-08T12:00:00+00:00",
             "finished_at": "2026-12-08T12:00:02+00:00", "latency_ms": 300.0,
             "llm_model": "m2", "effective_model": "m2", "provider": "p2", "logical_calls": 1,
             "http_requests": 0, "tool_calls": 0, "input_tokens": 5, "output_tokens": 3,
             "reasoning_tokens": None, "cost_usd": None, "cost_reported_sum_usd": None,
             "cost_complete": False},
        ])
        conn.execute(insert(investigator_tool_calls).values(
            investigation_id="a" * 32, requested_tool="get_case", executed_tool="get_case",
            status="EXECUTED", reason=None, latency_ms=5, evidence_refs_json="[]",
            recorded_at="2026-12-08T12:00:01+00:00"))
        conn.execute(insert(investigator_tool_calls).values(
            investigation_id="a" * 32, requested_tool="get_case", executed_tool=None,
            status="REJECTED", reason="schema_validation_failed", latency_ms=15,
            evidence_refs_json="[]", recorded_at="2026-12-08T12:00:02+00:00"))
    return engine


def test_governance_summary_uses_full_filtered_population_and_null_costs():
    engine = _engine()
    try:
        result = governance_summary(engine, period="all")
        assert result["performance"] == {"investigations": 2, "latency_ms_mean": 200.0,
            "latency_ms_median": 200.0, "latency_ms_p95": 300.0,
            "latency_ms_max": 300.0, "latency_sample_n": 2}
        assert result["cost"]["confirmed_usd"] == 0.001
        assert result["cost"]["investigations_with_unknown_cost"] == 1
        assert result["response_status"] == {"ANSWERED": 1, "INSUFFICIENT": 1}
        assert result["tool_status"] == {"get_case:EXECUTED": 1, "get_case:REJECTED": 1}
        assert result["tools"][0]["technical_name"] == "get_case"
        assert result["tools"][0]["domain"] == "Investigation"
        assert result["tools"][0]["requests"] == 2
        assert result["tools"][0]["executions"] == 1
        assert result["tools"][0]["duration_ms_mean"] == 10
        assert result["tools"][0]["reasons"] == {"schema_validation_failed": 1}
        assert result["performance_by_model"][0]["investigations"] == 1
        assert result["daily"][0]["investigations"] == 2
        assert result["response_status_by_model"]
        assert result["response_status_daily"][0]["statuses"]["ANSWERED"] == 1
        assert result["cost"]["average_per_known_investigation_usd"] == 0.001
        assert result["tokens"]["reasoning"] == 2
    finally:
        engine.dispose()


def test_governance_keeps_confirmed_zero_distinct_from_unknown_cost():
    engine = _engine()
    try:
        with engine.begin() as conn:
            conn.execute(update(investigations).values(cost_usd=None, cost_complete=False))
        unknown = governance_summary(engine, period="all")
        assert unknown["cost"]["confirmed_usd"] is None
        assert unknown["cost"]["investigations_with_unknown_cost"] == 2
        with engine.begin() as conn:
            conn.execute(update(investigations).where(
                investigations.c.investigation_id == "a" * 32).values(cost_usd=0, cost_complete=True))
        zero = governance_summary(engine, period="all")
        assert zero["cost"]["confirmed_usd"] == 0
        assert zero["cost"]["investigations_with_unknown_cost"] == 1
    finally:
        engine.dispose()


def test_governance_treats_complete_flag_with_null_amount_as_unknown():
    engine = _engine()
    try:
        with engine.begin() as conn:
            conn.execute(update(investigations).where(
                investigations.c.investigation_id == "a" * 32).values(cost_usd=None, cost_complete=True))
        result = governance_summary(engine, period="all")
        assert result["cost"]["confirmed_usd"] is None
        assert result["cost"]["investigations_with_known_cost"] == 0
        assert result["cost"]["investigations_with_unknown_cost"] == 2
    finally:
        engine.dispose()


def test_governance_trace_filter_pagination_and_privacy():
    engine = _engine()
    try:
        page = governance_traces(engine, period="all", model="m1", limit=1)
        assert page["total"] == 1
        assert len(page["items"]) == 1
        assert page["items"][0]["investigation_id"] == "a" * 32
        assert "case_alias" not in page["items"][0]
        assert "prompt" in page["privacy"]
    finally:
        engine.dispose()


def test_governance_is_unavailable_without_persisted_tables():
    engine = create_engine("sqlite://")
    try:
        result = governance_summary(engine)
        assert result["status"] == "UNAVAILABLE"
        assert governance_traces(engine)["status"] == "UNAVAILABLE"
    finally:
        engine.dispose()


def test_resolution_configuration_version_requires_matching_persisted_version():
    from fraudguard.governance import _resolution_governance
    engine = create_engine("sqlite://")
    meta = MetaData()
    runs = Table("resolution_runs", meta, Column("status", String), Column("started_at", String),
        Column("eligible_cases", Integer), Column("processed_cases", Integer),
        Column("recommendation_count", Integer), Column("performance_metrics_json", Text),
        Column("config_version", String))
    versions = Table("configuration_versions", meta, Column("version_id", String, primary_key=True))
    meta.create_all(engine)
    with engine.begin() as conn:
        conn.execute(insert(versions).values(version_id="a" * 32))
        conn.execute(insert(runs), [
            {"status": "COMPLETED", "started_at": "2026-12-08T12:00:00+00:00",
             "eligible_cases": 1, "processed_cases": 1, "recommendation_count": 1,
             "performance_metrics_json": json.dumps({"eligible_cases": 9,
                 "planner_cases_selected": 6, "planner_cases_completed": 3,
                 "intentionally_unselected_cases": 3,
                 "planner_cases_not_fully_investigated": 3,
                 "total_batches": 2, "completed_batches": 1}), "config_version": "a" * 32},
            {"status": "COMPLETED", "started_at": "2026-12-08T12:00:00+00:00",
             "eligible_cases": 1, "processed_cases": 1, "recommendation_count": 1,
             "performance_metrics_json": "{}", "config_version": "old-env-version"},
        ])
        result = _resolution_governance(conn, {"resolution_runs": runs,
            "configuration_versions": versions}, None)
    assert result["configuration_versions"] == {"a" * 32: 1, "LEGACY_OR_UNKNOWN": 1}
    assert result["configuration_version_coverage"] == {"known": 1,
        "unknown_or_legacy": 1, "denominator": 2}
    assert result["eligible_cases"] == 9
    assert result["selected_cases"] == 6
    assert result["completed_cases"] == 3
    assert result["intentionally_unselected_cases"] == 3
    assert result["selected_not_processed_cases"] == 3
    assert result["total_population_cases"] == 2
    assert result["total_batches"] == 2
    assert result["completed_batches"] == 1
    engine.dispose()


def test_governance_and_configuration_routes_are_admin_only_and_redact_secrets(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from fraudguard import api as api_module, config
    monkeypatch.setattr(config, "DB_URL", f"sqlite:///{tmp_path / 'governance-config.db'}")
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-secret-value")
    monkeypatch.setattr(config, "MLFLOW_TRACKING_URI", "http://mlflow:5000")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "analyst-a")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ADMIN", "synthetic-admin-token")
    monkeypatch.setenv("FRAUDGUARD_API_ADMIN_ID", "admin-a")
    client = TestClient(api_module.app)
    assert client.get("/governance/summary").status_code == 401
    analyst = {"Authorization": "Bearer synthetic-analyst-token"}
    admin = {"Authorization": "Bearer synthetic-admin-token"}
    assert client.get("/governance/summary", headers=analyst).status_code == 403
    assert client.get("/configuration/effective", headers=analyst).status_code == 403
    summary = client.get("/governance/summary", headers=admin)
    assert summary.status_code == 200 and summary.json()["status"] == "UNAVAILABLE"
    configuration = client.get("/configuration/effective", headers=admin)
    assert configuration.status_code == 200
    assert configuration.json()["credentials"] == {"openrouter_configured": True,
        "mlflow_configured": True, "database_configured": True, "values_exposed": False}
    assert "synthetic-secret-value" not in configuration.text
    settings = configuration.json()["settings"]
    assert any(setting["editable_in_app"] for setting in settings)
    assert any(not setting["editable_in_app"] for setting in settings)
    active = configuration.json()
    assert client.get("/configuration/history", headers=analyst).status_code == 403
    assert client.get("/configuration/model-catalog", headers=analyst).status_code == 403
    payload = {"expected_version_id": active["configuration_version"],
        "changes": {"resolution.max_cases_per_batch": active["values"]["resolution"]["max_cases_per_batch"] - 1},
        "reason": "Focused API versioning verification"}
    assert client.post("/configuration/preview", headers=analyst, json=payload).status_code == 403
    assert client.post("/configuration/model-catalog/refresh", headers=analyst).status_code == 403
    preview = client.post("/configuration/preview", headers=admin, json=payload)
    assert preview.status_code == 200 and preview.json()["status"] == "VALID"
    applied = client.post("/configuration/apply", headers=admin, json=payload)
    assert applied.status_code == 200 and applied.json()["status"] == "APPLIED"
    history = client.get("/configuration/history", headers=admin).json()["versions"]
    rollback = client.post("/configuration/rollback", headers=admin, json={
        "expected_version_id": applied.json()["version_id"],
        "target_version_id": history[-1]["version_id"],
        "reason": "Focused rollback API verification"})
    assert rollback.status_code == 200 and rollback.json()["status"] == "ROLLED_BACK_AS_NEW_VERSION"
    assert client.post("/configuration/apply", headers=analyst, json=payload).status_code == 403
    assert client.post("/configuration/rollback", headers=analyst, json={
        "expected_version_id": rollback.json()["version_id"],
        "target_version_id": history[-1]["version_id"],
        "reason": "Analyst rollback should be forbidden"}).status_code == 403

    import httpx
    class MetadataResponse:
        def __init__(self, body):
            self._body = body
            self.content = b"metadata-fixture"
        def raise_for_status(self):
            return None
        def json(self):
            return self._body

    model_id = "sample/structured-tool-model"
    def metadata_get(url, **_kwargs):
        if url.endswith("/endpoints"):
            return MetadataResponse({"data": {"endpoints": [{"provider_name": "fixture-provider",
                "zdr": True, "pricing": {"prompt": "0.01", "completion": "0.02"},
                "context_length": 64000, "supported_parameters": ["tools", "response_format"]}]}})
        return MetadataResponse({"data": [{"id": model_id, "name": "Fixture model",
            "context_length": 64000, "pricing": {"prompt": "0.01", "completion": "0.02"},
            "supported_parameters": ["tools", "response_format"],
            "top_provider": {"max_completion_tokens": 4000}}]})
    monkeypatch.setattr(httpx, "get", metadata_get)
    assert client.post("/configuration/model-catalog/refresh", headers=admin).status_code == 200
    providers = client.post(f"/configuration/model-catalog/refresh?model_id={model_id}", headers=admin)
    assert providers.status_code == 200
    cached_catalog = client.get("/configuration/model-catalog", headers=admin).json()
    assert next(row for row in cached_catalog["models"] if row["id"] == model_id)["compatibility"] == "COMPATIBLE"
    active = client.get("/configuration/effective", headers=admin).json()
    compatible_preview = client.post("/configuration/preview", headers=admin, json={
        "expected_version_id": active["configuration_version"],
        "changes": {"models.investigator": model_id},
        "reason": "Verify cached model compatibility"})
    assert compatible_preview.status_code == 200
