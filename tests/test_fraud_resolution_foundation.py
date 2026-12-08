from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, insert, select
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

from fraudguard import config
from fraudguard.audit import (casos, decisiones_analista, ejecuciones, meta as operational_meta)
from fraudguard.resolution_service import (advance_resolution, record_recommendation, start_resolution)
from fraudguard.resolution_store import (ResolutionConflict, ResolutionScopeError, action_counts,
    create_schema, get_recommendation, get_run, list_recommendations, list_runs, persist_recommendation,
    persist_run, schema_available, update_run)
from fraudguard.schemas import ResolutionEvidence, ResolutionRecommendation, ResolutionRun

UTC = timezone.utc
OP_RUN = "a" * 12
RES_RUN = "b" * 32
TRACE = "c" * 32
REC = "d" * 32
EVIDENCE_REF = "EV-C0001-R05"


@pytest.fixture
def engine():
    value = create_engine("sqlite://", future=True, connect_args={"check_same_thread": False},
                          poolclass=StaticPool)
    operational_meta.create_all(value)
    create_schema(value)
    yield value
    value.dispose()


def run(**changes):
    payload = {
        "resolution_run_id": RES_RUN, "operational_run_id": OP_RUN, "owner_ref": "analyst-a",
        "status": "RUNNING", "started_at": datetime(2026, 12, 6, tzinfo=UTC), "finished_at": None,
        "eligible_cases": 2, "processed_cases": 0, "recommendation_count": 0,
        "abstention_count": 0, "error_count": 0, "component_version": "resolution-foundation-v1",
        "policy_version": "resolution-policy-v1", "config_version": "resolution-config-v1",
        "trace_id": TRACE, "performance_metrics": {"elapsed_ms": 0.1}, "shadow_mode": True,
    }
    payload.update(changes)
    return ResolutionRun.model_validate(payload)


def recommendation(**changes):
    payload = {
        "recommendation_id": REC, "resolution_run_id": RES_RUN, "operational_run_id": OP_RUN,
        "case_ref": "CASE-0001", "operational_category": "Requiere Seguimiento Menor",
        "action": "CONTINUE_INVESTIGATION", "rationale": {"text": "La señal requiere contraste humano.",
            "evidence_refs": [EVIDENCE_REF]},
        "facts": [{"text": "Se activó una regla de desviación monetaria.",
                   "evidence_refs": [EVIDENCE_REF]}],
        "inferences": [], "favorable_evidence": [{"evidence_ref": EVIDENCE_REF,
            "source": "operational_rules", "summary": "Regla R05 observada en el caso.",
            "operational_run_id": OP_RUN, "case_ref": "CASE-0001", "observed_at": None,
            "window": None, "metrics": {"rule_count": 1}, "limitations": [],
            "provenance": "synthetic_test_fixture", "component_version": "resolution-foundation-v1"}],
        "contradictory_evidence": [], "residual_risk_signals": [],
        "information_limitations": ["no_historical_profile"],
        "available_sources": ["operational_case", "operational_rules"], "unavailable_sources": [],
        "abstention_reason": None, "component_version": "resolution-foundation-v1",
        "policy_version": "resolution-policy-v1", "created_at": datetime(2026, 12, 6, tzinfo=UTC),
        "trace_id": TRACE, "shadow_mode": True,
    }
    payload.update(changes)
    return ResolutionRecommendation.model_validate(payload)


def insert_operational_run(engine, run_id=OP_RUN):
    with engine.begin() as conn:
        conn.execute(insert(ejecuciones).values(run_id=run_id, archivo="synthetic.csv",
            inicio=datetime(2026, 12, 6, tzinfo=UTC).isoformat(), estado="completado", n_casos=2))
        # Resolution aliases are derived from the persisted operational case ordering.
        # Keep the fixture entirely synthetic and deterministic.
        conn.execute(insert(casos), [
            {"run_id": run_id, "cliente_id": "synthetic-client-0001", "id_alerta": "synthetic-alert-0001",
             "categoria": "Requiere Seguimiento Menor", "prioridad": "Alta", "score_modelo": 0.8,
             "score_reglas": 0.6, "escalado_humano": True, "reglas_activadas": '["R05"]'},
            {"run_id": run_id, "cliente_id": "synthetic-client-0002", "id_alerta": "synthetic-alert-0002",
             "categoria": "Requiere Seguimiento Menor", "prioridad": "Alta", "score_modelo": 0.5,
             "score_reglas": 0.4, "escalado_humano": False, "reglas_activadas": '["R06"]'},
        ])


def evidence(recommendation_value=None, *, case_ref="CASE-0001", run_id=OP_RUN):
    rec = recommendation_value or recommendation(case_ref=case_ref)
    item = next((entry for entry in rec.favorable_evidence + rec.contradictory_evidence
                 if entry.case_ref == case_ref), None)
    if item is None:
        item = ResolutionEvidence(evidence_ref=EVIDENCE_REF, source="operational_rules",
            summary="Synthetic rule evidence.", operational_run_id=run_id, case_ref=case_ref,
            observed_at=None, window=None, metrics={"rule_count": 1}, limitations=[],
            provenance="synthetic_test_fixture", component_version="resolution-foundation-v1")
    return item


def test_resolution_contracts_are_strict_and_shadow_mandatory():
    with pytest.raises(ValidationError):
        run(extra_field="not allowed")
    with pytest.raises(ValidationError):
        run(shadow_mode=False)
    with pytest.raises(ValidationError):
        run(performance_metrics={"elapsed_ms": float("nan")})
    with pytest.raises(ValidationError):
        recommendation(shadow_mode=False)
    with pytest.raises(ValidationError):
        recommendation(facts=[{"text": "unreferenced claim", "evidence_refs": ["EV-UNKNOWN-000"]}])
    with pytest.raises(ValidationError):
        recommendation(action="ABSTAIN")


def test_abstention_is_valid_without_evidence_but_requires_reason():
    abstain = recommendation(action="ABSTAIN", favorable_evidence=[], facts=[],
        rationale=None, information_limitations=["evidence_unavailable"],
        abstention_reason="insufficient_verified_evidence")
    assert abstain.action == "ABSTAIN"
    assert abstain.abstention_reason == "insufficient_verified_evidence"


def test_schema_creation_is_idempotent_and_only_adds_resolution_tables(engine):
    before = set(__import__("sqlalchemy").inspect(engine).get_table_names())
    create_schema(engine)
    create_schema(engine)
    after = set(__import__("sqlalchemy").inspect(engine).get_table_names())
    assert schema_available(engine)
    assert after - before == set()
    assert {"resolution_runs", "resolution_recommendations"} <= after
    assert {"ejecuciones", "casos", "decisiones_analista"} <= after


def test_run_and_recommendation_persistence_is_idempotent_and_append_only(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    insert_operational_run(engine)
    first = run()
    assert start_resolution(engine, first) is True
    assert start_resolution(engine, first) is False
    rec = recommendation()
    catalog = {EVIDENCE_REF: evidence(rec)}
    assert record_recommendation(engine, rec, authorized_evidence=catalog) is True
    assert record_recommendation(engine, rec, authorized_evidence=catalog) is False
    with pytest.raises(ResolutionConflict):
        persist_recommendation(engine, recommendation(recommendation_id="e" * 32), catalog,
                               {"CASE-0001", "CASE-0002"})
    assert get_run(engine, RES_RUN) == first
    assert get_recommendation(engine, RES_RUN, REC) == rec


def test_rejects_unverified_evidence_and_case_scope(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    insert_operational_run(engine)
    start_resolution(engine, run())
    with pytest.raises(ResolutionScopeError, match="authorized for this case and source"):
        persist_recommendation(engine, recommendation(), {}, {"CASE-0001"})
    with pytest.raises(ResolutionScopeError, match="outside the verified operational run"):
        persist_recommendation(engine, recommendation(), {EVIDENCE_REF: evidence()},
                               {"CASE-0002"})
    with pytest.raises(ResolutionScopeError, match="different operational run"):
        persist_recommendation(engine, recommendation(operational_run_id="e" * 12),
                               {EVIDENCE_REF: evidence()}, {"CASE-0001"})


def test_duplicate_case_recommendation_in_same_run_is_rejected(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    insert_operational_run(engine)
    start_resolution(engine, run())
    catalog = {EVIDENCE_REF: evidence()}
    persist_recommendation(engine, recommendation(), catalog, {"CASE-0001"})
    with pytest.raises(ResolutionConflict, match="duplicate recommendation"):
        persist_recommendation(engine, recommendation(recommendation_id="e" * 32), catalog,
                               {"CASE-0001"})


def test_partial_runs_are_preserved_and_counters_must_reconcile(engine):
    insert_operational_run(engine)
    persist_run(engine, run())
    partial = run(status="PARTIAL", processed_cases=1, recommendation_count=1,
        finished_at=datetime(2026, 12, 6, 0, 1, tzinfo=UTC), error_count=0)
    with pytest.raises(ResolutionConflict, match="counters do not match"):
        update_run(engine, partial)
    # A partial batch can record the completed recommendation and then be reconciled.
    persist_recommendation(engine, recommendation(), {EVIDENCE_REF: evidence()},
                           {"CASE-0001"})
    update_run(engine, partial)
    assert get_run(engine, RES_RUN).status == "PARTIAL"
    assert len(list_recommendations(engine, RES_RUN, action=None, limit=10, offset=0)[0]) == 1


def test_operational_classification_score_priority_and_hitl_are_unchanged(engine):
    insert_operational_run(engine)
    with engine.begin() as conn:
        conn.execute(insert(casos).values(run_id=OP_RUN, cliente_id="synthetic-client-0001",
            id_alerta="synthetic-alert", categoria="Requiere Seguimiento Menor", prioridad="Alta",
            score_reglas=0.61, score_modelo=0.72, escalado_humano=True, reglas_activadas="[\"R05\"]"))
        conn.execute(insert(decisiones_analista).values(run_id=OP_RUN, cliente_id="synthetic-client-0001",
            id_alerta="synthetic-alert", categoria_sistema="Requiere Seguimiento Menor",
            decision_analista="Requiere Seguimiento Menor", analista="synthetic-analyst"))
        before_cases = conn.execute(select(casos.c.categoria, casos.c.prioridad, casos.c.score_reglas,
                                           casos.c.score_modelo, casos.c.escalado_humano).where(
                                               casos.c.run_id == OP_RUN)).all()
        before_review = conn.execute(select(decisiones_analista.c.decision_analista,
                                             decisiones_analista.c.comentario).where(
                                                 decisiones_analista.c.run_id == OP_RUN)).all()
    persist_run(engine, run())
    persist_recommendation(engine, recommendation(), {EVIDENCE_REF: evidence()}, {"CASE-0001"})
    with engine.connect() as conn:
        after_cases = conn.execute(select(casos.c.categoria, casos.c.prioridad, casos.c.score_reglas,
                                          casos.c.score_modelo, casos.c.escalado_humano).where(
                                              casos.c.run_id == OP_RUN)).all()
        after_review = conn.execute(select(decisiones_analista.c.decision_analista,
                                            decisiones_analista.c.comentario).where(
                                                decisiones_analista.c.run_id == OP_RUN)).all()
    assert after_cases == before_cases
    assert after_review == before_review


def test_feature_flag_and_shadow_mode_fail_closed(monkeypatch, engine):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", False)
    with pytest.raises(RuntimeError, match="disabled"):
        start_resolution(engine, run())
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    with pytest.raises(ValidationError):
        run(shadow_mode=False)


def test_recommendation_payload_size_is_bounded_before_persistence(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_MAX_RESULT_BYTES", 1024)
    insert_operational_run(engine)
    start_resolution(engine, run())
    large = recommendation(facts=[{"text": "x" * 400, "evidence_refs": [EVIDENCE_REF]} for _ in range(3)])
    with pytest.raises(ValueError, match="payload_limit_exceeded"):
        record_recommendation(engine, large,
            authorized_evidence={EVIDENCE_REF: evidence(large)})


def test_reader_isolation_pagination_summary_and_auth(engine, monkeypatch):
    from fraudguard import api as api_module
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    insert_operational_run(engine)
    insert_operational_run(engine, "f" * 12)
    persist_run(engine, run())
    second = run(resolution_run_id="e" * 32, operational_run_id="f" * 12,
                 owner_ref="analyst-b", trace_id="f" * 32)
    persist_run(engine, second)
    persist_recommendation(engine, recommendation(),
        {EVIDENCE_REF: evidence()}, {"CASE-0001"})
    monkeypatch.setattr(api_module, "_audit", lambda: type("Audit", (), {
        "engine": engine,
        "query": lambda self, statement: [dict(row) for row in engine.connect().execute(statement).mappings().all()],
    })())
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "analyst-a")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ADMIN", "synthetic-admin-token")
    monkeypatch.setenv("FRAUDGUARD_API_ADMIN_ID", "admin-a")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_AIRFLOW", "synthetic-airflow-token")
    client = TestClient(api_module.app)
    base = "/resolution/runs"
    assert client.get(base).status_code == 401
    analyst = {"Authorization": "Bearer synthetic-analyst-token"}
    other = {"Authorization": "Bearer synthetic-admin-token"}
    airflow = {"Authorization": "Bearer synthetic-airflow-token"}
    listed = client.get(base, headers=analyst)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert "owner_ref" not in listed.json()["items"][0]
    assert "trace_id" not in listed.json()["items"][0]
    assert "performance_metrics" not in listed.json()["items"][0]
    assert len(listed.content) < 8192
    assert client.get(f"{base}/{RES_RUN}", headers=analyst).status_code == 200
    assert client.get(f"{base}/{'e' * 32}", headers=analyst).status_code == 404
    assert client.get(f"{base}/{RES_RUN}/recommendations?limit=1", headers=analyst).json()["total"] == 1
    detail = client.get(f"{base}/{RES_RUN}/recommendations/{REC}", headers=analyst)
    assert detail.status_code == 200 and detail.json()["shadow_mode"] is True
    summary = client.get(f"{base}/{RES_RUN}/summary", headers=analyst)
    assert summary.json()["actions"]["CONTINUE_INVESTIGATION"] == 1
    analytics = f"{base}/{RES_RUN}/analytics"
    assert client.get(f"{analytics}/summary", headers=analyst).status_code == 200
    candidate_page = client.get(f"{analytics}/candidates?limit=10", headers=analyst)
    assert candidate_page.status_code == 200
    assert len(candidate_page.content) < 8192
    candidate = candidate_page.json()["items"][0]
    assert candidate["case_ref"] == "CASE-0001" and "model_score" in candidate
    assert "favorable_evidence" not in candidate
    assert client.get(f"{analytics}/blockers", headers=analyst).status_code == 200
    assert client.get(f"{analytics}/distribution", headers=analyst).status_code == 200
    assert client.get(f"{analytics}/generative-impact", headers=analyst).status_code == 200
    assert client.get(f"{analytics}/performance", headers=analyst).status_code == 200
    assert client.get(f"{analytics}/recommendations/CASE-0001", headers=analyst).status_code == 200
    assert client.get(f"{analytics}/compare?group_a=CASE-0001", headers=analyst).status_code == 200
    assert client.get(f"{analytics}/summary", headers=airflow).status_code == 403
    assert client.get(base, headers=airflow).status_code == 403
    assert client.get(base, headers=other).json()["total"] == 2
    resolution_posts = [route.path for route in api_module.app.routes
        if route.path.startswith("/resolution") and "POST" in (route.methods or set())]
    assert resolution_posts == ["/resolution/runs/start"]


def test_rule_catalog_is_authenticated_and_uses_operational_definitions(tmp_path, monkeypatch):
    from fraudguard import api as api_module
    catalog_path = tmp_path / "rules.json"
    catalog_path.write_text('{"reglas":{"R04":{"nombre":"Regla sintética corta","dura":false}}}', encoding="utf-8")
    monkeypatch.setattr(config, "RULES_PATH", catalog_path)
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "analyst-a")
    client = TestClient(api_module.app)
    assert client.get("/resolution/rule-catalog").status_code == 401
    response = client.get("/resolution/rule-catalog", headers={"Authorization": "Bearer synthetic-analyst-token"})
    assert response.status_code == 200
    assert response.json() == {"rules": [{"rule_id": "R04", "name": "Regla sintética corta", "critical": False}]}


def test_workspace_resolution_start_is_explicit_shadow_only_and_async(engine, monkeypatch):
    from fraudguard import api as api_module
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_SHADOW_MODE", True)
    insert_operational_run(engine)
    monkeypatch.setattr(api_module, "_audit", lambda: type("Audit", (), {
        "engine": engine,
        "query": lambda self, statement: [dict(row) for row in engine.connect().execute(statement).mappings().all()],
    })())
    monkeypatch.setattr(api_module, "_resolution_start_background", lambda *args: None)
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "analyst-a")
    headers = {"Authorization": "Bearer synthetic-analyst-token"}
    client = TestClient(api_module.app)
    base = {"operational_run_id": OP_RUN, "policy_profile": "BALANCED",
        "execution_mode": "deterministic", "shadow_mode": True}
    assert client.get("/resolution/capabilities", headers=headers).json()["shadow_mode_required"] is True
    assert client.post("/resolution/runs/start", json={**base, "shadow_mode": False}, headers=headers).status_code == 422
    response = client.post("/resolution/runs/start", json=base, headers=headers)
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "CREATED" and body["shadow_mode"] is True
    assert body["execution_mode"] == "deterministic" and len(body["resolution_run_id"]) == 32


def test_owner_scoped_list_isolation_and_query_filters(engine):
    insert_operational_run(engine)
    persist_run(engine, run())
    persist_run(engine, run(resolution_run_id="e" * 32, owner_ref="analyst-b", trace_id="f" * 32))
    rows, total = list_runs(engine, owner_ref="analyst-a", operational_run_id=OP_RUN,
                            status="RUNNING", limit=1, offset=0)
    assert total == 1 and rows[0].owner_ref == "analyst-a"
    assert action_counts(engine, RES_RUN) == {}
