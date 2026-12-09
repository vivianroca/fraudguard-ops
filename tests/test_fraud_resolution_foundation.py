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
from fraudguard.human_review_store import create_schema as create_human_review_schema
from fraudguard.schemas import (ResolutionEvidence, ResolutionHumanReviewItem,
    ResolutionRecommendation, ResolutionRun)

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
    create_human_review_schema(value)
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


def test_resolution_run_schema_resolves_configuration_snapshot_any():
    from fraudguard.schemas import GraphSnapshot, SintetizadorInput

    value = run(configuration_snapshot={"source": "synthetic-fixture"},
                 performance_metrics={"elapsed_ms": 1.25, "requested_model": "synthetic-model",
                                     "requested_provider": "openrouter"})

    assert value.configuration_snapshot == {"source": "synthetic-fixture"}
    assert value.performance_metrics["requested_provider"] == "openrouter"
    assert "configuration_snapshot" in ResolutionRun.model_json_schema()["properties"]
    assert GraphSnapshot.__pydantic_complete__
    assert SintetizadorInput.__pydantic_complete__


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


def test_human_review_comments_are_optional_for_each_decision():
    assert ResolutionHumanReviewItem(case_ref="CASE-0001", decision="ACCEPT").reason is None
    assert ResolutionHumanReviewItem(case_ref="CASE-0002", decision="MODIFY",
        modified_action="ABSTAIN").reason is None
    assert ResolutionHumanReviewItem(case_ref="CASE-0003", decision="REJECT").reason is None
    assert ResolutionHumanReviewItem(case_ref="CASE-0004", decision="ACCEPT",
        reason="Reviewed with existing evidence").reason == "Reviewed with existing evidence"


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
    assert resolution_posts == ["/resolution/runs/start", "/resolution/runs/{resolution_run_id}/reviews"]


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


def test_human_review_api_is_scoped_atomic_and_shadow_only(engine, monkeypatch):
    from fraudguard import api as api_module
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    insert_operational_run(engine)
    persist_run(engine, run())
    rec = recommendation()
    persist_recommendation(engine, rec, {EVIDENCE_REF: evidence(rec)}, {"CASE-0001"})
    update_run(engine, run(status="COMPLETED", finished_at=datetime(2026, 12, 6, 0, 1, tzinfo=UTC),
                            processed_cases=2, recommendation_count=1))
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
    path = f"/resolution/runs/{RES_RUN}/reviews"
    assert client.post(path, json={}).status_code == 401
    airflow = client.post(path, headers={"Authorization": "Bearer synthetic-airflow-token"}, json={})
    assert airflow.status_code == 403
    assert client.get(f"{path}/summary").status_code == 401
    assert client.get(f"{path}/summary", headers={"Authorization": "Bearer synthetic-airflow-token"}).status_code == 403
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-other-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "analyst-b")
    other_analyst = {"Authorization": "Bearer synthetic-other-analyst-token"}
    assert client.get(path, headers=other_analyst).status_code == 404
    assert client.post(path, headers=other_analyst, json={
        "request_id": "4" * 8 + "-" + "4" * 4 + "-" + "4" * 4 + "-" + "4" * 4 + "-" + "4" * 12,
        "items": [{"case_ref": "CASE-0001", "decision": "ACCEPT"}],
    }).status_code == 404
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "analyst-a")
    initial_summary = client.get(f"{path}/summary", headers={"Authorization": "Bearer synthetic-analyst-token"})
    assert initial_summary.status_code == 200
    assert initial_summary.json() == {"resolution_run_id": RES_RUN, "total_recommendations": 1,
        "reviewed": 0, "pending": 1, "accepted": 0, "modified": 0, "rejected": 0,
        "coverage_percent": 0.0}
    candidates_path = f"/resolution/runs/{RES_RUN}/analytics/candidates"
    pending = client.get(f"{candidates_path}?human_review_status=PENDING_REVIEW",
        headers={"Authorization": "Bearer synthetic-analyst-token"})
    assert pending.status_code == 200 and pending.json()["items"][0]["human_review_status"] == "PENDING_REVIEW"
    preview = client.get(f"{path}/preview?case_refs=CASE-0001",
        headers={"Authorization": "Bearer synthetic-analyst-token"})
    assert preview.status_code == 200 and preview.json()["items"][0]["favorable_evidence"][0]["evidence_ref"] == EVIDENCE_REF
    compact_preview = client.get(f"{path}/preview?case_refs=CASE-0001&compact=true",
        headers={"Authorization": "Bearer synthetic-analyst-token"})
    assert compact_preview.status_code == 200
    assert compact_preview.json()["items"][0]["eligible"] is True
    assert "favorable_evidence" not in compact_preview.json()["items"][0]
    assert client.get(f"{path}/preview?case_refs=CASE-0002",
        headers={"Authorization": "Bearer synthetic-analyst-token"}).status_code == 403
    allowed = client.post(path, headers={"Authorization": "Bearer synthetic-analyst-token"}, json={
        "request_id": "1" * 8 + "-" + "1" * 4 + "-" + "1" * 4 + "-" + "1" * 4 + "-" + "1" * 12,
        "items": [{"case_ref": "CASE-0001", "decision": "ACCEPT"}]})
    assert allowed.status_code == 201
    assert allowed.json()["operational_mutation"] is False
    assert allowed.json()["items"][0]["actor"] == "analyst-a"
    retry = client.post(path, headers={"Authorization": "Bearer synthetic-analyst-token"}, json={
        "request_id": "1" * 8 + "-" + "1" * 4 + "-" + "1" * 4 + "-" + "1" * 4 + "-" + "1" * 12,
        "items": [{"case_ref": "CASE-0001", "decision": "ACCEPT"}]})
    assert retry.status_code == 201 and retry.json()["reviewed"] == 1
    conflict = client.post(path, headers={"Authorization": "Bearer synthetic-analyst-token"}, json={
        "request_id": "3" * 8 + "-" + "3" * 4 + "-" + "3" * 4 + "-" + "3" * 4 + "-" + "3" * 12,
        "items": [{"case_ref": "CASE-0001", "decision": "ACCEPT"}]})
    assert conflict.status_code == 409
    accepted_summary = client.get(f"{path}/summary", headers={"Authorization": "Bearer synthetic-analyst-token"}).json()
    assert accepted_summary["accepted"] == 1 and accepted_summary["pending"] == 0
    assert accepted_summary["coverage_percent"] == 100.0
    accepted_candidate = client.get(f"{candidates_path}?human_review_status=ACCEPTED",
        headers={"Authorization": "Bearer synthetic-analyst-token"}).json()
    assert accepted_candidate["total"] == 1 and accepted_candidate["items"][0]["human_review"]["actor"] == "analyst-a"
    assert client.get(f"{candidates_path}?human_review_status=PENDING_REVIEW",
        headers={"Authorization": "Bearer synthetic-analyst-token"}).json()["total"] == 0
    history = client.get(path, headers={"Authorization": "Bearer synthetic-analyst-token"}).json()
    assert history["items"][0]["human_review_status"] == "ACCEPTED"
    with engine.connect() as conn:
        assert conn.execute(select(decisiones_analista.c.run_id).where(
            decisiones_analista.c.run_id == OP_RUN)).first() is None
        operational_categories = conn.execute(select(casos.c.categoria).where(casos.c.run_id == OP_RUN)).scalars().all()
        assert operational_categories and all(value == "Requiere Seguimiento Menor" for value in operational_categories)
    assert client.get(path, headers={"Authorization": "Bearer synthetic-analyst-token"}).json()["total"] == 1


def test_human_review_invalid_selection_is_rejected_without_partial_write(engine, monkeypatch):
    from fraudguard import api as api_module
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    insert_operational_run(engine)
    persist_run(engine, run())
    rec = recommendation()
    persist_recommendation(engine, rec, {EVIDENCE_REF: evidence(rec)}, {"CASE-0001"})
    update_run(engine, run(status="COMPLETED", finished_at=datetime(2026, 12, 6, 0, 1, tzinfo=UTC),
                            processed_cases=2, recommendation_count=1))
    monkeypatch.setattr(api_module, "_audit", lambda: type("Audit", (), {
        "engine": engine,
        "query": lambda self, statement: [dict(row) for row in engine.connect().execute(statement).mappings().all()],
    })())
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "analyst-a")
    client = TestClient(api_module.app)
    response = client.post(f"/resolution/runs/{RES_RUN}/reviews",
        headers={"Authorization": "Bearer synthetic-analyst-token"}, json={
            "request_id": "2" * 8 + "-" + "2" * 4 + "-" + "2" * 4 + "-" + "2" * 4 + "-" + "2" * 12,
            "items": [{"case_ref": "CASE-0001", "decision": "ACCEPT"},
                      {"case_ref": "CASE-0002", "decision": "ACCEPT"}]})
    assert response.status_code == 422
    from fraudguard.human_review_store import resolution_human_reviews
    with engine.connect() as conn:
        assert conn.execute(select(resolution_human_reviews.c.review_id)).first() is None
        assert conn.execute(select(decisiones_analista.c.run_id).where(
            decisiones_analista.c.run_id == OP_RUN)).first() is None


def test_human_review_modify_and_reject_record_explicit_decisions_without_operational_writes(engine, monkeypatch):
    from fraudguard import api as api_module
    from fraudguard.human_review_store import resolution_human_reviews
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    insert_operational_run(engine)
    with engine.begin() as conn:
        conn.execute(insert(casos), [
            {"run_id": OP_RUN, "cliente_id": "synthetic-client-0003", "id_alerta": "synthetic-alert-0003",
             "categoria": "Requiere Seguimiento Menor", "prioridad": "Media", "score_modelo": 0.4,
             "score_reglas": 0.2, "escalado_humano": False, "reglas_activadas": '[]'},
            {"run_id": OP_RUN, "cliente_id": "synthetic-client-0004", "id_alerta": "synthetic-alert-0004",
             "categoria": "Requiere Seguimiento Menor", "prioridad": "Baja", "score_modelo": 0.3,
             "score_reglas": 0.1, "escalado_humano": False, "reglas_activadas": '[]'},
        ])
    persist_run(engine, run())
    rec1 = recommendation()
    rec2 = recommendation(case_ref="CASE-0002", recommendation_id="e" * 32,
                          action="PRIORITY_ESCALATION")
    rec3 = recommendation(case_ref="CASE-0003", recommendation_id="f" * 32,
                          action="CLOSURE_CANDIDATE")
    rec4 = recommendation(case_ref="CASE-0004", recommendation_id="1" * 32,
                          action="ABSTAIN", abstention_reason="insufficient_evidence",
                          rationale=None, facts=[], inferences=[], residual_risk_signals=[])
    update_run(engine, run(eligible_cases=4))
    for rec in (rec1, rec2, rec3, rec4):
        case_evidence = evidence(rec, case_ref=rec.case_ref)
        rec = rec.model_copy(update={"favorable_evidence": [case_evidence]})
        persist_recommendation(engine, rec, {EVIDENCE_REF: case_evidence}, {rec.case_ref})
    update_run(engine, run(status="COMPLETED", finished_at=datetime(2026, 12, 6, 0, 1, tzinfo=UTC),
                            processed_cases=4, eligible_cases=4, recommendation_count=4,
                            abstention_count=1))
    monkeypatch.setattr(api_module, "_audit", lambda: type("Audit", (), {
        "engine": engine,
        "query": lambda self, statement: [dict(row) for row in engine.connect().execute(statement).mappings().all()],
    })())
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "analyst-a")
    client = TestClient(api_module.app)
    headers = {"Authorization": "Bearer synthetic-analyst-token"}
    path = f"/resolution/runs/{RES_RUN}/reviews"
    accepted_batch = client.post(path, headers=headers, json={
        "request_id": "4" * 8 + "-" + "4" * 4 + "-" + "4" * 4 + "-" + "4" * 4 + "-" + "4" * 12,
        "items": [{"case_ref": "CASE-0001", "decision": "ACCEPT", "reason": "Reviewed with evidence."},
                  {"case_ref": "CASE-0002", "decision": "ACCEPT"}]})
    assert accepted_batch.status_code == 201 and accepted_batch.json()["reviewed"] == 2
    modified = client.post(path, headers=headers, json={
        "request_id": "5" * 8 + "-" + "5" * 4 + "-" + "5" * 4 + "-" + "5" * 4 + "-" + "5" * 12,
        "items": [{"case_ref": "CASE-0003", "decision": "MODIFY",
                   "modified_action": "ABSTAIN", "reason": "No se debe cerrar con evidencia limitada."}]})
    assert modified.status_code == 201
    duplicate = client.post(path, headers=headers, json={
        "request_id": "6" * 8 + "-" + "6" * 4 + "-" + "6" * 4 + "-" + "6" * 4 + "-" + "6" * 12,
        "items": [{"case_ref": "CASE-0002", "decision": "REJECT", "reason": "La propuesta requiere más evidencia."}]})
    assert duplicate.status_code == 409
    rejected = client.post(path, headers=headers, json={
        "request_id": "7" * 8 + "-" + "7" * 4 + "-" + "7" * 4 + "-" + "7" * 4 + "-" + "7" * 12,
        "items": [{"case_ref": "CASE-0004", "decision": "REJECT"}]})
    assert rejected.status_code == 201
    assert client.get(f"{path}/summary", headers=headers).json() == {
        "resolution_run_id": RES_RUN, "total_recommendations": 4, "reviewed": 4, "pending": 0,
        "accepted": 2, "modified": 1, "rejected": 1, "coverage_percent": 100.0}
    # Duplicate review of CASE-0002 is rejected; its first ACCEPT remains append-only.
    with engine.connect() as conn:
        rows = conn.execute(select(resolution_human_reviews)).mappings().all()
        assert len(rows) == 4
        changed = next(row for row in rows if row["case_ref"] == "CASE-0003")
        assert changed["decision"] == "MODIFY" and changed["modified_action"] == "ABSTAIN"
        assert changed["reason"] == "No se debe cerrar con evidencia limitada."
        assert changed["actor"] == "analyst-a"
        assert next(row for row in rows if row["case_ref"] == "CASE-0001")["reason"] == "Reviewed with evidence."
        assert next(row for row in rows if row["case_ref"] == "CASE-0004")["decision"] == "REJECT"
        assert next(row for row in rows if row["case_ref"] == "CASE-0004")["reason"] is None
        assert conn.execute(select(decisiones_analista.c.run_id).where(
            decisiones_analista.c.run_id == OP_RUN)).first() is None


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
