from __future__ import annotations

import pytest
from pydantic import ValidationError


def test_investigation_request_accepts_operational_run_and_public_case_alias():
    from fraudguard.schemas import InvestigationRequest
    req = InvestigationRequest(run_id="a1b2c3d4e5f6", case_ref="CASE-0007", question="Review evidence")
    assert req.run_id == "a1b2c3d4e5f6"
    with pytest.raises(ValidationError):
        InvestigationRequest(run_id="not-a-run-id", case_ref="CASE-0007", question="Review evidence")
    with pytest.raises(ValidationError):
        InvestigationRequest(run_id="a1b2c3d4e5f6", case_ref="case-0007", question="Review evidence")


def test_run_case_alias_resolution_is_execution_scoped(monkeypatch):
    import fraudguard.investigator_service as service
    from fraudguard import config

    run = {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": None}
    cases = [{"id": 101, "cliente_id": "internal-customer-a", "categoria": config.CAT_SEGUIMIENTO,
              "prioridad": "Media", "hallazgos": "[]", "n_tx": 2, "monto_total": 12.0}]
    monkeypatch.setattr(service, "_ordered_run_cases", lambda _audit, _run: (run, cases) if _run == run["run_id"] else (_ for _ in ()).throw(service.InvestigatorScopeNotFound("not_found")))
    monkeypatch.setattr(service, "_event_lineages", lambda *_args: [])
    monkeypatch.setattr(config, "DNA_ENABLED", False)
    monkeypatch.setattr(config, "NETWORK_ENABLED", False)
    class FakeAudit:
        engine = None
    context, alias, catalog = service.build_case_context(FakeAudit(), run["run_id"], "CASE-0001")
    assert alias == "CASE-0001"
    assert context["case_alias"] == "CASE-0001"
    assert "internal-customer-a" not in repr(context)
    assert "CASE-EV-0000" in catalog
    with pytest.raises(service.InvestigatorScopeNotFound):
        service.build_case_context(FakeAudit(), "b2c3d4e5f6a1", "CASE-0001")
    with pytest.raises(service.InvestigatorScopeNotFound):
        service.build_case_context(FakeAudit(), run["run_id"], "CASE-0002")


def test_renderer_uses_deterministic_recovery_only_for_relevant_verified_tool():
    from fraudguard.investigator_service import render_investigation_result
    context = {"tools": {}}
    catalog = {"CASE-EV-0001": {"source": "case", "summary": "Recorded rule evidence",
                                 "rule": "R04"}}
    consulted = [{"tool": "get_case_evidence", "result": {
        "status": "AVAILABLE", "evidence_refs": ["CASE-EV-0001"]}}]
    model_abstained = {"status": "INSUFFICIENT", "intent": "ANALYSIS", "topics": ["CASE_EVIDENCE"],
                       "findings": [], "limitations": ["insufficient_verified_evidence"],
                       "consulted_tools": consulted}
    status, _answer, findings = render_investigation_result(
        model_abstained, context, catalog, question="¿Qué evidencia del caso existe?"
    )
    assert status == "ANSWERED"
    assert findings[0]["evidence_ref"] == "CASE-EV-0001"
    assert findings[0]["source"] == "case"

    risk_question = {**model_abstained, "topics": ["RISK_PROBABILITY"]}
    assert render_investigation_result(risk_question, context, catalog,
        question="¿Qué probabilidad de fraude tiene?" )[0] == "INSUFFICIENT"
    invented = {**model_abstained, "limitations": ["invalid_or_unverified_final_response"]}
    assert render_investigation_result(invented, context, catalog,
        question="¿Qué evidencia del caso existe?")[0] == "INSUFFICIENT"
    scope = {**model_abstained, "limitations": ["tool_scope_violation"]}
    assert render_investigation_result(scope, context, catalog,
        question="¿Qué evidencia del caso existe?")[0] == "INSUFFICIENT"


def test_persistent_demo_session_budget_reserves_and_never_resets(tmp_path):
    from fraudguard.investigator_store import InvestigatorAuditStore, create_schema, make_engine
    from sqlalchemy import select
    from fraudguard.investigator_store import investigator_budget_sessions
    engine = make_engine(f"sqlite:///{tmp_path / 'f16c-budget.sqlite'}")
    create_schema(engine)
    create_schema(engine)
    store = InvestigatorAuditStore(engine)
    state = store.reserve_session_budget("demo", 0.03, "a" * 32, 0.02)
    assert state["session_remaining_usd"] == pytest.approx(0.01)
    settled = store.settle_session_budget("a" * 32, 0.001, 1)
    assert settled["session_spent_usd"] == pytest.approx(0.001)
    state2 = store.reserve_session_budget("demo", 0.03, "b" * 32, 0.02)
    assert state2["session_remaining_usd"] == pytest.approx(0.009)
    with pytest.raises(ValueError, match="session_budget_exhausted"):
        store.reserve_session_budget("demo", 0.03, "c" * 32, 0.01)
    store.settle_session_budget("b" * 32, None, 0)
    with engine.connect() as conn:
        row = conn.execute(select(investigator_budget_sessions)).mappings().one()
    assert row["spent_usd"] == pytest.approx(0.001)
    assert row["reserved_usd"] == pytest.approx(0.0)
    engine.dispose()


def test_budget_upsert_compiles_named_parameters_for_postgresql():
    from sqlalchemy import text
    from sqlalchemy.dialects import postgresql
    statement = text("INSERT INTO investigator_budget_sessions "
        "(session_id,budget_usd,spent_usd,reserved_usd,created_at,updated_at) "
        "VALUES (:sid,:budget,0,0,:now,:now) ON CONFLICT (session_id) DO NOTHING")
    compiled = statement.compile(dialect=postgresql.dialect())
    assert "%(sid)s" in compiled.string
    assert "%(budget)s" in compiled.string
    assert "%(now)s" in compiled.string


def test_case_availability_reports_lineage_reasons_without_credential_values(monkeypatch):
    import fraudguard.investigator_service as service
    from fraudguard import config
    from fraudguard.auth import Principal
    availability = {"status": "AVAILABLE", "case_evidence": "AVAILABLE",
        "fraud_dna": "SOURCE_UNAVAILABLE", "fraud_network": "SOURCE_UNAVAILABLE",
        "fraud_memory": "AVAILABLE", "evidence_refs": []}
    context = {"tools": {"get_data_availability": availability}, "availability_reasons": {
        "case_evidence": None, "fraud_dna": "no_compatible_historical_profile",
        "fraud_network": "no_compatible_temporal_snapshot", "fraud_memory": None}}
    monkeypatch.setattr(service, "build_case_context", lambda *_: (context, "CASE-0001", {}))
    monkeypatch.setattr(config, "INVESTIGATOR_ENABLED", True)
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "")
    response = service.case_availability("a1b2c3d4e5f6", "CASE-0001",
        Principal(subject="synthetic-analyst", role="analista"), audit=object())
    assert response["investigator_status"] == "PROVIDER_UNCONFIGURED"
    assert response["source_reasons"]["fraud_dna"] == "no_compatible_historical_profile"
    assert response["source_reasons"]["fraud_network"] == "no_compatible_temporal_snapshot"
    assert "OPENROUTER_API_KEY" not in repr(response)
