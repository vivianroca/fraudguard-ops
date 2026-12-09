from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient


def test_unified_priority_delivery_offline_with_real_mcp_and_continuity(monkeypatch, tmp_path):
    """Exercise API -> Investigator -> real MCP stdio -> renderer -> response token."""
    import fraudguard.investigator_service as service
    from fraudguard import config
    from fraudguard.api import app
    from fraudguard.investigator import Investigator, SimulatedPlanner
    from fraudguard.investigator_store import (create_schema, investigations,
        investigator_tool_calls, make_engine)
    from sqlalchemy import select
    from fraudguard.schemas import InvestigatorSynthesisDraft

    run_id = "a1b2c3d4e5f6"
    rows = [
        {"cliente_id": "synthetic-only-a", "categoria": "Follow-up", "prioridad": "High",
         "hallazgos": json.dumps([{"regla_id": "R05", "nombre": "Amount deviation",
                                   "evidencia": "Z=4"}]),
         "score_modelo": .8, "score_reglas": .5, "n_tx": 2, "escalado_humano": True},
        {"cliente_id": "synthetic-only-b", "categoria": "Follow-up", "prioridad": "Normal",
         "hallazgos": "[]", "score_modelo": .2, "score_reglas": .1, "n_tx": 1,
         "escalado_humano": False},
    ]
    monkeypatch.setattr(service, "_ordered_run_cases", lambda *_: (
        {"run_id": run_id, "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}, rows))

    class FakeAudit:
        engine = None

        def query(self, *_args):
            return []

    monkeypatch.setattr(service, "AuditLog", FakeAudit)
    first_turn_planner = SimulatedPlanner([
        [{"id": "priority", "name": "get_execution_priority_candidates",
          "arguments": {"limit": 2, "intent": "RECOMMENDATION"}}],
        [{"id": "details", "name": "get_execution_case_details",
          "arguments": {"case_refs": ["CASE-0001"], "intent": "ANALYSIS"}}],
        [{"id": "final", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": "RECOMMENDATION", "topics": ["PRIORITIZATION"],
            "evidence_refs": ["RUN-EV-PRIORITY-0002"], "limitation_codes": []}}],
    ])

    class SimulatedPlannerWithSynthesis(SimulatedPlanner):
        async def synthesize(self, *, question, intent, topics, evidence, conversation):
            assert "CASE-0001" not in question  # aliases come from authorized MCP output only
            assert evidence
            refs = [item["evidence_ref"] for item in evidence]
            return InvestigatorSynthesisDraft(claims=[{
                "kind": "RECOMMENDATION", "topics": ["PRIORITIZATION"],
                "evidence_refs": refs,
                "text": "Prioriza la revisión de los candidatos enumerados por la prioridad y el score persistidos."}],
                limitations=[])

    first_turn_planner = SimulatedPlannerWithSynthesis(first_turn_planner.plans)
    followup_planner = SimulatedPlannerWithSynthesis([
        [{"id": "priority-followup", "name": "get_selected_case_summaries",
          "arguments": {"case_refs": ["CASE-0001", "CASE-0002"], "intent": "ANALYSIS"}}],
        [{"id": "final-followup", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": "ANALYSIS", "topics": ["PRIORITIZATION"],
            "evidence_refs": ["CMP-EV-CASE-0001", "CMP-EV-CASE-0002"], "limitation_codes": []}}],
    ])
    investigator_planners = iter((first_turn_planner, followup_planner))

    def make_investigator(*, planner: object, audit: object):
        return Investigator(planner=next(investigator_planners), audit=audit)

    monkeypatch.setattr(service, "Investigator", make_investigator)
    db_url = os.getenv("FRAUDGUARD_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'f16c5d-fix3.sqlite'}"
    engine = make_engine(db_url)
    create_schema(engine)
    engine.dispose()
    monkeypatch.setattr(config, "INVESTIGATOR_ENABLED", True)
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-only-key")
    monkeypatch.setattr(config, "DB_URL", db_url)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 6)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 6)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 4)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 6)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_COST_USD", 0.25)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_COST_PER_RUN_USD", 0.25)
    monkeypatch.setattr(config, "INVESTIGATOR_SESSION_BUDGET_USD", 1.0)
    monkeypatch.setattr(config, "INVESTIGATOR_SESSION_ID", "f16c5d-fix3-offline")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")

    request = {"run_id": run_id, "all_cases": True,
        "question": "¿Qué casos debería priorizar como analista y qué evidencia respalda esa recomendación?"}
    with TestClient(app) as client:
        first = client.post("/investigations/unified", json=request,
            headers={"Authorization": "Bearer synthetic-analyst-token"})
        assert first.status_code == 200, first.text
        payload = first.json()
        assert payload["status"] == "ANSWERED", {key: payload.get(key) for key in (
            "status", "response_mode", "intent", "findings", "limitations", "tools_used", "response")}
        assert payload["response_mode"] in {"GENERATED_VERIFIED", "DETERMINISTIC_VERIFIED"}
        assert payload["findings"][0]["evidence_ref"] == "RUN-EV-PRIORITY-0002"
        assert payload["continuity_token"]
        assert payload["conversation_id"]
        capture_dir = os.getenv("F16C5D_FIX3_CAPTURE_DIR")
        if capture_dir:
            Path(capture_dir).mkdir(parents=True, exist_ok=True)
            Path(capture_dir, "backend_response.json").write_text(
                json.dumps(payload, ensure_ascii=False), encoding="utf-8")

        followup = {**request, "question": "¿Por qué esos casos?",
            "conversation_id": payload["conversation_id"],
            "continuity_token": payload["continuity_token"],
            "conversation": [{"role": "user", "content": request["question"], "evidence_refs": []},
                {"role": "assistant", "content": payload["response"],
                 "evidence_refs": [item["evidence_ref"] for item in payload["findings"]]}]}
        second = client.post("/investigations/unified", json=followup,
            headers={"Authorization": "Bearer synthetic-analyst-token"})
        assert second.status_code == 200, second.text
        followup_payload = second.json()
        assert followup_payload["continuity_token"]
        assert followup_payload["status"] == "ANSWERED"
        assert {item["evidence_ref"] for item in followup_payload["findings"]} == {
            "CMP-EV-CASE-0001", "CMP-EV-CASE-0002"}
        if capture_dir:
            Path(capture_dir, "followup_response.json").write_text(
                json.dumps(second.json(), ensure_ascii=False), encoding="utf-8")
        check_engine = make_engine(db_url)
        with check_engine.connect() as connection:
            saved = connection.execute(select(investigations.c.result_status,
                investigations.c.response_mode).order_by(investigations.c.started_at)).all()
            tools_saved = connection.execute(select(investigator_tool_calls.c.requested_tool,
                investigator_tool_calls.c.status, investigator_tool_calls.c.reason,
                investigator_tool_calls.c.evidence_refs_json).order_by(
                    investigator_tool_calls.c.id)).all()
        check_engine.dispose()
        assert len(saved) == 2 and all(status == "ANSWERED" and mode in {
            "GENERATED_VERIFIED", "DETERMINISTIC_VERIFIED"} for status, mode in saved)
        assert any(row[0] == "get_selected_case_summaries" and row[1] == "AVAILABLE"
                   and json.loads(row[3]) == ["CMP-EV-CASE-0001", "CMP-EV-CASE-0002"]
                   for row in tools_saved)


def test_internal_errors_auth_and_request_validation_are_distinguished(monkeypatch, tmp_path):
    import fraudguard.investigator_service as service
    from fraudguard import config
    from fraudguard.api import app

    async def internal_error(*_args, **_kwargs):
        raise ValueError("internal_renderer_contract_failure")

    monkeypatch.setattr(config, "INVESTIGATOR_ENABLED", True)
    monkeypatch.setattr(config, "DB_URL", f"sqlite:///{tmp_path / 'api-startup.sqlite'}")
    monkeypatch.setattr(service, "investigate_case", internal_error)
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "synthetic-analyst-token")
    with TestClient(app) as client:
        headers = {"Authorization": "Bearer synthetic-analyst-token"}
        response = client.post("/investigations/unified", json={
            "run_id": "a1b2c3d4e5f6", "all_cases": True, "question": "Analiza este corte."},
            headers=headers)
        assert response.status_code == 500
        assert "internal_renderer_contract_failure" not in response.text

        async def denied(*_args, **_kwargs):
            raise PermissionError("synthetic-role-denied")
        monkeypatch.setattr(service, "investigate_case", denied)
        response = client.post("/investigations/unified", json={
            "run_id": "a1b2c3d4e5f6", "all_cases": True, "question": "Analiza este corte."},
            headers=headers)
        assert response.status_code == 403

        response = client.post("/investigations/unified", json={
            "run_id": "invalid", "all_cases": True, "question": "Analiza este corte."},
            headers=headers)
        assert response.status_code == 422
