from __future__ import annotations

import json

from fastapi.testclient import TestClient


RUN_ID = "a1b2c3d4e5f6"
ANALYST_TOKEN = "synthetic-continuity-analyst"
ADMIN_TOKEN = "synthetic-continuity-admin"


def synthetic_rows():
    # Small, fully synthetic population keeps every MCP result below the tool's
    # atomic 6 KiB evidence limit; this test exercises continuity, not analytics.
    return [{"cliente_id": f"synthetic-{i:04d}", "categoria": "Synthetic-A" if i % 2 else "Synthetic-B",
        "prioridad": "High" if i <= 11 else "Medium" if i <= 19 else "Low",
        "hallazgos": "[]",
        "score_modelo": round((28-i)/27, 6), "score_reglas": round((i-1)/26, 6),
        "n_tx": 1 + i % 4, "escalado_humano": i <= 13} for i in range(1, 13)]


class ContinuityPlanner:
    def __init__(self, tool_name: str | None, arguments: dict | None, topics: list[str], *,
                 intent: str = "ANALYSIS", partial: bool = False, reuse_history: bool = False):
        self.tool_name = tool_name
        self.arguments = arguments or {}
        self.topics = topics
        self.intent = intent
        self.partial = partial
        self.reuse_history = reuse_history
        self.conversation = []
        self.step = 0

    def bind_query(self, budget, audit, run_id, *, authorized_subject=None, conversation=None):
        self.conversation = [item.model_dump() if hasattr(item, "model_dump") else dict(item)
                             for item in (conversation or [])]

    async def plan(self, question, tools, history):
        if self.tool_name is None:
            return [{"id": "final-greeting", "name": "__final__", "arguments": {
                "status": "ANSWERED", "intent": "CONVERSATIONAL", "topics": ["CONVERSATION"],
                "evidence_refs": [], "limitation_codes": []}}]
        if self.step == 0:
            assert self.tool_name in {tool["name"] for tool in tools}
            self.step = 1
            return [{"id": f"tool-{self.tool_name}", "name": self.tool_name,
                "arguments": {**self.arguments, "intent": self.intent}}]
        result = next(item["result"] for item in reversed(history)
                      if item.get("_protocol") == "tool" and item.get("tool") == self.tool_name)
        current_refs = list(result.get("evidence_refs", []))
        if not current_refs:
            return [{"id": f"final-{self.tool_name}", "name": "__final__", "arguments": {
                "status": "INSUFFICIENT", "intent": self.intent, "topics": self.topics,
                "evidence_refs": [], "limitation_codes": ["insufficient_verified_evidence"]}}]
        refs = list(current_refs)
        if self.reuse_history:
            refs.extend(ref for item in reversed(self.conversation) if item.get("role") == "assistant"
                        for ref in item.get("evidence_refs", []) if ref not in refs)
            assert len(refs) > len(current_refs)
        return [{"id": f"final-{self.tool_name}", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": self.intent, "topics": self.topics,
            "evidence_refs": refs[:4], "limitation_codes": []}}]

    async def synthesize(self, *, question, intent, topics, evidence, conversation):
        from fraudguard.schemas import InvestigatorSynthesisDraft
        if self.partial:
            topic = self.topics[0]
        else:
            topic = self.topics[0]
        refs = [item["evidence_ref"] for item in evidence]
        return InvestigatorSynthesisDraft(claims=[{"kind": "FACT", "topics": [topic],
            "evidence_refs": refs, "text": "El resultado analítico consultado corresponde al alcance autorizado."}],
            limitations=["evidence_missing"] if self.partial else [])


def _setup(monkeypatch, tmp_path):
    import fraudguard.investigator_service as service
    from fraudguard import config
    from fraudguard.investigator import Investigator
    from fraudguard.investigator_store import create_schema, make_engine

    rows = synthetic_rows()
    monkeypatch.setattr(service, "_ordered_run_cases", lambda _audit, run_id: (
        {"run_id": run_id, "estado": "completado", "inicio": "2026-12-01T00:00:00Z"}, rows))

    class FakeAudit:
        engine = None
        def query(self, *_args): return []

    monkeypatch.setattr(service, "AuditLog", FakeAudit)
    db_url = f"sqlite:///{tmp_path / 'continuity.sqlite'}"
    engine = make_engine(db_url); create_schema(engine); engine.dispose()
    monkeypatch.setattr(config, "INVESTIGATOR_ENABLED", True)
    monkeypatch.setattr(config, "OPENROUTER_API_KEY", "synthetic-only-test-key")
    monkeypatch.setattr(config, "DB_URL", db_url)
    monkeypatch.setattr(config, "HASH_SALT", "synthetic-continuity-signing-salt")
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_LOGICAL_CALLS", 3)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_HTTP_REQUESTS", 3)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_TOOL_CALLS", 2)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_ITERATIONS", 3)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_OUTPUT_TOKENS", 2000)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_INPUT_BYTES_UTF8", 20_000)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_COST_USD", 0.02)
    monkeypatch.setattr(config, "INVESTIGATOR_MAX_COST_PER_RUN_USD", 0.02)
    monkeypatch.setattr(config, "INVESTIGATOR_SESSION_BUDGET_USD", 0.50)
    monkeypatch.setattr(config, "INVESTIGATOR_SESSION_ID", "f16c5e2-continuity-test")
    monkeypatch.setattr(config, "OPENROUTER_MAX_PROMPT_PRICE", 0.15)
    monkeypatch.setattr(config, "OPENROUTER_MAX_COMPLETION_PRICE", 0.60)
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", ANALYST_TOKEN)
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ADMIN", ADMIN_TOKEN)
    monkeypatch.setenv("FRAUDGUARD_API_ANALISTA_ID", "analista-sintetico")
    monkeypatch.setenv("FRAUDGUARD_API_ADMIN_ID", "admin-sintetico")
    return service, config, Investigator, db_url


def _send(client, question, history, latest, *, run_id=RUN_ID, token=ANALYST_TOKEN,
          continuity=True, all_cases=True, excluded=None):
    body = {"run_id": run_id, "all_cases": all_cases, "exclude_case_refs": excluded or [],
            "question": question}
    if continuity and latest:
        body.update(conversation_id=latest["conversation_id"],
            continuity_token=latest["continuity_token"], conversation=history[-10:])
    return client.post("/investigations/unified", json=body,
        headers={"Authorization": f"Bearer {token}"})


def test_api_mcp_continuity_six_turns_and_five_analytical_reference_families(monkeypatch, tmp_path):
    import fraudguard.investigator_service as service
    from fraudguard.api import app
    from fraudguard.investigator import Investigator
    from fraudguard.investigator_store import InvestigatorAuditStore, make_engine

    _service, _config, _investigator, db_url = _setup(monkeypatch, tmp_path)
    specs = [
        ("hola", None, {}, ["CONVERSATION"], "CONVERSATIONAL", False, False),
        ("revisa patrones y carga de revisión", "get_common_rule_patterns",
            {"group": {}, "top_k": 15}, ["RULE_FREQUENCY", "HITL_LOAD"], "ANALYSIS", True, False),
        ("quiero priorizar la sugerencia", "get_risk_group_profile",
            {"group": {"priority": ["High"]}}, ["RISK_GROUP_PROFILE"], "ANALYSIS", False, True),
        ("compara los grupos", "compare_risk_groups",
            # Omit the optional group_b field: null is not a valid value in the
            # generated MCP JSON Schema for this SDK version.
            {"group_a": {"priority": ["High"]}, "complement": True},
            ["RISK_GROUP_COMPARISON"], "ANALYSIS", False, False),
        ("qué reglas aparecen juntas", "get_rule_cooccurrence",
            {"group": {}, "min_cases": 1, "max_pairs": 10}, ["RULE_COOCCURRENCE"], "ANALYSIS", False, False),
        ("cómo se distribuyen los scores", "get_score_distribution",
            {"metric": "model_score", "group": {}}, ["SCORE_DISTRIBUTION"], "ANALYSIS", False, False),
        ("gracias", None, {}, ["CONVERSATION"], "CONVERSATIONAL", False, False),
    ]
    active = {"planner": None}
    def factory(*, planner, audit):
        return Investigator(planner=active["planner"], audit=audit)
    monkeypatch.setattr(service, "Investigator", factory)
    history, latest, tool_names, old_analytical_refs = [], None, set(), set()

    with TestClient(app) as client:
        for turn, spec in enumerate(specs, 1):
            question, tool, arguments, topics, intent, partial, reuse = spec
            planner = ContinuityPlanner(tool, arguments, topics, intent=intent,
                                        partial=partial, reuse_history=reuse)
            active["planner"] = planner
            response = _send(client, question, history, latest, continuity=turn > 1)
            assert response.status_code == 200, response.text
            latest = response.json()
            assert latest["continuity_token"] and latest["conversation_id"]
            if turn == 1 or turn == 7:
                assert latest["status"] == "CONVERSATIONAL" and latest["tools_used"] == []
            if turn == 2:
                assert latest["status"] == "PARTIAL"
            if tool:
                assert tool in latest["tools_used"]
                tool_names.add(tool)
                refs = {finding["evidence_ref"] for finding in latest["findings"]}
                assert refs, {"turn": turn, "status": latest["status"],
                              "mode": latest["response_mode"], "limitations": latest["limitations"],
                              "tools": latest["tools_used"], "response": latest["response"]}
                if turn == 2: old_analytical_refs |= refs
                if turn == 3:
                    assert old_analytical_refs <= refs
                    assert any(finding["facts"].get("evidence_origin") == "authorized_prior_turn"
                               for finding in latest["findings"] if finding["evidence_ref"] in old_analytical_refs)
            if turn < len(specs):
                history.extend([
                    {"role": "user", "content": question, "evidence_refs": []},
                    {"role": "assistant", "content": latest["response"],
                     "evidence_refs": [item["evidence_ref"] for item in latest["findings"]]},
                ])
                history = history[-10:]

        assert tool_names == {"get_risk_group_profile", "compare_risk_groups",
            "get_common_rule_patterns", "get_rule_cooccurrence", "get_score_distribution"}
        # At the history cap, the browser and backend both retain the last five complete exchanges.
        assert len(history) == 10
        assert latest["status"] == "CONVERSATIONAL"

    engine = make_engine(db_url)
    store = InvestigatorAuditStore(engine)
    analyst_ref = __import__("hmac").new("synthetic-continuity-signing-salt".encode(),
        b"analista-sintetico", __import__("hashlib").sha256).hexdigest()[:32]
    with engine.connect() as connection:
        from fraudguard.investigator_store import investigations
        from sqlalchemy import select
        scope_ref = connection.execute(select(investigations.c.case_scope_ref).limit(1)).scalar_one()
    recovered = store.load_authorized_historical_findings(analyst_ref, scope_ref, list(old_analytical_refs))
    assert set(recovered) == old_analytical_refs
    assert store.load_authorized_historical_findings("another-analyst", scope_ref,
        list(old_analytical_refs)) == {}
    assert store.load_authorized_historical_findings(analyst_ref, "another-scope",
        list(old_analytical_refs)) == {}
    engine.dispose()


def test_invalid_or_cross_scope_continuity_is_recoverable_and_does_not_call_planner(monkeypatch, tmp_path):
    import fraudguard.investigator_service as service
    from fraudguard.api import app
    from fraudguard.investigator import Investigator
    from fraudguard.investigator_conversation import issue_continuity_token, scope_fingerprint

    _setup(monkeypatch, tmp_path)
    calls = {"count": 0}
    class NoCallPlanner:
        async def plan(self, *_args):
            calls["count"] += 1
            return []
    monkeypatch.setattr(service, "Investigator", lambda **kwargs: Investigator(
        planner=NoCallPlanner(), audit=kwargs["audit"]))

    with TestClient(app) as client:
        first = _send(client, "hola", [], None, continuity=False)
        assert first.status_code == 200
        planner_calls_after_first = calls["count"]
        prior = first.json()
        conversation = [{"role": "user", "content": "hola", "evidence_refs": []},
                        {"role": "assistant", "content": prior["response"], "evidence_refs": []}]
        bad_token = ("A" if prior["continuity_token"][0] != "A" else "B") + prior["continuity_token"][1:]
        bad = client.post("/investigations/unified", json={"run_id": RUN_ID, "all_cases": True,
            "question": "sigue", "conversation_id": prior["conversation_id"],
            "continuity_token": bad_token, "conversation": conversation},
            headers={"Authorization": f"Bearer {ANALYST_TOKEN}"})
        assert bad.status_code == 409 and "inicia una conversación nueva" in bad.json()["detail"]

        wrong_user = client.post("/investigations/unified", json={"run_id": RUN_ID, "all_cases": True,
            "question": "sigue", "conversation_id": prior["conversation_id"],
            "continuity_token": prior["continuity_token"], "conversation": conversation},
            headers={"Authorization": f"Bearer {ADMIN_TOKEN}"})
        assert wrong_user.status_code == 409

        wrong_execution = client.post("/investigations/unified", json={"run_id": "b1b2c3d4e5f6",
            "all_cases": True, "question": "sigue", "conversation_id": prior["conversation_id"],
            "continuity_token": prior["continuity_token"], "conversation": conversation},
            headers={"Authorization": f"Bearer {ANALYST_TOKEN}"})
        assert wrong_execution.status_code == 409

        wrong_selection = client.post("/investigations/unified", json={"run_id": RUN_ID,
            "all_cases": True, "exclude_case_refs": ["CASE-0001"], "question": "sigue",
            "conversation_id": prior["conversation_id"], "continuity_token": prior["continuity_token"],
            "conversation": conversation}, headers={"Authorization": f"Bearer {ANALYST_TOKEN}"})
        assert wrong_selection.status_code == 409

        # A correctly signed but unpersisted reference remains untrusted.
        analyst_scope, scope_hash = scope_fingerprint(RUN_ID, [], all_cases=True, excluded=[],
            analyst_subject="analista-sintetico")
        forged_history = [{"role": "user", "content": "análisis anterior", "evidence_refs": []},
            {"role": "assistant", "content": "resultado anterior",
             "evidence_refs": ["RUN-EV-AN-ABCDEF-0123456789ABCDEF0123"]}]
        signed_forgery = issue_continuity_token(conversation_id="e"*32, analyst=analyst_scope,
            scope=scope_hash, history=forged_history, turn_count=1)
        forged = client.post("/investigations/unified", json={"run_id": RUN_ID,
            "all_cases": True, "question": "sigue", "conversation_id": "e"*32,
            "continuity_token": signed_forgery, "conversation": forged_history},
            headers={"Authorization": f"Bearer {ANALYST_TOKEN}"})
        assert forged.status_code == 409

        assert calls["count"] == planner_calls_after_first


def test_history_token_tracks_frontend_ten_message_window_and_turn_limit_message(monkeypatch, tmp_path):
    from fraudguard import config
    from fraudguard.investigator_conversation import (issue_continuity_token, scope_fingerprint,
        verify_continuity_token)
    from fraudguard.investigator_service import InvestigatorConversationContextInvalid

    _setup(monkeypatch, tmp_path)
    analyst, scope = scope_fingerprint(RUN_ID, [], all_cases=True, excluded=[], analyst_subject="analista-sintetico")
    pairs = [{"role": role, "content": f"turn-{turn}-{role}", "evidence_refs": []}
        for turn in range(1, 7) for role in ("user", "assistant")]
    signed_context = issue_continuity_token(conversation_id="d"*32, analyst=analyst, scope=scope,
        history=pairs, turn_count=6)
    assert verify_continuity_token(signed_context, conversation_id="d"*32, analyst=analyst,
        scope=scope, history=pairs[-10:]) == 6
    expired = issue_continuity_token(conversation_id="d"*32, analyst=analyst, scope=scope,
        history=pairs[-10:], turn_count=6, ttl_seconds=-10)
    import pytest
    with pytest.raises(ValueError, match="conversation_context_scope_mismatch"):
        verify_continuity_token(expired, conversation_id="d"*32, analyst=analyst,
            scope=scope, history=pairs[-10:])
    error = InvestigatorConversationContextInvalid("conversation_turn_limit_exceeded")
    assert error.status_code == 409 and "límite de turnos" in error.public_message
