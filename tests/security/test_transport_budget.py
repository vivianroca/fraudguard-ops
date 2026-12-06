"""Presupuesto físico HTTP ejercitado con httpx.MockTransport (sin sockets externos)."""
from __future__ import annotations

import json
import asyncio
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import httpx
import openrouter
import pytest

from fraudguard.audit import AuditLog
from fraudguard import config
from fraudguard.llm import LLMClient
from fraudguard.schemas import ResumenLLM
from fraudguard.transport import (HttpRequestBudget, RequestBudgetExceeded, active_invocation,
                                 install_hard_budget, invocation_scope, make_invocation)


def _setup(tmp_path, budget, handler):
    audit = AuditLog(tmp_path / f"transport-{uuid.uuid4().hex}.sqlite")
    sdk = openrouter.OpenRouter(api_key="sk-local-synthetic-only")
    install_hard_budget(sdk, budget, sync_transport=httpx.MockTransport(handler))
    return sdk, audit


def _call(sdk, audit, budget, *, model="synthetic/model", n=1, agent="synthetic-agent"):
    invocation = make_invocation(budget, audit, "synthetic-run", uuid.uuid4().hex, agent, model)
    with invocation_scope(invocation):
        return sdk.chat.send(model=model, messages=[{"role": "user", "content": "SENSITIVE-PROMPT-DO-NOT-LOG"}])


def _error(status, request):
    return httpx.Response(status, request=request, json={"error": {"message": "synthetic failure"}})


@pytest.mark.parametrize("status", [429, 502, 503])
def test_sdk_status_errors_emit_one_http_request_without_hidden_retries(tmp_path, status):
    sent = []
    budget = HttpRequestBudget(3, time.monotonic() + 20)
    sdk, audit = _setup(tmp_path, budget, lambda request: (sent.append(request), _error(status, request))[1])
    for _ in range(2):
        with pytest.raises(Exception):
            _call(sdk, audit, budget)
    assert len(sent) == 2
    rows = audit.table("solicitudes_http_llm", "synthetic-run")
    assert rows["status_code"].tolist() == [status, status]
    assert rows["estado"].tolist() == ["respuesta_error", "respuesta_error"]
    assert not {"url", "headers", "body", "prompt", "api_key"}.intersection(rows.columns)


@pytest.mark.parametrize("limit", [1, 3])
def test_hard_budget_caps_requests_across_retries_and_fallbacks(tmp_path, limit):
    sent = []
    budget = HttpRequestBudget(limit, time.monotonic() + 20)
    sdk, audit = _setup(tmp_path, budget, lambda request: (sent.append(request), _error(502, request))[1])
    for n in range(limit + 4):
        model = "synthetic/primary" if n == 0 else "synthetic/fallback"
        with pytest.raises(Exception):
            _call(sdk, audit, budget, model=model, n=n)
    assert len(sent) == limit
    assert budget.snapshot()["http_requests"] == limit
    assert len(audit.table("solicitudes_http_llm", "synthetic-run")) == limit


def test_redirect_followup_is_counted_and_blocked_before_second_send(tmp_path):
    sent = []
    budget = HttpRequestBudget(1, time.monotonic() + 20)

    def handler(request):
        sent.append(request)
        return httpx.Response(302, request=request, headers={"location": "https://router.invalid/redirected"})

    sdk, audit = _setup(tmp_path, budget, handler)
    sdk.sdk_configuration.client.follow_redirects = True  # ejercicio adversarial del transporte
    with pytest.raises(RequestBudgetExceeded):
        _call(sdk, audit, budget)
    assert len(sent) == 1
    assert budget.snapshot()["http_requests"] == 1
    assert budget.snapshot()["guardrail_events"] == 1


@pytest.mark.parametrize("failure", [
    (lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("synthetic timeout", request=request)),
     "error_transporte"),
    (lambda request: (_ for _ in ()).throw(httpx.ConnectError("synthetic connection error", request=request)),
     "error_transporte"),
    (lambda request: httpx.Response(200, request=request, content=b"{bad json",
                                   headers={"content-type": "application/json"}),
     "respuesta_exitosa"),
])
def test_timeout_connection_and_invalid_json_are_single_http_attempts(tmp_path, failure):
    responder, expected_state = failure
    sent = []
    budget = HttpRequestBudget(2, time.monotonic() + 20)
    sdk, audit = _setup(tmp_path, budget, lambda request: (sent.append(request), responder(request))[1])
    with pytest.raises(Exception):
        _call(sdk, audit, budget)
    assert len(sent) == 1
    rows = audit.table("solicitudes_http_llm", "synthetic-run")
    assert len(rows) == 1 and rows.iloc[0]["estado"] == expected_state
    if expected_state == "error_transporte":
        assert rows.iloc[0]["tipo_error"] is not None


def test_budget_reservation_is_atomic_under_concurrency(tmp_path):
    sent = []
    lock = threading.Lock()
    budget = HttpRequestBudget(3, time.monotonic() + 20)

    def handler(request):
        with lock:
            sent.append(request)
        time.sleep(0.01)
        return _error(502, request)

    sdk, audit = _setup(tmp_path, budget, handler)
    errors = []

    def worker(n):
        try:
            _call(sdk, audit, budget, n=n)
        except RequestBudgetExceeded:
            return
        except openrouter.errors.BadGatewayResponseError:
            return
        except openrouter.errors.ResponseValidationError:
            return
        except Exception as exc:
            errors.append(type(exc).__name__)

    with ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(worker, range(12)))
    assert not errors, errors
    assert len(sent) == 3
    assert budget.snapshot()["http_requests"] == 3
    assert len(audit.table("solicitudes_http_llm", "synthetic-run")) == 3


def test_expired_deadline_and_pre_cancel_block_before_transport(tmp_path):
    sent = []
    expired = HttpRequestBudget(1, time.monotonic() - 0.01)
    sdk, audit = _setup(tmp_path, expired, lambda request: (sent.append(request), _error(200, request))[1])
    with pytest.raises(RequestBudgetExceeded):
        _call(sdk, audit, expired)
    assert sent == []
    assert expired.snapshot()["http_requests"] == 0

    cancelled = HttpRequestBudget(1, time.monotonic() + 20)
    sdk2, audit2 = _setup(tmp_path, cancelled,
                          lambda request: (sent.append(request), _error(200, request))[1])
    invocation = make_invocation(cancelled, audit2, "synthetic-run", "cancelled-invoke", "agent", "model")
    invocation.cancellation.set()
    with invocation_scope(invocation), pytest.raises(RequestBudgetExceeded):
        sdk2.chat.send(model="synthetic/model", messages=[{"role": "user", "content": "synthetic"}])
    assert sent == []


def test_cancellation_discards_inflight_response_and_prevents_followup(tmp_path):
    started, release = threading.Event(), threading.Event()
    sent = []
    budget = HttpRequestBudget(2, time.monotonic() + 20)

    def handler(request):
        sent.append(request)
        started.set()
        assert release.wait(3)
        return httpx.Response(200, request=request, json={"synthetic": True})

    sdk, audit = _setup(tmp_path, budget, handler)
    invocation = make_invocation(budget, audit, "synthetic-run", "cancel-invoke", "agent", "model")
    errors = []

    def worker():
        try:
            with invocation_scope(invocation):
                sdk.chat.send(model="synthetic/model", messages=[{"role": "user", "content": "synthetic"}])
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    assert started.wait(2)
    invocation.cancellation.set()
    release.set()
    thread.join(3)
    assert not thread.is_alive()
    assert len(sent) == 1
    assert errors and isinstance(errors[0], RequestBudgetExceeded)
    assert budget.snapshot()["http_requests"] == 1


def test_http_success_is_counted_separately_and_audit_is_allowlisted(tmp_path):
    sent = []
    budget = HttpRequestBudget(1, time.monotonic() + 20)

    def handler(request):
        sent.append(request)
        return httpx.Response(200, request=request, json={
            "id": "gen-synthetic", "object": "chat.completion", "created": 1,
            "model": "synthetic/model", "system_fingerprint": None,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "{}"},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        })

    sdk, audit = _setup(tmp_path, budget, handler)
    _call(sdk, audit, budget)
    snap = budget.snapshot()
    rows = audit.table("solicitudes_http_llm", "synthetic-run")
    assert snap["http_requests"] == 1 and snap["successful_http_responses"] == 1
    assert rows.iloc[0]["estado"] == "respuesta_exitosa" and rows.iloc[0]["status_code"] == 200
    assert "SENSITIVE-PROMPT-DO-NOT-LOG" not in json.dumps(rows.to_dict(orient="records"))


def test_async_sdk_path_uses_the_same_hard_request_budget(tmp_path):
    sent = []

    class AsyncMockTransport(httpx.AsyncBaseTransport):
        _fraudguard_no_retry = True
        async def handle_async_request(self, request):
            sent.append(request)
            return _error(502, request)
        async def aclose(self):
            return None

    async def scenario():
        budget = HttpRequestBudget(1, time.monotonic() + 20)
        audit = AuditLog(tmp_path / "async-transport.sqlite")
        sdk = openrouter.OpenRouter(api_key="sk-local-synthetic-only")
        install_hard_budget(sdk, budget, async_transport=AsyncMockTransport())
        for i in range(2):
            invocation = make_invocation(budget, audit, "async-run", f"invoke-{i}", "agent", "model")
            try:
                with invocation_scope(invocation):
                    await sdk.chat.send_async(model="synthetic/model",
                                              messages=[{"role": "user", "content": "synthetic"}])
            except (RequestBudgetExceeded, Exception):
                pass
        assert budget.snapshot()["http_requests"] == 1
        assert len(audit.table("solicitudes_http_llm", "async-run")) == 1

    asyncio.run(scenario())
    assert len(sent) == 1


def test_application_budget_and_transport_budget_are_separate(tmp_path):
    budget = HttpRequestBudget(1, time.monotonic() + 20)
    snap = budget.snapshot()
    assert snap == {"http_requests": 0, "reserved_requests": 0, "successful_http_responses": 0,
                    "guardrail_events": 0,
                    "cancelled": False, "cancel_reason": None}


def _langchain_factory(handler):
    from langchain_openrouter import ChatOpenRouter

    def factory(model, _schema, max_tokens):
        llm = ChatOpenRouter(
            model=model, openrouter_api_key="sk-local-synthetic-only", max_tokens=max_tokens,
            timeout=1000, max_retries=0,
            openrouter_provider={"require_parameters": True, "allow_fallbacks": False,
                                 "data_collection": "deny", "zdr": True},
            default_headers={"X-Test": "synthetic"},
        )
        invocation = active_invocation()
        assert invocation is not None
        install_hard_budget(llm.client, invocation.budget, sync_transport=httpx.MockTransport(handler))
        return llm.with_structured_output(_schema, method="json_schema", include_raw=True)
    return factory


def _chat_response(request, content='{"selecciones":[{"caso_ref":"caso-0001","evidencia_refs":["EV-C0001-METRICAS"]}]}'):
    return httpx.Response(200, request=request, json={
        "id": "gen-synthetic", "object": "chat.completion", "created": 1,
        "model": "synthetic/model", "system_fingerprint": None,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 7, "completion_tokens": 5, "total_tokens": 12},
    })


def test_llmclient_primary_failure_then_fallback_uses_two_physical_requests(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_RUN", 3)
    monkeypatch.setattr(config, "LLM_MAX_HTTP_REQUESTS_PER_RUN", 2)
    sent = []

    def handler(request):
        sent.append(request)
        if len(sent) == 1:
            return _error(502, request)
        return _chat_response(request)

    audit = AuditLog(tmp_path / "fallback-success.sqlite")
    llm = LLMClient(audit, "synthetic-run", enabled=True, modelo="synthetic/primary",
                    modelo_respaldo="synthetic/fallback", fabrica=_langchain_factory(handler))
    result = llm.parse("synthetic", "system", "synthetic user", ResumenLLM, max_tokens=32)
    assert result == ResumenLLM(selecciones=[{"caso_ref": "caso-0001",
                                              "evidencia_refs": ["EV-C0001-METRICAS"]}])
    assert len(sent) == 2
    snap = llm.telemetry_snapshot()
    assert snap["logical_invocations"] == 1 and snap["logical_model_attempts"] == 2
    assert snap["http_requests"] == 2 and snap["successful_http_responses"] == 1
    rows = audit.table("solicitudes_http_llm", "synthetic-run")
    assert rows["modelo"].tolist() == ["synthetic/primary", "synthetic/fallback"]
    llm_rows = audit.table("llamadas_llm", "synthetic-run")
    assert llm_rows["invocacion_id"].nunique() == 1


def test_primary_and_fallback_fail_closed_after_two_physical_requests(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_RUN", 3)
    monkeypatch.setattr(config, "LLM_MAX_HTTP_REQUESTS_PER_RUN", 2)
    sent = []
    audit = AuditLog(tmp_path / "both-models-fail.sqlite")
    llm = LLMClient(audit, "synthetic-run", enabled=True, modelo="synthetic/primary",
                    modelo_respaldo="synthetic/fallback", fabrica=_langchain_factory(
                        lambda request: (sent.append(request), _error(503, request))[1]))
    assert llm.parse("synthetic", "system", "synthetic user", ResumenLLM, max_tokens=32) is None
    assert len(sent) == 2
    rows = audit.table("solicitudes_http_llm", "synthetic-run")
    assert rows["modelo"].tolist() == ["synthetic/primary", "synthetic/fallback"]
    assert rows["status_code"].tolist() == [503, 503]


def test_llmclient_budget_exhaustion_blocks_fallback_and_uses_safe_none(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_RUN", 3)
    monkeypatch.setattr(config, "LLM_MAX_HTTP_REQUESTS_PER_RUN", 1)
    sent = []
    audit = AuditLog(tmp_path / "fallback-blocked.sqlite")
    llm = LLMClient(audit, "synthetic-run", enabled=True, modelo="synthetic/primary",
                    modelo_respaldo="synthetic/fallback",
                    fabrica=_langchain_factory(lambda request: (sent.append(request), _error(502, request))[1]))
    assert llm.parse("synthetic", "system", "synthetic user", ResumenLLM, max_tokens=32) is None
    assert len(sent) == 1
    assert llm.telemetry_snapshot()["http_requests"] == 1
    rows = audit.table("llamadas_llm", "synthetic-run")
    assert any(str(value).startswith("guardrail:http_request_budget_exhausted")
               for value in rows["stop_reason"].tolist())


def test_llmclient_retries_stop_at_three_http_requests_even_if_logical_budget_is_higher(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 4)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_RUN", 8)
    monkeypatch.setattr(config, "LLM_MAX_HTTP_REQUESTS_PER_RUN", 3)
    monkeypatch.setattr("fraudguard.llm.time.sleep", lambda _seconds: None)
    sent = []
    audit = AuditLog(tmp_path / "retry-cap-three.sqlite")
    llm = LLMClient(audit, "synthetic-run", enabled=True, modelo="synthetic/primary",
                    modelo_respaldo="", fabrica=_langchain_factory(
                        lambda request: (sent.append(request), _error(502, request))[1]))
    assert llm.parse("synthetic", "system", "synthetic user", ResumenLLM, max_tokens=32) is None
    snapshot = llm.telemetry_snapshot()
    assert len(sent) == snapshot["http_requests"] == 3
    assert snapshot["logical_model_attempts"] > snapshot["http_requests"]
    assert snapshot["guardrail_events"] == 1
    rows = audit.table("solicitudes_http_llm", "synthetic-run")
    assert len(rows) == 3 and rows["emitida"].all()


def test_invalid_structured_payload_over_transport_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    monkeypatch.setattr(config, "LLM_MAX_HTTP_REQUESTS_PER_RUN", 1)
    sent = []
    audit = AuditLog(tmp_path / "invalid-json-llm.sqlite")
    llm = LLMClient(audit, "synthetic-run", enabled=True, modelo="synthetic/model",
                    modelo_respaldo="", fabrica=_langchain_factory(
                        lambda request: (sent.append(request), _chat_response(request, "{malformed"))[1]))
    assert llm.parse("synthetic", "system", "synthetic user", ResumenLLM, max_tokens=32) is None
    assert len(sent) == 1
    rows = audit.table("llamadas_llm", "synthetic-run")
    assert rows.iloc[-1]["stop_reason"] == "invalida"
    assert llm.telemetry_snapshot()["http_requests"] == 1


def test_invocation_deadline_cancels_response_and_prevents_retry_send(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_RUN", 3)
    monkeypatch.setattr(config, "LLM_MAX_HTTP_REQUESTS_PER_RUN", 1)
    sent, started, release = [], threading.Event(), threading.Event()

    def handler(request):
        sent.append(request)
        started.set()
        assert release.wait(2)
        return _chat_response(request)

    audit = AuditLog(tmp_path / "cancel-inflight.sqlite")
    llm = LLMClient(audit, "synthetic-run", enabled=True, modelo="synthetic/primary",
                    modelo_respaldo="synthetic/fallback", fabrica=_langchain_factory(handler))
    llm.limite_duro_s = 0.05
    result = []
    worker = threading.Thread(target=lambda: result.append(
        llm.parse("synthetic", "system", "synthetic user", ResumenLLM, max_tokens=32)))
    worker.start()
    assert started.wait(1)
    worker.join(1)
    try:
        assert not worker.is_alive() and result == [None]
        assert llm.telemetry_snapshot()["http_requests"] == 1
    finally:
        release.set()
        worker.join(2)
    assert len(sent) == 1
