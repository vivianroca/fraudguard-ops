"""Regresiones deterministas para auditoría post-inferencia, fallback y razonamiento."""
from __future__ import annotations

import time
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select

from fraudguard import config, observabilidad
from fraudguard.agents.clasificador import ClasificadorAgent
from fraudguard.audit import AuditLog, ejecuciones, llamadas_llm
from fraudguard.llm import LLMClient
from fraudguard.schemas import AuditorOutput, CasoAuditado, Hallazgo, MetricasCaso, ResumenLLM
from fraudguard.transport import (BudgetedSyncTransport, HttpRequestBudget, RequestBudgetExceeded,
                                 install_hard_budget, invocation_scope, make_invocation)


class _Chain:
    def __init__(self, response):
        self.response = response
        self.calls = 0

    def invoke(self, _messages):
        self.calls += 1
        return self.response


def _gray_input():
    case = CasoAuditado(
        cliente_id="F09B4SYNTHETIC0001", segmento="Medio", sin_historial=False,
        metricas=MetricasCaso(tx_en_corte=2, monto_total=900, monto_max=650, z_tx=2.1,
                              z_monto_max=2.4, ratio_monto_vs_media=2.3, dias_historial=180,
                              n_tarjetas=1, n_dispositivos=2, share_producto_riesgo=0.5,
                              score_modelo_max=0.47, score_modelo_medio=0.42),
        hallazgos=[Hallazgo(regla_id="R02", nombre="Variación moderada de volumen", dura=False,
                            peso=0.35, evidencia="evidencia sintética", transaction_ids=[501, 502])],
        score_reglas=0.44,
    )
    return AuditorOutput(id_alerta="f09b4-synthetic-case", corte="09:00", casos=[case])


def _invalid_response(*, output_tokens=12, reasoning_tokens=0):
    raw = SimpleNamespace(
        usage_metadata={"input_tokens": 34, "output_tokens": output_tokens,
                        "output_token_details": {"reasoning": reasoning_tokens}},
        response_metadata={"finish_reason": "length" if reasoning_tokens else "stop",
                           "token_usage": {"cost": 0.0}},
    )
    return {"raw": raw, "parsed": None, "parsing_error": "synthetic invalid or truncated structured output"}


def _mock_factory(response, calls=None):
    calls = calls if calls is not None else []

    def factory(_model, _schema, _max_tokens):
        chain = _Chain(response)
        calls.append(chain)
        return chain
    return factory


def test_f09b4_invalid_http_200_response_records_guardrail_and_escalates(tmp_path, monkeypatch):
    from test_transport_budget import _chat_response, _langchain_factory

    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    monkeypatch.setattr(config, "LLM_MAX_HTTP_REQUESTS_PER_RUN", 1)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_RUN", 1)
    sent = []
    audit = AuditLog(tmp_path / "invalid-http-200.sqlite")
    client = LLMClient(audit, "run-invalid-http", enabled=True, modelo="synthetic/model", modelo_respaldo="",
                       fabrica=_langchain_factory(
                           lambda request: (sent.append(request), _chat_response(request, "{malformed"))[1]))

    output = ClasificadorAgent(audit, "run-invalid-http", client).run(_gray_input())

    assert len(sent) == 1
    assert output.dictamenes[0].fuente == "politica_hitl"
    assert output.dictamenes[0].categoria == config.CAT_SEGUIMIENTO
    assert output.dictamenes[0].escalado_humano is True
    rows = audit.table("llamadas_llm", "run-invalid-http")
    assert "invalida" in rows["stop_reason"].tolist()
    assert "guardrail:invalid_or_mismatched_response" in rows["stop_reason"].tolist()
    assert len("guardrail:invalid_or_mismatched_response") > 32


def test_f09b4_reasoning_token_exhaustion_is_counted_and_falls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    audit = AuditLog(tmp_path / "reasoning-exhausted.sqlite")
    calls = []
    client = LLMClient(audit, "run-reasoning-exhausted", enabled=True, modelo="synthetic/model",
                       modelo_respaldo="", fabrica=_mock_factory(
                           _invalid_response(output_tokens=1200, reasoning_tokens=1200), calls))

    output = ClasificadorAgent(audit, "run-reasoning-exhausted", client).run(_gray_input())

    assert len(calls) == 1 and calls[0].calls == 1
    assert output.dictamenes[0].fuente == "politica_hitl"
    row = audit.table("llamadas_llm", "run-reasoning-exhausted").iloc[0]
    assert row["output_tokens"] == row["reasoning_tokens"] == 1200
    assert row["validez_estructural"] is False
    assert "guardrail:invalid_or_mismatched_response" in audit.table(
        "llamadas_llm", "run-reasoning-exhausted")["stop_reason"].tolist()


def test_f09b4_post_inference_guardrail_audit_failure_does_not_block_hitl(tmp_path, monkeypatch):
    audit = AuditLog(tmp_path / "guardrail-audit-failure.sqlite")
    client = LLMClient(audit, "run-guardrail-audit-failure", enabled=True, modelo="synthetic/model",
                       modelo_respaldo="", fabrica=_mock_factory(_invalid_response()))
    original = audit.log_llm

    def fail_only_guardrail(run_id, agent, model, started, latency, *args, **kwargs):
        stop_reason = kwargs.get("stop_reason") or (args[2] if len(args) > 2 else None)
        if stop_reason and stop_reason.startswith("guardrail:"):
            raise RuntimeError("synthetic audit sink outage")
        return original(run_id, agent, model, started, latency, *args, **kwargs)

    monkeypatch.setattr(audit, "log_llm", fail_only_guardrail)
    output = ClasificadorAgent(audit, "run-guardrail-audit-failure", client).run(_gray_input())
    assert output.dictamenes[0].fuente == "politica_hitl"
    assert output.dictamenes[0].escalado_humano is True
    assert audit.table("llamadas_llm", "run-guardrail-audit-failure")["validez_estructural"].iloc[0] == 0


def test_f09b4_mlflow_failure_after_http_does_not_override_valid_result(tmp_path, monkeypatch):
    from test_transport_budget import _chat_response, _langchain_factory

    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    monkeypatch.setattr(observabilidad, "activo", lambda: True)
    monkeypatch.setattr(observabilidad, "registrar_llm",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("synthetic MLflow outage")))
    sent = []
    audit = AuditLog(tmp_path / "mlflow-post-send.sqlite")
    client = LLMClient(audit, "run-mlflow-post-send", enabled=True, modelo="synthetic/model",
                       modelo_respaldo="", fabrica=_langchain_factory(
                           lambda request: (sent.append(request), _chat_response(
                               request, '{"selecciones":[{"caso_ref":"caso-0001",'
                               '"evidencia_refs":["EV-C0001-METRICAS"]}]}'))[1]))

    result = client.parse("synthetic", "system", "synthetic", ResumenLLM, max_tokens=32)
    assert result == ResumenLLM(selecciones=[{"caso_ref": "caso-0001",
                                                "evidencia_refs": ["EV-C0001-METRICAS"]}])
    assert len(sent) == 1


def test_f09b4_pre_send_transport_audit_failure_blocks_http(tmp_path):
    import openrouter

    sent = []
    budget = HttpRequestBudget(1, time.monotonic() + 10)
    audit = AuditLog(tmp_path / "pre-send-audit.sqlite")
    audit.begin_http_request = lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("audit unavailable"))
    sdk = openrouter.OpenRouter(api_key="sk-synthetic-test-only")
    install_hard_budget(sdk, budget, sync_transport=httpx.MockTransport(
        lambda request: (sent.append(request), httpx.Response(200, request=request, json={"ok": True}))[1]))
    invocation = make_invocation(budget, audit, "run-pre-send", "invoke-pre-send", "classifier", "synthetic/model")
    with invocation_scope(invocation), pytest.raises(RequestBudgetExceeded):
        sdk.chat.send(model="synthetic/model", messages=[{"role": "user", "content": "synthetic"}])
    assert sent == []
    assert budget.snapshot()["http_requests"] == 0


def test_f09b4_post_send_http_audit_failure_discards_response_without_retry(tmp_path, monkeypatch):
    from test_transport_budget import _chat_response, _langchain_factory

    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 2)
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_RUN", 4)
    monkeypatch.setattr(config, "LLM_MAX_HTTP_REQUESTS_PER_RUN", 3)
    sent = []
    audit = AuditLog(tmp_path / "post-send-audit.sqlite")
    monkeypatch.setattr(audit, "finish_http_request",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("audit unavailable")))
    client = LLMClient(audit, "run-post-send-audit", enabled=True, modelo="synthetic/model",
                       modelo_respaldo="synthetic/fallback", fabrica=_langchain_factory(
                           lambda request: (sent.append(request), _chat_response(request))[1]))

    result = client.parse("synthetic", "system", "synthetic", ResumenLLM, max_tokens=32)
    assert result is None
    assert len(sent) == 1
    assert client.telemetry_snapshot()["http_requests"] == 1
    assert client.telemetry_snapshot()["cancel_reason"] == "post_send_audit_unavailable"


def test_f09b4_mlflow_failure_before_request_is_fail_open(monkeypatch):
    monkeypatch.setattr(observabilidad, "_estado", {"configurado": False, "ultimo": False,
                                                       "ping": (0.0, False, "sin verificar")})
    monkeypatch.setattr(observabilidad, "ping",
                        lambda **_kwargs: (_ for _ in ()).throw(RuntimeError("synthetic MLflow unavailable")))
    observabilidad.verificar()
    assert observabilidad.activo() is False
