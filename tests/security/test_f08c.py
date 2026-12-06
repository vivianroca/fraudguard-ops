from __future__ import annotations

import threading
import time
import json

import pytest
from pydantic import ValidationError

from fraudguard import config
from fraudguard.agents import AgentError
from fraudguard.agents.clasificador import ClasificadorAgent
from fraudguard.audit import AuditLog
from fraudguard.llm import LLMClient
from fraudguard.schemas import (AuditorOutput, CasoAuditado, DictamenLLM, Hallazgo, LoteDictamenesLLM,
                                MetricasCaso, ResumenLLM)


class Reply:
    enabled = True

    def __init__(self, response):
        self.response = response
        self.guardrails = []

    def parse(self, *_args, **_kwargs):
        return self.response

    def record_guardrail(self, _agent, reason):
        self.guardrails.append(reason)


def case(cid):
    return CasoAuditado(cliente_id=cid, segmento="Medio", sin_historial=False,
                        metricas=MetricasCaso(tx_en_corte=2, monto_total=80.0, monto_max=50.0,
                                              n_tarjetas=1, n_dispositivos=1,
                                              share_producto_riesgo=0.0), hallazgos=[], score_reglas=0.4)


def valid_verdict(ref="caso-0001", evidence="EV-C0001-METRICAS"):
    return {"caso_ref": ref, "categoria": config.CAT_SEGUIMIENTO, "confianza": 0.9,
            "reglas_citadas": [], "evidencia_refs": [evidence]}


@pytest.mark.parametrize("payload", [
    {**valid_verdict(), "unexpected": "field"},
    {**valid_verdict(), "categoria": "approved"},
    {**valid_verdict(), "confianza": float("nan")},
    {**valid_verdict(), "confianza": 1.01},
    {**valid_verdict(), "evidencia_refs": []},
    {**valid_verdict(), "evidencia_refs": ["bad-ref"]},
])
def test_s05_strict_schema_rejects_invalid_values(payload):
    with pytest.raises(ValidationError):
        DictamenLLM.model_validate(payload)


def test_s05_schema_cardinality_is_bounded():
    with pytest.raises(ValidationError):
        DictamenLLM.model_validate({**valid_verdict(), "reglas_citadas": ["R01"] * 13})
    with pytest.raises(ValidationError):
        LoteDictamenesLLM.model_validate({"dictamenes": [valid_verdict()] * 26})


@pytest.mark.parametrize("rows", [
    [valid_verdict(), valid_verdict()],
    [valid_verdict(), valid_verdict("caso-9999", "EV-C9999-METRICAS")],
    [],
])
def test_s05_entire_lot_falls_back_on_duplicate_unknown_or_omitted_cases(tmp_path, rows):
    llm = Reply({"dictamenes": rows})
    data = AuditorOutput(id_alerta="SYNTH", corte="12:00", casos=[case("a" * 16), case("b" * 16)])
    output = ClasificadorAgent(AuditLog(tmp_path / "strict.sqlite"), "run", llm).run(data)
    assert all(d.fuente == "politica_hitl" and d.escalado_humano for d in output.dictamenes)
    assert "invalid_or_mismatched_response" in llm.guardrails


def test_s05_exact_matching_also_applies_to_simulated_fallback(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_MODEL", "primary")
    monkeypatch.setattr(config, "LLM_MODELO_RESPALDO", "fallback")
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    audit = AuditLog(tmp_path / "fallback-exact.sqlite")
    rows = [valid_verdict(), valid_verdict()]
    duplicate_response = provider_reply(LoteDictamenesLLM(
        dictamenes=[DictamenLLM(**row) for row in rows]))

    def factory(model, _schema, _max_tokens):
        if model == "primary":
            return Chain(lambda: (_ for _ in ()).throw(RuntimeError("429 rate limit")))
        return Chain(lambda: duplicate_response)

    client = LLMClient(audit, "run", enabled=True, fabrica=factory)
    output = ClasificadorAgent(audit, "run", client).run(
        AuditorOutput(id_alerta="SYNTH", corte="12:00", casos=[case("a" * 16)]))
    assert output.dictamenes[0].fuente == "politica_hitl"
    rows = audit.table("llamadas_llm", "run")
    provider_calls = rows[~rows["stop_reason"].fillna("").str.startswith("guardrail:")]
    assert provider_calls["modelo"].tolist() == ["primary", "fallback"]
    assert "invalid_or_mismatched_response" in rows["stop_reason"].iloc[-1]


def test_s06_summary_schema_has_no_free_form_claim_fields():
    with pytest.raises(ValidationError):
        ResumenLLM.model_validate({"resumen": "monto falso 999999", "puntos_clave": [],
                                   "recomendacion": "bloquear"})
    with pytest.raises(ValidationError):
        ResumenLLM.model_validate({"selecciones": [{"caso_ref": "caso-0001",
                                                     "evidencia_refs": ["EV-C9999-R01"]}], "extra": 1})


def test_s06_evidence_reference_must_belong_to_the_same_case():
    from fraudguard.agents.sintetizador import _validar_evidencia

    response = ResumenLLM(selecciones=[{"caso_ref": "caso-0001",
                                        "evidencia_refs": ["EV-C0002-R01"]}])
    assert _validar_evidencia(response, {"caso-0001": {"EV-C0001-METRICAS"}}) is None


class Chain:
    def __init__(self, action):
        self.action = action
        self.calls = 0

    def invoke(self, _messages):
        self.calls += 1
        return self.action()


class Parsed:
    usage_metadata = {"input_tokens": 5, "output_tokens": 2}
    response_metadata = {"token_usage": {"cost": 0.0}}


def provider_reply(parsed):
    return {"raw": Parsed(), "parsed": parsed, "parsing_error": None}


def test_s10_shared_budget_counts_attempts_and_blocks_nested_fallback(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_RUN", 1)
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 2)
    chains = {}

    def factory(model, _schema, _max_tokens):
        chains[model] = Chain(lambda: (_ for _ in ()).throw(RuntimeError("429 rate limit")))
        return chains[model]

    audit = AuditLog(tmp_path / "budget.sqlite")
    client = LLMClient(audit, "run", enabled=True, modelo="primary", modelo_respaldo="fallback", fabrica=factory)
    assert client.parse("synthetic", "sys", "user", DictamenLLM) is None
    assert chains["primary"].calls == 1
    assert chains["fallback"].calls == 0
    rows = audit.table("llamadas_llm", "run")
    assert len(rows) == 2 and "call_budget_exhausted" in rows["stop_reason"].iloc[-1]


def test_s10_input_output_limits_are_applied_before_provider_call(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_MAX_INPUT_BYTES_UTF8", 8)
    monkeypatch.setattr(config, "LLM_MAX_OUTPUT_TOKENS", 7)
    captured = []

    def factory(_model, _schema, max_tokens):
        captured.append(max_tokens)
        return Chain(lambda: provider_reply(ResumenLLM(selecciones=[])))

    client = LLMClient(AuditLog(tmp_path / "tokens.sqlite"), "run", enabled=True,
                       modelo="primary", modelo_respaldo="", fabrica=factory)
    assert client.parse("synthetic", "system", "x" * 12, ResumenLLM) is None
    assert captured == []
    monkeypatch.setattr(config, "LLM_MAX_INPUT_BYTES_UTF8", 1000)
    assert client.parse("synthetic", "sys", "user", ResumenLLM, max_tokens=8000) is None
    assert captured == [7]


def test_s10_shared_deadline_prevents_retry(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_TOTAL_TIMEOUT_S", 0.01)
    monkeypatch.setattr(config, "LLM_TIMEOUT_S", 0.2)
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 2)
    chain = Chain(lambda: (time.sleep(0.03), provider_reply(ResumenLLM.model_construct(selecciones=[])))[1])
    client = LLMClient(AuditLog(tmp_path / "deadline.sqlite"), "run", enabled=True,
                       modelo="primary", modelo_respaldo="", fabrica=lambda *_args: chain)
    assert client.parse("synthetic", "sys", "user", ResumenLLM) is None
    time.sleep(0.04)  # el mock termina localmente; no se ha creado conexión externa
    assert chain.calls == 1


def test_s10_case_cap_sends_only_configured_count_and_escalates_rest(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "LLM_MAX_CASES_PER_RUN", 1)
    llm = Reply(LoteDictamenesLLM(dictamenes=[DictamenLLM(**valid_verdict())]))
    audit = AuditLog(tmp_path / "case-cap.sqlite")
    output = ClasificadorAgent(audit, "run", llm).run(AuditorOutput(
        id_alerta="SYNTH", corte="12:00", casos=[case(x * 16) for x in ("a", "b", "c")]))
    assert sum(d.fuente == "llm" for d in output.dictamenes) == 1
    assert sum(d.fuente == "politica_hitl" for d in output.dictamenes) == 2
    assert "case_budget_exhausted" in llm.guardrails


def test_s10_classifier_concurrency_cap_is_enforced(monkeypatch, tmp_path):
    monkeypatch.setitem(config.rules()["clasificador"], "max_casos_por_llamada_llm", 1)
    monkeypatch.setattr(config, "LLM_MAX_CONCURRENCY", 2)

    class ConcurrentReply:
        enabled = True
        def __init__(self):
            self.active = self.maximum = 0
            self.lock = threading.Lock()
        def parse(self, _agent, _system, user, _schema, *_args, **_kwargs):
            with self.lock:
                self.active += 1
                self.maximum = max(self.maximum, self.active)
            try:
                time.sleep(0.03)
                payload = json.loads(user[user.index("["):])
                rows = [{"caso_ref": row["caso_ref"], "categoria": config.CAT_SEGUIMIENTO,
                         "confianza": 0.9, "reglas_citadas": [],
                         "evidencia_refs": [row["evidencia"][0]["evidencia_ref"]]} for row in payload]
                return LoteDictamenesLLM(dictamenes=rows)
            finally:
                with self.lock:
                    self.active -= 1

    llm = ConcurrentReply()
    output = ClasificadorAgent(AuditLog(tmp_path / "concurrency.sqlite"), "run", llm).run(AuditorOutput(
        id_alerta="SYNTH", corte="12:00", casos=[case(f"{i:016x}") for i in range(4)]))
    assert llm.maximum == 2
    assert all(d.fuente == "llm" for d in output.dictamenes)


def test_s10_input_row_limit_rejects_large_synthetic_report(monkeypatch, tmp_path):
    from fraudguard.agents.ingesta import IngestaAgent
    from fraudguard.schemas import IngestaInput

    monkeypatch.setattr(config, "MAX_ROWS_PER_REPORT", 1)
    csv = ("id_alerta,corte,transaction_id,fecha_hora,cliente_id,monto\n"
           "A,12:00,1,2026-01-01T12:00:00,client-0001,1\n"
           "A,12:00,2,2026-01-01T12:01:00,client-0002,2\n").encode()
    with pytest.raises(AgentError, match="límite de 1 filas"):
        IngestaAgent(AuditLog(tmp_path / "rows.sqlite"), "run").run(
            IngestaInput(nombre_archivo="synthetic.csv", contenido_csv=csv))


def test_guardrail_events_are_reported_separately_from_provider_calls(monkeypatch, tmp_path):
    from fraudguard import api
    from fraudguard.audit import now

    audit = AuditLog(tmp_path / "guardrail-metrics.sqlite")
    audit.log_llm("run", "classifier", "synthetic-model", now(), 12, 10, 3, "ok", None, 0.0)
    audit.log_llm("run", "classifier", "synthetic-model", now(), 0, stop_reason="guardrail:case_budget_exhausted",
                  error="guardrail:case_budget_exhausted")
    monkeypatch.setattr(api, "_audit", lambda: audit)
    metrics = api.metricas()["llm"]
    assert metrics["llamadas"] == 1
    assert metrics["guardrails_activados"] == 1
