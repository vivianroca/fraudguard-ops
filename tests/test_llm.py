"""Tests del camino con LLM usando respuestas simuladas (no llaman a la API ni consumen créditos)."""
from __future__ import annotations

import json
import threading
import time
from types import SimpleNamespace

import pandas as pd
import pytest

from fraudguard import config
from fraudguard.agents import ClasificadorAgent, SintetizadorAgent
from fraudguard.llm import LLMClient
from fraudguard.schemas import EvidenciaSeleccionada, LoteDictamenesLLM, ResumenLLM, SintetizadorInput

from test_pipeline import CLI_BLOQ, CLI_NUEVO, _csv, _tx, audit, listas, perfiles, run_all  # noqa: F401


class FakeLLM:
    """Sustituye a LLMClient: registra las llamadas y responde con una función dada."""

    enabled = True

    def __init__(self, responder):
        self.responder = responder
        self.llamadas = []

    def parse(self, agente, system, user, schema, max_tokens=16000, validador=None):
        self.llamadas.append({"agente": agente, "user": user, "schema": schema})
        return self.responder(user, schema)


def _ids_en_prompt(user: str) -> list[str]:
    return [c["caso_ref"] for c in json.loads(user[user.index("["):])]


def _lote(user, categoria, confianza, reglas=("R01",)):
    cases = json.loads(user[user.index("["):])
    references = {c["caso_ref"]: [e["evidencia_ref"] for e in c["evidencia"]] for c in cases}
    return LoteDictamenesLLM(dictamenes=[
        {"caso_ref": cid, "categoria": categoria, "confianza": confianza,
         "reglas_citadas": [r for r in reglas if r in {ref.split("-")[-1] for ref in references[cid]}],
         "evidencia_refs": references[cid]}
        for cid in _ids_en_prompt(user)])


def _clasificar(audit, perfiles, listas, llm):
    _, aud, _, _ = run_all(audit, perfiles, listas)
    cla = ClasificadorAgent(audit, "t", llm=llm).run(aud)
    return aud, cla, {d.cliente_id: d for d in cla.dictamenes}


# ---------- Agente 3 con LLM ----------
def test_llm_solo_recibe_zona_gris(audit, perfiles, listas):
    llm = FakeLLM(lambda u, s: _lote(u, config.CAT_SEGUIMIENTO, 0.9, reglas=()))
    aud, cla, d = _clasificar(audit, perfiles, listas, llm)
    enviados = {cid for ll in llm.llamadas for cid in _ids_en_prompt(ll["user"])}
    assert "caso-0001" in enviados                    # referencia local opaca para el caso gris
    assert CLI_NUEVO not in llm.llamadas[0]["user"]   # no expone el identificador persistente
    assert all(d[cid].fuente == "reglas" for cid in set(d) - {CLI_NUEVO})
    assert all(ll["schema"] is LoteDictamenesLLM for ll in llm.llamadas)


def test_llm_no_descarta_cliente_sin_historial(audit, perfiles, listas):
    llm = FakeLLM(lambda u, s: _lote(u, config.CAT_FP, 0.99, reglas=()))
    _, _, d = _clasificar(audit, perfiles, listas, llm)
    assert d[CLI_NUEVO].categoria == config.CAT_SEGUIMIENTO
    assert "sin historial" in d[CLI_NUEVO].motivo


def test_sugerencia_llm_se_guarda_aunque_se_escale(audit, perfiles, listas):
    llm = FakeLLM(lambda u, s: _lote(u, config.CAT_FP, 0.99, reglas=()))
    _, _, d = _clasificar(audit, perfiles, listas, llm)
    assert d[CLI_NUEVO].categoria == config.CAT_SEGUIMIENTO          # la política lo escala
    assert d[CLI_NUEVO].sugerencia_llm == config.CAT_FP and d[CLI_NUEVO].confianza_llm == 0.99
    assert all(x.sugerencia_llm is None for x in d.values() if x.fuente == "reglas")


def test_resumen_de_sugerencias_en_evaluacion():
    import importlib.util
    from pathlib import Path

    ruta = Path(__file__).resolve().parents[1] / "scripts" / "evaluate.py"
    spec = importlib.util.spec_from_file_location("evaluate", ruta)
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)
    df = pd.DataFrame({
        "sugerencia_llm": [config.CAT_FP, config.CAT_FP, config.CAT_FRAUDE, None],
        "confianza_llm": [0.9, 0.7, 0.8, None],
        "fraude_real": [0, 1, 1, 0],
    })
    r = ev.sugerencias_llm(df)
    assert r["n_casos"] == 3 and r["fraudes_que_sugirio_descartar"] == 1
    assert r["sugerencia_vs_real"][config.CAT_FRAUDE] == {"legitimo": 0, "fraude": 1}
    assert r["confianza_media"] == {"legitimo": 0.9, "fraude": 0.75}


def test_llm_fraude_confiable_se_acepta(audit, perfiles, listas):
    def responder(user, schema):
        return _lote(user, config.CAT_FRAUDE, 0.95, reglas=())
    _, _, d = _clasificar(audit, perfiles, listas, FakeLLM(responder))
    assert d[CLI_NUEVO].categoria == config.CAT_FRAUDE
    assert d[CLI_NUEVO].fuente == "llm" and d[CLI_NUEVO].escalado_humano


def test_llm_falla_escala_al_analista(audit, perfiles, listas):
    _, _, d = _clasificar(audit, perfiles, listas, FakeLLM(lambda u, s: None))
    assert d[CLI_NUEVO].categoria == config.CAT_SEGUIMIENTO
    assert d[CLI_NUEVO].motivo.startswith("Información Insuficiente")


def test_llm_omite_un_caso_escala_al_analista(audit, perfiles, listas):
    def responder(user, schema):
        lote = _lote(user, config.CAT_FRAUDE, 0.95, reglas=())
        lote.dictamenes = [x for x in lote.dictamenes if x.caso_ref != "caso-0001"]
        return lote
    _, _, d = _clasificar(audit, perfiles, listas, FakeLLM(responder))
    assert d[CLI_NUEVO].categoria == config.CAT_SEGUIMIENTO and d[CLI_NUEVO].fuente == "politica_hitl"


def test_lotes_se_envian_en_paralelo(audit, perfiles, listas, monkeypatch):
    # Tres clientes sin historial -> tres casos en zona gris; con lotes de 1 caso, tres llamadas.
    nuevos = ["1" * 16, "2" * 16, "3" * 16]
    rows = [_tx(100 + i, cid, 1200, i) for i, cid in enumerate(nuevos)]
    _, aud, _, _ = run_all(audit, perfiles, listas, contenido=_csv(rows))
    monkeypatch.setitem(config.rules()["clasificador"], "max_casos_por_llamada_llm", 1)
    # Si los lotes se enviaran uno tras otro, la barrera nunca se completaría (BrokenBarrierError).
    barrera = threading.Barrier(len(nuevos), timeout=5)

    def responder(user, schema):
        barrera.wait()
        return _lote(user, config.CAT_SEGUIMIENTO, 0.9, reglas=())
    llm = FakeLLM(responder)
    cla = ClasificadorAgent(audit, "t", llm=llm).run(aud)
    assert len(llm.llamadas) == len(nuevos)
    assert {d.cliente_id for d in cla.dictamenes} == set(nuevos)
    assert all(d.fuente == "llm" for d in cla.dictamenes)


def test_dictamen_de_otro_lote_se_ignora(audit, perfiles, listas):
    def responder(user, schema):
        lote = _lote(user, config.CAT_FRAUDE, 0.95, reglas=())
        lote.dictamenes.append(lote.dictamenes[0].model_copy(update={"cliente_id": "e" * 16}))
        return lote
    _, _, d = _clasificar(audit, perfiles, listas, FakeLLM(responder))
    assert "e" * 16 not in d


# ---------- Agente 4 con LLM ----------
def _sintetizar(audit, perfiles, listas, resumen):
    _, aud, cla, _ = run_all(audit, perfiles, listas)
    llm = FakeLLM(lambda u, s: resumen)
    return SintetizadorAgent(audit, "t", llm=llm).run(SintetizadorInput(auditoria=aud, clasificacion=cla))


def _selecciona_evidencia(user, *_args):
    catalog = json.loads(user[user.index("["):])
    by_case = {}
    for item in catalog:
        by_case.setdefault(item["caso_ref"], []).append(item["evidencia_ref"])
    return ResumenLLM(selecciones=[{"caso_ref": case, "evidencia_refs": refs}
                                   for case, refs in by_case.items()])


def test_sintetizador_usa_resumen_llm_valido(audit, perfiles, listas):
    _, aud, cla, _ = run_all(audit, perfiles, listas)
    llm = FakeLLM(_selecciona_evidencia)
    inf = SintetizadorAgent(audit, "t", llm=llm).run(SintetizadorInput(auditoria=aud, clasificacion=cla))
    assert inf.resumen_fuente == "llm" and "texto renderizado por plantilla determinista" in inf.markdown
    assert "Evidencia seleccionada y renderizada por plantilla" in inf.resumen


def test_sintetizador_descarta_ids_inventados(audit, perfiles, listas):
    r = ResumenLLM.model_construct(selecciones=[EvidenciaSeleccionada(
        caso_ref="caso-9999", evidencia_refs=["EV-C9999-R01"])])
    inf = _sintetizar(audit, perfiles, listas, r)
    assert inf.resumen_fuente == "plantilla"


def test_sintetizador_sin_respuesta_usa_plantilla(audit, perfiles, listas):
    assert _sintetizar(audit, perfiles, listas, None).resumen_fuente == "plantilla"


# ---------- LLMClient (LangChain + OpenRouter) con cadenas simuladas ----------
class _Cadena:
    """Imita prompt | ChatOpenRouter.with_structured_output(include_raw=True)."""

    def __init__(self, respuestas, llamadas, modelo):
        self.respuestas, self.llamadas, self.modelo = respuestas, llamadas, modelo

    def invoke(self, mensajes):
        self.llamadas.append((self.modelo, mensajes))
        r = self.respuestas.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def _ok(parsed, costo=0.001):
    raw = SimpleNamespace(usage_metadata={"input_tokens": 100, "output_tokens": 20},
                          response_metadata={"token_usage": {"cost": costo}})
    return {"raw": raw, "parsed": parsed, "parsing_error": None}


def _cliente(audit, respuestas, respaldo="respaldo/modelo"):
    llamadas = []
    llm = LLMClient(audit, "t", enabled=True, modelo="principal/modelo", modelo_respaldo=respaldo,
                    fabrica=lambda m, s, mt: _Cadena(respuestas, llamadas, m))
    return llm, llamadas


@pytest.fixture
def sin_espera(monkeypatch):
    monkeypatch.setattr("fraudguard.llm.time.sleep", lambda s: None)


RESUMEN = ResumenLLM(selecciones=[EvidenciaSeleccionada(caso_ref="caso-0001",
                                                        evidencia_refs=["EV-C0001-METRICAS"])])


def test_cliente_devuelve_salida_y_registra_tokens_y_costo(audit):
    llm, llamadas = _cliente(audit, [_ok(RESUMEN)])
    assert llm.parse("A4", "sys", "user", ResumenLLM) == RESUMEN
    assert llamadas[0][1] == [("system", "sys"), ("human", "user")]
    fila = audit.table("llamadas_llm").iloc[-1]
    assert fila["input_tokens"] == 100 and fila["costo_usd"] == 0.001 and fila["modelo"] == "principal/modelo"


def test_uso_extrae_modelo_proveedor_y_tokens_de_razonamiento():
    from fraudguard.llm import _uso

    raw = SimpleNamespace(
        id="gen-synthetic-request",
        usage_metadata={"input_tokens": 33, "output_tokens": 9,
                        "output_token_details": {"reasoning": 4}},
        response_metadata={"model_name": "upstage/solar-mini-4-5", "provider": "Upstage",
                           "token_usage": {"cost": 0.00001}},
    )
    result = _uso(raw)
    assert result["input_tokens"] == 33 and result["output_tokens"] == 9
    assert result["reasoning_tokens"] == 4 and result["cost"] == 0.00001
    assert result["provider"] == "Upstage" and result["model_used"] == "upstage/solar-mini-4-5"
    assert result["request_id"] == "gen-synthetic-request"


def test_respuesta_con_evidencia_invalida_se_registra_y_falla_cerrado(audit):
    response = ResumenLLM(selecciones=[{"caso_ref": "caso-0001",
                                       "evidencia_refs": ["EV-C0001-METRICAS"]}])

    def factory(_model, _schema, _max_tokens):
        return _Cadena([{"raw": SimpleNamespace(usage_metadata={"input_tokens": 8, "output_tokens": 3},
                                                  response_metadata={}),
                         "parsed": response}], [], "model")

    client = LLMClient(audit, "evidence-run", enabled=True, modelo_respaldo="", fabrica=factory)
    result = client.parse("synthetic", "system", "payload", ResumenLLM,
                          validador=lambda _response: False)
    row = audit.table("llamadas_llm", "evidence-run").iloc[-1]
    assert result is None
    assert row["validez_estructural"] and not row["validez_evidencia"]
    assert row["stop_reason"] == "evidence_invalid"


def test_fabrica_openrouter_requires_parameters_privacy_and_transport_budget(monkeypatch, tmp_path):
    import langchain_openrouter
    from fraudguard.llm import fabrica_openrouter
    from fraudguard.audit import AuditLog
    from fraudguard.transport import HttpRequestBudget, BudgetedSyncTransport, invocation_scope, make_invocation
    import openrouter

    seen = {}

    class FakeChat:
        def __init__(self, **kwargs):
            seen.update(kwargs)
            self.client = openrouter.OpenRouter(api_key="sk-local-test-only")
            seen["client"] = self.client

        def with_structured_output(self, schema, **kwargs):
            seen["schema"] = schema
            seen["structured_output"] = kwargs
            return object()

    monkeypatch.setattr(langchain_openrouter, "ChatOpenRouter", FakeChat)
    budget = HttpRequestBudget(1, time.monotonic() + 10)
    invocation = make_invocation(budget, AuditLog(tmp_path / "factory.sqlite"), "run", "invoke", "A4", "model")
    with invocation_scope(invocation):
        fabrica_openrouter("upstage/solar-mini-4-5", ResumenLLM, 256)
    assert seen["openrouter_provider"]["require_parameters"] is True
    assert seen["openrouter_provider"]["allow_fallbacks"] is False
    assert seen["openrouter_provider"]["zdr"] is True
    assert seen["openrouter_provider"]["data_collection"] == "deny"
    assert seen["default_headers"]["X-OpenRouter-Metadata"] == "enabled"
    assert seen["structured_output"]["method"] == "json_schema"
    assert seen["request_timeout"] == int(config.LLM_TIMEOUT_S * 1000)
    assert seen["client"].sdk_configuration.retry_config.strategy == "none"
    assert seen["client"].sdk_configuration.client.follow_redirects is False
    assert isinstance(seen["client"].sdk_configuration.client._transport, BudgetedSyncTransport)
    assert seen["client"].sdk_configuration.client._transport.inner._pool._retries == 0
    assert seen["client"].sdk_configuration.async_client.follow_redirects is False
    assert seen["client"].sdk_configuration.async_client._transport.inner._pool._retries == 0


def test_deepseek_reasoning_low_is_supported_and_forwarded_without_call(monkeypatch):
    from langchain_openrouter import ChatOpenRouter

    model_name = "deepseek/deepseek-v4.1-flash-1017"
    monkeypatch.setattr(config, "LLM_MODEL", model_name)
    monkeypatch.setattr(config, "LLM_REASONING_EFFORT", "low")
    reasoning = config.reasoning_params(model_name)
    assert "reasoning" in ChatOpenRouter.model_fields
    assert reasoning == {"effort": "low"}
    model = ChatOpenRouter(model=model_name, openrouter_api_key="sk-local-test-only",
                           reasoning=reasoning, max_tokens=1200, max_retries=0)
    assert model._default_params["reasoning"] == {"effort": "low"}
    assert model._default_params["max_tokens"] == 1200
    assert config.reasoning_params("z-ai/glm-5.3-flash") is None


def test_deepseek_reasoning_medium_is_supported_and_forwarded_without_call(monkeypatch):
    from langchain_openrouter import ChatOpenRouter

    model_name = "deepseek/deepseek-v4.1-flash-1017"
    monkeypatch.setattr(config, "LLM_MODEL", model_name)
    monkeypatch.setattr(config, "LLM_REASONING_EFFORT", "medium")
    reasoning = config.reasoning_params(model_name)
    assert reasoning == {"effort": "medium"}
    model = ChatOpenRouter(model=model_name, openrouter_api_key="sk-local-test-only",
                           reasoning=reasoning, max_tokens=2000, max_retries=0)
    assert model._default_params["reasoning"] == {"effort": "medium"}
    assert model._default_params["max_tokens"] == 2000


def test_cliente_reintenta_y_luego_usa_respaldo(audit, sin_espera, monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 1)
    llm, llamadas = _cliente(audit, [ConnectionError("caida"), TimeoutError("lento"), _ok(RESUMEN)])
    assert llm.parse("A4", "sys", "user", ResumenLLM) == RESUMEN
    assert [m for m, _ in llamadas] == ["principal/modelo", "principal/modelo", "respaldo/modelo"]
    errores = audit.table("llamadas_llm")["error"].tolist()
    assert "principal intento 1/2" in errores[0] and "respaldo" in errores[2]


def test_limite_de_ritmo_pasa_directo_al_respaldo(audit, sin_espera, monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 2)
    llm, llamadas = _cliente(audit, [RuntimeError("429 rate limit"), _ok(RESUMEN)])
    assert llm.parse("A4", "sys", "user", ResumenLLM) == RESUMEN
    assert [m for m, _ in llamadas] == ["principal/modelo", "respaldo/modelo"]


def test_salida_invalida_no_se_acepta(audit, sin_espera, monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 0)
    invalida = {"raw": None, "parsed": None, "parsing_error": "json roto"}
    llm, _ = _cliente(audit, [invalida, dict(invalida)])
    assert llm.parse("A4", "sys", "user", ResumenLLM) is None
    assert audit.table("llamadas_llm")["stop_reason"].tolist() == ["invalida", "invalida"]


def test_todo_falla_devuelve_none_sin_respaldo(audit, sin_espera, monkeypatch):
    monkeypatch.setattr(config, "LLM_MAX_RETRIES", 1)
    llm, llamadas = _cliente(audit, [ConnectionError("a"), ConnectionError("b")], respaldo="")
    assert llm.parse("A4", "sys", "user", ResumenLLM) is None
    assert len(llamadas) == 2


def test_deshabilitado_no_llama(audit):
    llm, llamadas = _cliente(audit, [])
    llm.enabled = False
    assert llm.parse("A4", "sys", "user", ResumenLLM) is None and llamadas == []
