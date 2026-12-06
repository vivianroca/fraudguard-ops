"""Hallazgos de QA (iteración 1) documentados como pruebas `xfail`.

No rompen la suite: quedan marcados como fallos esperados hasta que se corrijan. Cuando alguien los
corrija, pytest los reportará como XPASS y se puede quitar el marcador. Ninguno de los dos pone en
riesgo el recall (ambos fallan "cerrado"), pero sí la operación.
"""
from __future__ import annotations

import time

import pytest

from qa_helpers import CLI_HIST, csv_bytes, tx
from fraudguard.agents import AgentError, IngestaAgent
from fraudguard.schemas import IngestaInput


@pytest.mark.xfail(strict=False, reason=(
    "QA-01: ingesta.py aplica dtype=str a las columnas de ID ANTES de normalizar los encabezados. Si la "
    "plataforma exporta 'CLIENTE_ID' o ' cliente_id ', el ID se lee como número y Pydantic lanza "
    "ValidationError (no AgentError): el corte no se rechaza con mensaje claro y POST /cortes responde 500 (verificado)."))
def test_qa01_encabezados_con_mayusculas_o_espacios(audit):
    crudo = csv_bytes([tx(1, CLI_HIST, 45, 0), tx(2, CLI_HIST, 55, 10)]).decode()
    encabezado, resto = crudo.split("\n", 1)
    encabezado = ",".join(f" {c.upper()} " for c in encabezado.split(","))
    try:
        ing = IngestaAgent(audit, "qa").run(IngestaInput(
            nombre_archivo="alerta.csv", contenido_csv=(encabezado + "\n" + resto).encode(),
            id_provenance="hmac_sha256_v1"))
    except AgentError:
        return  # rechazo controlado también sería aceptable
    assert ing.casos[0].cliente_id == CLI_HIST


@pytest.mark.xfail(strict=False, reason=(
    "QA-02: con un proxy corporativo (HTTPS_PROXY + NO_PROXY, configuración típica en un banco) httpx "
    "monta transportes None para los dominios excluidos y transport._assert_transport_does_not_retry "
    "bloquea toda inferencia ('Transporte HTTP no auditado (NoneType)'). Falla cerrado (la zona gris va "
    "al analista), pero el LLM queda inutilizable en esa red. Afecta el piloto de la Sección 6."))
def test_qa02_presupuesto_http_funciona_detras_de_proxy_corporativo(monkeypatch):
    openrouter = pytest.importorskip("openrouter")
    from fraudguard.transport import HttpRequestBudget, install_hard_budget

    for k in ("HTTP_PROXY", "http_proxy", "https_proxy", "no_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corporativo.local:3128")
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1,api,mlflow")
    sdk = openrouter.OpenRouter(api_key="sk-local-synthetic-only")
    install_hard_budget(sdk, HttpRequestBudget(2, time.monotonic() + 10))
