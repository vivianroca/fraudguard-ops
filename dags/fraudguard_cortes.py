"""DAG fraudguard_cortes: procesa cada corte de alertas (09:00, 12:00 y 16:00, lunes a viernes).

La plataforma de monitoreo deja los reportes de corte en la bandeja. En cada corte este DAG:

1. verifica que la API esté arriba (si la base del producto no responde, falla y reintenta);
2. pide a la API procesar el siguiente corte pendiente (Ingesta → Auditor → Clasificador →
   Sintetizador; resultados en PostgreSQL y trazas en MLflow);
3. resume el resultado: cuántos casos van al analista y si hay posible fraude.

La lógica vive en la API (`POST /cortes/siguiente`): Airflow sólo programa, reintenta y deja
historial. Así la imagen de Airflow es la oficial, sin dependencias del producto.

Para la demo se puede disparar a mano con varios cortes seguidos:

    airflow dags trigger fraudguard_cortes -c '{"n_cortes": 3}'
"""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from datetime import timedelta

import pendulum
from airflow.exceptions import AirflowSkipException
from airflow.sdk import Param, dag, get_current_context, task

API = os.getenv("FRAUDGUARD_API_URL", "http://api:8000")
API_TOKEN = os.getenv("FRAUDGUARD_API_TOKEN_AIRFLOW", "")
log = logging.getLogger(__name__)


def _llamar(metodo: str, ruta: str, timeout: float = 30):
    req = urllib.request.Request(f"{API}{ruta}", method=metodo)
    if ruta != "/health":
        if not API_TOKEN:
            raise RuntimeError("FRAUDGUARD_API_TOKEN_AIRFLOW no está configurado")
        req.add_header("Authorization", f"Bearer {API_TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        detalle = e.read().decode(errors="replace")[:500]
        raise RuntimeError(f"{metodo} {ruta} → {e.code}: {detalle}") from None


@dag(
    dag_id="fraudguard_cortes",
    description="Triaje multiagente de cada corte de alertas de volumen transaccional",
    schedule="0 9,12,16 * * 1-5",
    start_date=pendulum.datetime(2026, 12, 1, tz="America/Guatemala"),
    catchup=False,
    max_active_runs=1,
    default_args={"retries": 2, "retry_delay": timedelta(seconds=30)},
    params={"n_cortes": Param(1, type="integer", minimum=1, maximum=15,
                              description="Cortes pendientes a procesar en esta corrida")},
    tags=["fraudguard", "cortes"],
)
def fraudguard_cortes():
    @task
    def verificar_api() -> dict:
        salud = _llamar("GET", "/health", timeout=15)
        if not salud["base_datos"]:
            raise RuntimeError(f"Base del producto no disponible: {salud['motivos']}")
        if salud["estado"] != "ok":
            log.warning("API degradada: %s", salud["motivos"])
        return salud

    @task(execution_timeout=timedelta(minutes=15))
    def procesar_cortes(salud: dict) -> list[dict]:
        n = int(get_current_context()["params"]["n_cortes"])
        resultados = []
        for _ in range(n):
            r = _llamar("POST", "/cortes/siguiente?origen=airflow", timeout=300)
            if r is None:
                break
            log.info("Corte %s (%s): %s en %.1f s, %d casos al analista", r["id_alerta"], r["archivo"],
                     r["dictamen_reporte"], r["latencia_s"], r["casos_escalados"])
            resultados.append(r)
        if not resultados:
            raise AirflowSkipException("No hay cortes pendientes en la bandeja")
        return resultados

    @task
    def resumir(resultados: list[dict]) -> dict:
        fraude = [r["id_alerta"] for r in resultados
                  if r["conteo_por_categoria"].get("Posible Fraude Confirmado", 0) > 0]
        resumen = {
            "cortes": len(resultados),
            "casos_al_analista": sum(r["casos_escalados"] for r in resultados),
            "latencia_max_s": max(r["latencia_s"] for r in resultados),
            "cortes_con_posible_fraude": fraude,
        }
        if resumen["latencia_max_s"] > 120:
            log.warning("Un corte superó la meta de 2 minutos: %.1f s", resumen["latencia_max_s"])
        log.info("Resumen: %s", resumen)
        return resumen

    resumir(procesar_cortes(verificar_api()))


fraudguard_cortes()


@dag(
    dag_id="fraudguard_monitoreo_diario",
    description="Registra en MLflow los KPIs operativos del día (latencia, filtrado de FP, correcciones, costo LLM)",
    schedule="30 17 * * 1-5",
    start_date=pendulum.datetime(2026, 12, 1, tz="America/Guatemala"),
    catchup=False,
    default_args={"retries": 2, "retry_delay": timedelta(minutes=1)},
    tags=["fraudguard", "monitoreo"],
)
def fraudguard_monitoreo_diario():
    @task
    def registrar_kpis() -> dict:
        r = _llamar("POST", "/metricas/registrar", timeout=60)
        log.info("KPIs registrados en MLflow: %s", r)
        return r

    registrar_kpis()


fraudguard_monitoreo_diario()
