"""Trazas de los agentes en MLflow que nunca bloquean ni tumban el servicio (patrón del Lab 3).

- Las llamadas HTTP de MLflow se configuran sin reintentos y con timeout corto.
- Las trazas se exportan de forma asíncrona.
- Un hilo vigila el servidor: configura el experimento cuando MLflow responde por primera vez
  (aunque al arrancar no estuviera) y registra caídas y recuperaciones.
"""
from __future__ import annotations

import logging
import os
import threading
import time
import urllib.request
from contextlib import contextmanager

from fraudguard import config

log = logging.getLogger(__name__)

# Deben fijarse antes de importar mlflow.
os.environ.setdefault("MLFLOW_HTTP_REQUEST_MAX_RETRIES", "0")
os.environ.setdefault("MLFLOW_HTTP_REQUEST_TIMEOUT", "5")
os.environ.setdefault("MLFLOW_ENABLE_ASYNC_TRACE_LOGGING", "true")
os.environ.setdefault("MLFLOW_ASYNC_TRACE_LOGGING_RETRY_TIMEOUT", "10")

_estado = {"configurado": False, "ultimo": False, "ping": (0.0, False, "sin verificar")}
_lock = threading.Lock()
_detener = threading.Event()


def ping(max_edad_s: float = 2.0) -> tuple[bool, str | None]:
    """(disponible, motivo). Consulta /health de MLflow con timeout corto (cache breve)."""
    uri = config.MLFLOW_TRACKING_URI.rstrip("/")
    if not uri:
        return False, "MLFLOW_TRACKING_URI no configurado"
    t, ok, motivo = _estado["ping"]
    if time.monotonic() - t < max_edad_s:
        return ok, motivo
    try:
        with urllib.request.urlopen(f"{uri}/health", timeout=1.5) as r:
            ok, motivo = r.status == 200, None if r.status == 200 else f"MLflow respondió {r.status}"
    except Exception as e:  # noqa: BLE001
        ok, motivo = False, f"MLflow no disponible en {uri} ({type(e).__name__})"
    _estado["ping"] = (time.monotonic(), ok, motivo)
    return ok, motivo


def activo() -> bool:
    return _estado["configurado"]


def iniciar(intervalo_s: float = 5.0) -> None:
    verificar()
    if config.MLFLOW_TRACKING_URI:
        threading.Thread(target=_vigilar, args=(intervalo_s,), name="vigia-mlflow", daemon=True).start()


def detener() -> None:
    _detener.set()


def _vigilar(intervalo_s: float) -> None:
    while not _detener.wait(intervalo_s):
        try:
            verificar()
        except Exception as e:  # noqa: BLE001 - no registrar request/response del backend
            log.error("error verificando MLflow (%s)", type(e).__name__)


def verificar() -> None:
    try:
        ok, motivo = ping(max_edad_s=0)
    except Exception as e:  # observabilidad previa no debe impedir operación determinista
        log.warning("falló verificación de MLflow (%s)", type(e).__name__)
        return
    if _estado["configurado"]:
        if ok != _estado["ultimo"]:
            (log.info if ok else log.warning)("MLflow %s", "disponible" if ok else f"no disponible: {motivo}")
            _estado["ultimo"] = ok
        return
    if not ok:
        return
    with _lock:
        if _estado["configurado"]:
            return
        import mlflow

        try:
            mlflow.set_tracking_uri(config.MLFLOW_TRACKING_URI)
            mlflow.set_experiment(config.MLFLOW_EXPERIMENTO)
            _estado.update(configurado=True, ultimo=True)
            log.info("MLflow configurado; trazado explícito activo")
        except Exception as e:  # noqa: BLE001
            log.warning("no se pudo configurar MLflow (%s)", type(e).__name__)


@contextmanager
def span(nombre: str, activo_: bool, **entradas):
    """Span de MLflow si el trazado está activo; si no, no hace nada. Nunca lanza por MLflow."""
    if not activo_:
        yield None
        return
    try:
        import mlflow

        cm = mlflow.start_span(name=nombre)
        s = cm.__enter__()
    except Exception:  # noqa: BLE001
        yield None
        return
    try:
        safe_inputs = {k: v for k, v in entradas.items()
                       if k in {"run_id", "origen", "n_casos", "n_transacciones", "latencia_ms",
                                "agente", "modelo_solicitado", "intento", "investigation_id",
                                "resolution_run_id", "recommendation_id", "herramienta", "case_ref", "stage_count"}
                       and isinstance(v, (str, int, float, bool, type(None)))}
        if safe_inputs:
            _seguro(lambda: s.set_inputs(safe_inputs))
        yield s
    except BaseException as e:
        _seguro(lambda: cm.__exit__(type(e), e, e.__traceback__))
        raise
    else:
        _seguro(lambda: cm.__exit__(None, None, None))


def salidas(s, **valores) -> None:
    if s is not None:
        allowed = ({"estado", "n_casos", "n_transacciones", "latencia_ms", "llm_habilitado",
                         "fraud_dna_status", "fraud_dna_events", "fraud_dna_entities",
                         "fraud_dna_assessments", "fraud_dna_reason"}
                | {"fraud_network_status", "fraud_network_events", "fraud_network_customers",
                   "fraud_network_nodes", "fraud_network_edges", "fraud_network_reason",
                   "fraud_memory_status", "fraud_memory_results", "fraud_memory_source_count",
                   "investigator_status", "tool_calls", "http_requests", "logical_calls",
                   "investigation_id", "tool_status", "evidence_ref_count", "input_tokens",
                   "output_tokens", "reasoning_tokens", "cost_usd", "provider", "modelo_usado",
                   "finish_reason", "intent", "topic_count", "has_prior_context", "status",
                   "resolution_run_id", "recommendation_id",
                   "selected_refs", "rendered_findings", "response_mode", "validation_code",
                   "validation_error_type", "validation_loc", "performance_http_status",
                   "performance_stage_count", "referent_status", "group_id", "group_case_count",
                   "source_turn", "selected_tool", "parse_status", "fallback_cause"})
        safe = {k: v for k, v in valores.items()
                if (k in allowed or k.startswith("performance_metric_"))
                and isinstance(v, (str, int, float, bool, type(None)))}
        _seguro(lambda: s.set_outputs(safe))


def registrar_llm(run_id: str, agente: str, modelo_solicitado: str, intento: int, valores: dict) -> None:
    """Crea un span por intento con allowlist de metadatos, sin prompts ni respuestas."""
    if not activo():
        return
    safe = {k: v for k, v in valores.items()
            if k in {"modelo_usado", "proveedor", "input_tokens", "output_tokens", "reasoning_tokens",
                     "costo_usd", "costo_estimado_usd", "validez_estructural", "validez_evidencia",
                     "request_id", "guardrail", "latencia_ms"}
            and isinstance(v, (str, int, float, bool, type(None)))}
    try:
        import mlflow

        with mlflow.start_span(name="openrouter_inference") as span_:
            span_.set_inputs({"run_id": run_id, "agente": agente,
                              "modelo_solicitado": modelo_solicitado, "intento": intento})
            span_.set_outputs(safe)
    except Exception:  # noqa: BLE001 - la observabilidad no debe afectar al procesamiento
        log.debug("fallo menor registrando metadatos LLM en MLflow")


def _seguro(f) -> None:
    try:
        from fraudguard.investigator_performance import measure
        with measure("mlflow_export_enqueue"):
            f()
    except Exception:  # noqa: BLE001
        log.debug("fallo menor de MLflow ignorado", exc_info=True)
