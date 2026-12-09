"""API de FraudGuard Ops (FastAPI).

Los cortes llegan de tres formas: Airflow pide el siguiente corte pendiente de la bandeja
(`POST /cortes/siguiente`), un usuario procesa uno de la bandeja (`POST /cortes/bandeja/{archivo}`) o
sube un CSV (`POST /cortes`). La API sólo valida y traduce errores; la lógica vive en los agentes.

El servicio no depende de MLflow ni del LLM: sin MLflow no hay trazas y se usa la copia local del
modelo; sin LLM la zona gris pasa al analista. `GET /health` lo informa como "degradado".
"""
from __future__ import annotations

import json
import logging
import re
import hashlib
import hmac
import threading
import asyncio
import traceback
import uuid
from datetime import datetime, timezone
from urllib.parse import quote
from contextlib import asynccontextmanager
from typing import Literal, Optional

import pandas as pd
from fastapi import BackgroundTasks, Depends, FastAPI, File, HTTPException, Path, Query, UploadFile
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, inspect, select

from fraudguard import __version__, config, observabilidad, risk_model
from fraudguard.agents import AgentError
from fraudguard.audit import (AuditLog, casos, decisiones_analista, ejecuciones, llamadas_llm, now,
                              pasos_agente, revisiones_analista, solicitudes_http_llm)
from fraudguard.auth import Principal, allow, principal
from fraudguard.orchestrator import PersistenceError, run_pipeline
from fraudguard.investigator_performance import (PerformanceCollector, activate as activate_performance,
    deactivate as deactivate_performance, emit as emit_performance)
from fraudguard.schemas import (FraudMemorySearchRequest, InvestigationCompareRequest, InvestigationRequest,
                                InvestigationUnifiedRequest,
                                InvestigationResponse, ResolutionAction, ResolutionRecommendation,
                                ResolutionGroupCompareRequest,
                                ResolutionHumanReviewRequest,
                                ResolutionRecommendationListResponse, ResolutionRun, ResolutionRunListItem, ResolutionRunListResponse,
                                ResolutionRunStartRequest, ResolutionRunSummary, ResolutionRunView, ResolutionStatus)

log = logging.getLogger("fraudguard.api")
ARCHIVO_VALIDO = re.compile(r"^alerta_\d{8}_\d{4}\.csv$")
_lock_bandeja = threading.Lock()
_resolution_start_lock = threading.Lock()
_resolution_start_inflight: set[tuple[str, str]] = set()


@asynccontextmanager
async def lifespan(_: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    AuditLog()  # crea el esquema si no existe
    from fraudguard.configuration_store import create_schema as create_configuration_schema, ensure_bootstrap
    config_engine = _audit().engine
    try:
        create_configuration_schema(config_engine)
        ensure_bootstrap(config_engine)
        if config.INVESTIGATOR_ENABLED:
            from fraudguard.investigator_store import create_schema as create_investigator_schema
            create_investigator_schema(config_engine)
    finally:
        config_engine.dispose()
    if config.RESOLUTION_ENABLED:
        # Only additive, isolated Resolution tables; operational tables are untouched.
        from fraudguard.resolution_store import create_schema
        create_schema(AuditLog().engine)
        from fraudguard.human_review_store import create_schema as create_human_review_schema
        create_human_review_schema(AuditLog().engine)
    observabilidad.iniciar()
    if risk_model.DETAIL_PATH.exists():
        log.info("modelo de riesgo: %s", risk_model.version())
    yield
    observabilidad.detener()


app = FastAPI(
    title="FraudGuard Ops",
    version=__version__,
    description="Triaje multiagente de alertas de volumen transaccional: reglas y modelo de riesgo "
                "deterministas, LLM (LangChain + OpenRouter) sólo en la zona gris y revisión humana.",
    lifespan=lifespan,
)


class InvestigatorPerformanceMiddleware:
    """Capture request timing and FastAPI serialization without observing payloads."""

    def __init__(self, application):
        self.application = application

    async def __call__(self, scope, receive, send):
        if (scope.get("type") != "http" or scope.get("method") != "POST"
                or scope.get("path") != "/investigations/unified"):
            await self.application(scope, receive, send)
            return
        collector = PerformanceCollector()
        token = activate_performance(collector)

        async def timed_send(message):
            if message.get("type") == "http.response.start":
                collector.http_status = int(message.get("status", 0)) or None
                collector.record_since_mark("response_model_ready", "fastapi_response_serialization")
            with collector.span("asgi_send"):
                await send(message)

        try:
            with collector.span("api_request_total"):
                await self.application(scope, receive, timed_send)
        finally:
            emit_performance(collector)
            deactivate_performance(token)


app.add_middleware(InvestigatorPerformanceMiddleware)


# ------------------------------------------------------------------ esquemas
class Salud(BaseModel):
    estado: Literal["ok", "degradado"]
    version: str
    datos: Literal["ieee-cis", "demo sintética"]
    base_datos: bool
    mlflow: bool
    llm: bool
    modelo_llm: Optional[str]
    modelo_riesgo: str
    motivos: list[str]


class ResumenCorte(BaseModel):
    run_id: str
    id_alerta: str
    corte: str
    archivo: str
    latencia_s: float
    dictamen_reporte: str
    conteo_por_categoria: dict[str, int]
    casos_escalados: int
    resumen_fuente: str
    llm_habilitado: bool


class DecisionCaso(BaseModel):
    cliente_id: str
    decision_analista: Literal["Sin Anomalía (Falso Positivo)", "Requiere Seguimiento Menor",
                               "Posible Fraude Confirmado"]
    comentario: str = ""


class Revision(BaseModel):
    # Compatibilidad con clientes antiguos; nunca se usa como identidad autorizante.
    analista: Optional[str] = Field(default=None, max_length=80, exclude=True)
    segundos: float = Field(ge=0, description="Tiempo que tomó revisar el reporte")
    inicio: Optional[str] = None
    decisiones: list[DecisionCaso] = Field(
        default_factory=list,
        description="Sólo los casos que el analista corrige o confirma uno a uno; el resto se aprueba "
                    "en bloque con la categoría del sistema.")


# ------------------------------------------------------------------ utilidades
def _audit() -> AuditLog:
    return AuditLog()


def _indice_bandeja() -> pd.DataFrame:
    p = config.REPORTS_DIR / "_indice_reportes.csv"
    if p.exists():
        idx = pd.read_csv(p)
    else:
        idx = pd.DataFrame({"archivo": sorted(f.name for f in config.REPORTS_DIR.glob("alerta_*.csv"))})
        idx["corte"] = idx["archivo"].str.extract(r"_(\d{2})(\d{2})\.csv$").apply(lambda r: f"{r[0]}:{r[1]}", axis=1)
    return idx.sort_values("archivo").reset_index(drop=True)


def _procesados(audit: AuditLog) -> set[str]:
    rows = audit.query(select(ejecuciones.c.archivo).where(ejecuciones.c.estado == "completado"))
    return {r["archivo"] for r in rows}


def _resumen(res) -> ResumenCorte:
    inf = res.informe
    return ResumenCorte(
        run_id=res.run_id, id_alerta=inf.id_alerta, corte=inf.corte, archivo=res.ingesta.id_alerta,
        latencia_s=round(res.latencia_s, 2), dictamen_reporte=inf.dictamen_reporte,
        conteo_por_categoria=inf.conteo_por_categoria,
        casos_escalados=sum(d.escalado_humano for d in res.clasificacion.dictamenes),
        resumen_fuente=inf.resumen_fuente, llm_habilitado=res.llm_habilitado)


def _procesar(archivo: str, contenido: bytes, corte: Optional[str], origen: str, id_provenance="raw") -> ResumenCorte:
    try:
        res = run_pipeline(archivo, contenido, corte_declarado=corte, origen=origen, id_provenance=id_provenance)
    except PersistenceError as e:
        raise HTTPException(503, str(e)) from e
    except AgentError as e:
        raise HTTPException(422, f"Corte rechazado: {e}") from e
    r = _resumen(res)
    r.archivo = archivo
    return r


def _provenance_report(fila: pd.Series) -> str:
    if config.DEMO:
        return "demo_legacy_v0"
    provenance = fila.get("id_provenance")
    if provenance not in {"hmac_sha256_v1", "sha256_legacy_v0"}:
        raise HTTPException(409, "El índice de reportes no declara procedencia de IDs; requiere migración coordinada")
    return str(provenance)


def _fila_ejecucion(row: dict) -> dict:
    row = dict(row)
    if row.get("conteo_por_categoria"):
        row["conteo_por_categoria"] = json.loads(row["conteo_por_categoria"])
    row.pop("informe_markdown", None)
    return row


def _attach_dataset_lineage(rows: list[dict], audit: AuditLog) -> list[dict]:
    """Attach the safe provenance contract when an imported run has lineage."""
    run_ids = {str(row.get("run_id")) for row in rows if row.get("run_id")}
    if not run_ids or "unified_dataset_lineage" not in set(inspect(audit.engine).get_table_names()):
        return rows
    from fraudguard.unified_dataset import serialize_lineage, unified_dataset_lineage
    with audit.engine.connect() as connection:
        lineage_rows = connection.execute(select(unified_dataset_lineage).where(
            unified_dataset_lineage.c.operational_run_id.in_(run_ids))).mappings().all()
    by_run = {item["operational_run_id"]: serialize_lineage(dict(item)) for item in lineage_rows}
    for row in rows:
        if row.get("run_id") in by_run:
            row["dataset"] = by_run[row["run_id"]]
    return rows


def _fila_caso(row: dict) -> dict:
    row = dict(row)
    row.pop("id", None)
    for k in ("reglas_activadas", "hallazgos", "metricas"):
        if row.get(k):
            row[k] = json.loads(row[k])
    return row


# ------------------------------------------------------------------ salud
@app.get("/auth/session", tags=["autenticación"])
def authenticated_session(user: Principal = Depends(principal)):
    """Expose only the role resolved from the authenticated bearer, never its token or subject."""
    return {"role": user.role}


@app.get("/health", response_model=Salud, tags=["operación"])
def health():
    motivos = []
    try:
        _audit().query(select(func.count()).select_from(ejecuciones))
        db = True
    except Exception as e:  # noqa: BLE001
        db, _ = False, motivos.append(f"base de datos: {type(e).__name__}")
    ml_ok, ml_motivo = observabilidad.ping()
    if not ml_ok:
        motivos.append(ml_motivo or "MLflow no disponible")
    llm = config.llm_enabled()
    if not llm:
        if config.LLM_MODE == "off":
            motivos.append("LLM deshabilitado explícitamente (FRAUDGUARD_LLM=off): la zona gris pasa al analista")
        elif not config.OPENROUTER_API_KEY:
            motivos.append("LLM no disponible (OPENROUTER_API_KEY no configurada): la zona gris pasa al analista")
        else:
            motivos.append("LLM no disponible por configuración: la zona gris pasa al analista")
    version = risk_model.version()
    if "copia local" in version or "local (data_prep)" in version:
        motivos.append("modelo de riesgo desde copia local, no desde el Model Registry")
    return Salud(estado="ok" if db and ml_ok and llm else "degradado", version=__version__,
                 datos="demo sintética" if config.DEMO else "ieee-cis", base_datos=db, mlflow=ml_ok, llm=llm,
                 modelo_llm=config.LLM_MODEL if llm else None, modelo_riesgo=version, motivos=motivos)


# ------------------------------------------------------------------ cortes
@app.get("/bandeja", tags=["cortes"], dependencies=[Depends(allow("analista", "administrador"))])
def bandeja(pendientes: bool = False):
    """Reportes de corte que dejó la plataforma de monitoreo (simulada) y si ya se procesaron."""
    idx = _indice_bandeja()
    hechos = _procesados(_audit())
    idx["procesado"] = idx["archivo"].isin(hechos)
    if pendientes:
        idx = idx[~idx["procesado"]]
    return {"total": int(len(idx)), "reportes": idx[["archivo", "corte", "procesado"]].to_dict(orient="records")}


@app.post("/cortes/siguiente", response_model=Optional[ResumenCorte], tags=["cortes"],
          dependencies=[Depends(allow("servicio_airflow", "administrador"))])
def procesar_siguiente(origen: str = Query("airflow", max_length=32)):
    """Procesa el siguiente corte pendiente de la bandeja (lo llama Airflow en cada corte).
    Devuelve null si no hay pendientes."""
    with _lock_bandeja:
        idx = _indice_bandeja()
        pend = idx[~idx["archivo"].isin(_procesados(_audit()))]
        if pend.empty:
            return None
        fila = pend.iloc[0]
        ruta = config.REPORTS_DIR / fila["archivo"]
        return _procesar(fila["archivo"], ruta.read_bytes(), fila.get("corte"), origen,
                         _provenance_report(fila))


@app.post("/cortes/bandeja/{archivo}", response_model=ResumenCorte, tags=["cortes"],
          dependencies=[Depends(allow("analista", "administrador"))])
def procesar_de_bandeja(archivo: str, origen: str = Query("manual", max_length=32)):
    if not ARCHIVO_VALIDO.match(archivo) or not (config.REPORTS_DIR / archivo).exists():
        raise HTTPException(404, f"No existe {archivo} en la bandeja")
    idx = _indice_bandeja().set_index("archivo")
    corte = idx.loc[archivo, "corte"] if archivo in idx.index else None
    return _procesar(archivo, (config.REPORTS_DIR / archivo).read_bytes(), corte, origen,
                     _provenance_report(idx.loc[archivo]) if archivo in idx.index else
                     ("demo_legacy_v0" if config.DEMO else "raw"))


@app.post("/cortes", response_model=ResumenCorte, tags=["cortes"],
          dependencies=[Depends(allow("analista", "administrador"))])
async def subir_corte(archivo: UploadFile = File(...), corte: Optional[Literal["09:00", "12:00", "16:00"]] = None):
    """Sube un CSV de corte y lo procesa. Archivos inválidos se rechazan con 422 (Agente 1)."""
    contenido = await archivo.read()
    if len(contenido) > 20 * 1024 * 1024:
        raise HTTPException(413, "El archivo supera 20 MB")
    from starlette.concurrency import run_in_threadpool
    return await run_in_threadpool(_procesar, archivo.filename or "corte.csv", contenido, corte, "carga")


# ------------------------------------------------------------------ alertas y casos
@app.get("/alertas", tags=["alertas"], dependencies=[Depends(allow("analista", "administrador"))])
def listar_alertas(limite: int = Query(50, ge=1, le=500), estado: Optional[str] = None):
    q = select(ejecuciones).order_by(ejecuciones.c.inicio.desc()).limit(limite)
    if estado:
        q = q.where(ejecuciones.c.estado == estado)
    audit = _audit()
    return _attach_dataset_lineage([_fila_ejecucion(r) for r in audit.query(q)], audit)


@app.get("/alertas/{run_id}", tags=["alertas"], dependencies=[Depends(allow("analista", "administrador"))])
def detalle_alerta(run_id: str, solo_escalados: bool = False):
    audit = _audit()
    filas = audit.query(select(ejecuciones).where(ejecuciones.c.run_id == run_id))
    if not filas:
        raise HTTPException(404, "Ejecución no encontrada")
    q = select(casos).where(casos.c.run_id == run_id).order_by(casos.c.id.asc())
    filas_caso = audit.query(q)
    orden = {config.CAT_FRAUDE: 0, config.CAT_SEGUIMIENTO: 1, config.CAT_FP: 2}
    filas_caso.sort(key=lambda c: (orden.get(c["categoria"], 99), c["prioridad"] != "Alta",
                                  -(c["score_modelo"] or 0), c["id"]))
    lista = []
    for index, raw in enumerate(filas_caso, start=1):
        row = _fila_caso(raw)
        row["case_ref"] = f"CASE-{index:04d}"
        if not solo_escalados or row["escalado_humano"]:
            lista.append(row)
    audit_row = _attach_dataset_lineage([_fila_ejecucion(filas[0])], audit)[0]
    return {**audit_row, "casos": lista}


@app.get("/alertas/{run_id}/informe", response_class=PlainTextResponse, tags=["alertas"],
         dependencies=[Depends(allow("analista", "administrador"))])
def informe(run_id: str):
    filas = _audit().query(select(ejecuciones.c.informe_markdown).where(ejecuciones.c.run_id == run_id))
    if not filas or not filas[0]["informe_markdown"]:
        raise HTTPException(404, "Informe no disponible")
    return filas[0]["informe_markdown"]


@app.get("/clientes/{cliente_id}/casos", tags=["alertas"],
         dependencies=[Depends(allow("analista", "administrador"))])
def historial_cliente(cliente_id: str):
    """Todas las veces que el cliente apareció en un corte, con el dictamen y la decisión del analista."""
    audit = _audit()
    lista = [_fila_caso(r) for r in audit.query(
        select(casos).where(casos.c.cliente_id == cliente_id).order_by(casos.c.id_alerta))]
    if not lista:
        raise HTTPException(404, "El cliente no aparece en ningún corte procesado")
    dec = {(d["run_id"]): d for d in audit.query(
        select(decisiones_analista).where(decisiones_analista.c.cliente_id == cliente_id))}
    for c in lista:
        d = dec.get(c["run_id"])
        c["decision_analista"] = d["decision_analista"] if d else None
    return lista


# ------------------------------------------------------------------ revisión humana
@app.post("/alertas/{run_id}/revision", tags=["revisión humana"],
          dependencies=[Depends(allow("analista", "administrador"))])
def registrar_revision(run_id: str, rev: Revision, user: Principal = Depends(allow("analista", "administrador"))):
    """El analista cierra la revisión del reporte. Los casos que no envía se aprueban en bloque con la
    categoría del sistema. Las decisiones quedan como etiquetas para evaluar y reentrenar."""
    audit = _audit()
    filas = audit.query(select(casos.c.cliente_id, casos.c.categoria, casos.c.id_alerta)
                        .where(casos.c.run_id == run_id))
    if not filas:
        raise HTTPException(404, "Ejecución sin casos")
    sistema = {f["cliente_id"]: f["categoria"] for f in filas}
    desconocidos = {d.cliente_id for d in rev.decisiones} - set(sistema)
    if desconocidos:
        raise HTTPException(422, f"Clientes que no están en el reporte: {sorted(desconocidos)[:5]}")
    if audit.query(select(revisiones_analista.c.run_id).where(revisiones_analista.c.run_id == run_id)):
        raise HTTPException(409, "La revisión ya fue registrada y no puede modificarse")
    manual = {d.cliente_id: d for d in rev.decisiones}
    decisiones = [{"cliente_id": cid, "categoria_sistema": cat,
                   "decision_analista": manual[cid].decision_analista if cid in manual else cat,
                   "comentario": manual[cid].comentario if cid in manual else "aprobado en bloque"}
                  for cid, cat in sistema.items()]
    audit.registrar_revision(run_id, filas[0]["id_alerta"], user.subject, rev.inicio or now(), rev.segundos,
                             decisiones)
    corr = sum(d["decision_analista"] != d["categoria_sistema"] for d in decisiones)
    return {"run_id": run_id, "casos": len(decisiones), "revisados_uno_a_uno": len(manual), "correcciones": corr}


# ------------------------------------------------------------------ Fraud Resolution (read-only API)
def _resolution_engine():
    if not config.RESOLUTION_ENABLED:
        raise HTTPException(404, "Fraud Resolution no está habilitado")
    from fraudguard.resolution_store import schema_available
    audit = _audit()
    if not schema_available(audit.engine):
        raise HTTPException(503, "Almacenamiento de Fraud Resolution no está inicializado")
    return audit, audit.engine


def _resolution_run_access(resolution_run_id: str, user: Principal):
    audit, engine = _resolution_engine()
    from fraudguard.resolution_store import get_run
    run = get_run(engine, resolution_run_id)
    if run is None:
        raise HTTPException(404, "Ejecución experimental no encontrada")
    if user.role != "administrador" and run.owner_ref != user.subject:
        raise HTTPException(404, "Ejecución experimental no encontrada")
    # A recommendation cannot grant visibility to an operational run no longer present.
    if not audit.query(select(ejecuciones.c.run_id).where(
            ejecuciones.c.run_id == run.operational_run_id)):
        raise HTTPException(404, "Ejecución experimental no encontrada")
    return audit, engine, run


def _resolution_failure_diagnostic(exc: Exception, stage: str) -> dict[str, str | int]:
    frames = traceback.extract_tb(exc.__traceback__) if exc.__traceback__ else []
    frame = frames[-1] if frames else None
    filename = frame.filename.rsplit("/", 1)[-1][:96] if frame else "unknown"
    function = frame.name[:96] if frame else "unknown"
    line = int(frame.lineno) if frame else 0
    candidate = getattr(exc, "code", None)
    code = candidate if isinstance(candidate, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", candidate) else type(exc).__name__.lower()
    return {"error_type": type(exc).__name__[:80], "error_code": code[:80],
        "failure_stage": stage[:80], "failure_file": filename,
        "failure_function": function, "failure_line": line,
        "failure_location": f"{filename}:{line}"}


def _mark_resolution_failed(engine, resolution_run_id: str,
                            diagnostic: dict[str, str | int]) -> bool:
    from fraudguard.resolution_store import get_run, update_run
    current = get_run(engine, resolution_run_id)
    if current is None or current.status not in {"CREATED", "RUNNING"}:
        return False
    metrics = {**current.performance_metrics,
        "failure_error_type": diagnostic["error_type"],
        "failure_code": diagnostic["error_code"],
        "failure_stage": diagnostic["failure_stage"],
        "failure_location": diagnostic["failure_location"]}
    failed = current.model_copy(update={"status": "FAILED", "finished_at": datetime.now(timezone.utc),
        "error_count": max(current.error_count, current.eligible_cases-current.processed_cases),
        "performance_metrics": metrics})
    update_run(engine, failed)
    return True


def _resolution_run_view(run: ResolutionRun) -> ResolutionRunView:
    return ResolutionRunView.model_validate(run.model_dump(exclude={
        "owner_ref", "source_fingerprint", "policy_snapshot", "configuration_snapshot"}))


def _check_resolution_response_size(value) -> None:
    def jsonable(item):
        if hasattr(item, "model_dump"):
            return jsonable(item.model_dump(mode="json"))
        if isinstance(item, dict):
            return {key: jsonable(value) for key, value in item.items()}
        if isinstance(item, (list, tuple)):
            return [jsonable(value) for value in item]
        return item
    value = jsonable(value)
    payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > config.RESOLUTION_MAX_RESULT_BYTES:
        raise HTTPException(413, "La respuesta experimental supera el límite; reduzca el tamaño de página")


@app.get("/resolution/runs", response_model=ResolutionRunListResponse, tags=["fraud resolution"])
def listar_resolution_runs(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
                           operational_run_id: Optional[str] = Query(
                               default=None, min_length=12, max_length=32, pattern=r"^[a-f0-9]{12,32}$"),
                           status: Optional[ResolutionStatus] = None,
                           user: Principal = Depends(allow("analista", "administrador"))):
    audit, engine = _resolution_engine()
    if operational_run_id and not audit.query(select(ejecuciones.c.run_id).where(
            ejecuciones.c.run_id == operational_run_id)):
        raise HTTPException(404, "Ejecución operativa no encontrada")
    from fraudguard.resolution_store import list_runs
    owner = None if user.role == "administrador" else user.subject
    rows, total = list_runs(engine, owner_ref=owner, operational_run_id=operational_run_id,
                            status=status, limit=limit, offset=offset)
    list_fields = {"resolution_run_id", "operational_run_id", "status", "started_at", "finished_at",
                   "eligible_cases", "processed_cases", "recommendation_count", "shadow_mode"}
    response = {"items": [ResolutionRunListItem.model_validate(row.model_dump(include=list_fields)) for row in rows], "limit": limit,
                "offset": offset, "total": total}
    _check_resolution_response_size(response)
    return response


@app.get("/resolution/capabilities", tags=["fraud resolution"])
def resolution_capabilities(user: Principal = Depends(allow("analista", "administrador"))):
    """Expose safe feature availability and bounded runtime limits, never credentials."""
    from fraudguard.configuration_store import active_configuration
    effective_resolution = active_configuration(_audit().engine)["payload"]["resolution"]
    return {"enabled": bool(config.RESOLUTION_ENABLED), "shadow_mode_required": True,
        "deterministic_start_available": bool(config.RESOLUTION_ENABLED),
        "generative_start_available": _resolution_generative_available(user.role),
        "generative_requires_administrator": True,
        "max_cases": config.RESOLUTION_MAX_CASES_PER_RUN,
        "max_cost_usd_per_run": effective_resolution["max_cost_usd"],
        "max_output_tokens": effective_resolution["max_output_tokens"],
        "deadline_seconds": effective_resolution["deadline_seconds"],
        "profiles": ["STRICT", "BALANCED", "FLEXIBLE", "CUSTOM"]}


def _resolution_generative_available(role: str) -> bool:
    return bool(config.RESOLUTION_ENABLED and role == "administrador" and config.llm_enabled()
                and config.OPENROUTER_API_KEY)


def _new_resolution_run(*, resolution_run_id: str, operational_run_id: str, owner_ref: str,
                        eligible_cases: int, policy_profile: str, policy_overrides: dict,
                        execution_mode: str,
                        configuration_snapshot: dict, configuration_version: str) -> ResolutionRun:
    from fraudguard.resolution_evidence import COMPONENT_VERSION
    from fraudguard.resolution_policy import build_policy_snapshot
    configured_thresholds = configuration_snapshot.get("policy", {}).get("custom_thresholds", {})
    overrides = ({**configured_thresholds, **(policy_overrides or {})}
                 if policy_profile == "CUSTOM" else policy_overrides)
    policy = build_policy_snapshot(actor_ref=owner_ref, profile=policy_profile, overrides=overrides)
    limits = configuration_snapshot["resolution"]
    return ResolutionRun.model_validate({
        "resolution_run_id": resolution_run_id, "operational_run_id": operational_run_id,
        "owner_ref": owner_ref, "status": "CREATED", "started_at": datetime.now(timezone.utc),
        "finished_at": None, "eligible_cases": eligible_cases, "processed_cases": 0,
        "recommendation_count": 0, "abstention_count": 0, "error_count": 0,
        "component_version": COMPONENT_VERSION, "policy_version": policy.policy_version,
        "config_version": configuration_version or config.RESOLUTION_CONFIG_VERSION,
        "trace_id": uuid.uuid4().hex, "policy_snapshot": policy,
        "configuration_snapshot": configuration_snapshot,
        "performance_metrics": {
            "execution_mode": execution_mode, "requested_model": configuration_snapshot["models"]["resolution"],
            "requested_provider": "openrouter", "policy_profile": policy_profile,
            "configuration_version": configuration_version or config.RESOLUTION_CONFIG_VERSION,
            "limit_max_logical_calls": float(limits["max_logical_calls"]),
            "limit_max_http_requests": float(limits["max_http_requests"]),
            "limit_max_tool_calls": float(limits["max_tool_calls"]),
            "limit_max_iterations": float(limits["max_iterations"]),
            "limit_max_output_tokens": float(limits["max_output_tokens"]),
            "limit_max_input_bytes": float(limits["max_input_bytes"]),
            "limit_deadline_seconds": float(limits["deadline_seconds"]),
            "limit_max_cost_usd": float(limits["max_cost_usd"]),
            "limit_max_cases_per_batch": float(limits["max_cases_per_batch"]),
            "selection_mode": limits.get("generative_selection_mode", "LIMITED"),
            "limit_max_selected_cases": float(limits.get("max_selected_cases",
                limits["max_cases_per_batch"]))},
        "shadow_mode": True})


@app.get("/resolution/rule-catalog", tags=["fraud resolution"])
def resolution_rule_catalog(user: Principal = Depends(allow("analista", "administrador"))):
    """Read-only presentation names from the existing operational rule catalog."""
    try:
        catalog = json.loads(config.RULES_PATH.read_text(encoding="utf-8")).get("reglas", {})
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "El catálogo de reglas no está disponible") from exc
    return {"rules": [{"rule_id": rule_id, "name": str(value.get("nombre", rule_id)),
                       "critical": bool(value.get("dura", False))}
                      for rule_id, value in sorted(catalog.items()) if isinstance(value, dict)]}


def _resolution_start_background(resolution_run_id: str, operational_run_id: str, owner_ref: str,
                                 policy_profile: str, policy_overrides: dict,
                                 execution_mode: str, configuration_snapshot: dict,
                                 configuration_version: str) -> None:
    key = (operational_run_id, owner_ref)
    stage = "background_import"
    try:
        from fraudguard.resolution_agent import ResolutionAgent
        from fraudguard.resolution_store import persist_execution_event
        audit = _audit()
        def event_sink(event):
            enriched = {**event, "resolution_run_id": resolution_run_id,
                        "operational_run_id": operational_run_id}
            try:
                persist_execution_event(audit.engine, enriched)
            except Exception as persist_error:
                # A failed pre-send audit event must block the provider handoff. Later diagnostic
                # event failures are logged safely while deterministic fallback is preserved.
                log.error("resolution_event_persist_failed id=%s event=%s error_type=%s",
                    resolution_run_id, event.get("event"), type(persist_error).__name__)
                if event.get("event") == "http_transport" and event.get("transport_event") == "http_request_emitted":
                    raise
        async def execute_with_snapshot():
            nonlocal stage
            from fraudguard.runtime_configuration import use as use_configuration
            stage = "configuration_context"
            with use_configuration(configuration_snapshot, configuration_version):
                stage = "agent_initialization"
                agent = ResolutionAgent(engine=audit.engine, audit=audit, event_sink=event_sink)
                stage = "resolution_engine"
                return await agent.execute(
                    operational_run_id=operational_run_id, owner_ref=owner_ref,
                    resolution_run_id=resolution_run_id, policy_profile=policy_profile,
                    policy_overrides=policy_overrides,
                    planner_case_refs=set() if execution_mode == "deterministic" else None)
        asyncio.run(execute_with_snapshot())
    except Exception as exc:
        # Locations are source basenames/function/line; raw messages and payloads stay private.
        diagnostic = _resolution_failure_diagnostic(exc, stage)
        log.error("resolution_background_execution_failed id=%s error_type=%s code=%s stage=%s location=%s",
            resolution_run_id, diagnostic["error_type"], diagnostic["error_code"],
            diagnostic["failure_stage"], diagnostic["failure_location"])
        try:
            if "audit" not in locals():
                audit = _audit()
            persisted = _mark_resolution_failed(audit.engine, resolution_run_id, diagnostic)
            if persisted:
                from fraudguard.resolution_store import persist_execution_event
                event = {"event": "resolution_background_failed", "timestamp": now(),
                    "resolution_run_id": resolution_run_id, "operational_run_id": operational_run_id,
                    "error_type": diagnostic["error_type"], "original_exception_type": diagnostic["error_type"],
                    "reason_code": diagnostic["error_code"], "technical_reason": diagnostic["failure_location"],
                    "stage": diagnostic["failure_stage"], **diagnostic}
                if "event_sink" in locals():
                    event_sink(event)
                else:
                    persist_execution_event(audit.engine, event)
        except Exception as event_error:
            log.error("resolution_background_failure_persist_failed id=%s error_type=%s",
                      resolution_run_id, type(event_error).__name__)
    finally:
        with _resolution_start_lock:
            _resolution_start_inflight.discard(key)


@app.post("/resolution/runs/start", status_code=202, tags=["fraud resolution"])
def start_resolution_from_workspace(req: ResolutionRunStartRequest, background_tasks: BackgroundTasks,
        user: Principal = Depends(allow("analista", "administrador"))):
    """Queue one explicit, non-blocking, shadow-only run; no schedule or operational writes."""
    if not config.RESOLUTION_ENABLED:
        raise HTTPException(404, "Fraud Resolution no está habilitado")
    if config.RESOLUTION_SHADOW_MODE is not True or req.shadow_mode is not True:
        raise HTTPException(409, "Shadow Mode es obligatorio")
    if req.execution_mode == "generative" and not _resolution_generative_available(user.role):
        raise HTTPException(403, "La ejecución generativa no está habilitada para esta sesión")
    audit = _audit()
    with audit.engine.connect() as conn:
        operational = conn.execute(select(ejecuciones.c.estado, ejecuciones.c.n_casos).where(
            ejecuciones.c.run_id == req.operational_run_id)).first()
    if operational is None or operational.estado != "completado":
        raise HTTPException(404, "La ejecución operativa no está disponible o no está completada")
    from fraudguard.configuration_store import active_configuration
    active_configuration_view = active_configuration(audit.engine)
    runtime_payload = active_configuration_view["payload"]
    selected_policy_profile = req.policy_profile or runtime_payload["policy"]["default_profile"]
    if not 1 <= int(operational.n_casos or 0) <= config.RESOLUTION_MAX_CASES_PER_RUN:
        raise HTTPException(422, "La población supera los límites configurados de Resolution")
    from fraudguard.resolution_store import active_run_exists
    owner = None if user.role == "administrador" else user.subject
    with _resolution_start_lock:
        active_key = (req.operational_run_id, user.subject)
        if active_key in _resolution_start_inflight:
            raise HTTPException(409, "Ya existe una ejecución Resolution activa para este alcance")
        if active_run_exists(audit.engine, owner_ref=owner, operational_run_id=req.operational_run_id):
            raise HTTPException(409, "Ya existe una ejecución Resolution activa para esta ejecución operativa")
        _resolution_start_inflight.add(active_key)
    resolution_run_id = uuid.uuid4().hex
    try:
        initial = _new_resolution_run(resolution_run_id=resolution_run_id,
            operational_run_id=req.operational_run_id, owner_ref=user.subject,
            eligible_cases=int(operational.n_casos or 0), policy_profile=selected_policy_profile,
            policy_overrides=req.policy_overrides, execution_mode=req.execution_mode,
            configuration_snapshot=runtime_payload,
            configuration_version=active_configuration_view["version_id"])
        from fraudguard.resolution_service import start_resolution
        persisted = start_resolution(audit.engine, initial)
        if not persisted:
            raise RuntimeError("resolution_initial_persistence_conflict")
        background_tasks.add_task(_resolution_start_background, resolution_run_id,
            req.operational_run_id, user.subject, selected_policy_profile,
            req.policy_overrides, req.execution_mode, runtime_payload, active_configuration_view["version_id"])
    except Exception as exc:
        _resolution_start_inflight.discard(active_key)
        diagnostic = _resolution_failure_diagnostic(exc, "durable_start")
        try:
            _mark_resolution_failed(audit.engine, resolution_run_id, diagnostic)
        except Exception as persist_error:
            log.error("resolution_start_failure_persist_failed id=%s error_type=%s",
                      resolution_run_id, type(persist_error).__name__)
        log.error("resolution_start_rejected id=%s error_type=%s code=%s location=%s",
            resolution_run_id, diagnostic["error_type"], diagnostic["error_code"], diagnostic["failure_location"])
        raise HTTPException(503, "No fue posible registrar durablemente la ejecución Resolution") from exc
    return {"resolution_run_id": resolution_run_id, "status": "CREATED",
        "operational_run_id": req.operational_run_id, "policy_profile": selected_policy_profile,
        "execution_mode": req.execution_mode, "shadow_mode": True,
        "status_url": f"/resolution/runs/{resolution_run_id}"}


@app.get("/resolution/runs/{resolution_run_id}", response_model=ResolutionRunView,
         tags=["fraud resolution"])
def detalle_resolution_run(resolution_run_id: str = Path(..., min_length=32, max_length=32,
                                                          pattern=r"^[a-f0-9]{32}$"),
                           user: Principal = Depends(allow("analista", "administrador"))):
    _, _, run = _resolution_run_access(resolution_run_id, user)
    return _resolution_run_view(run)


@app.get("/resolution/runs/{resolution_run_id}/recommendations",
         response_model=ResolutionRecommendationListResponse, tags=["fraud resolution"])
def listar_resolution_recommendations(resolution_run_id: str,
                                      limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
                                      action: Optional[ResolutionAction] = None,
                                      user: Principal = Depends(allow("analista", "administrador"))):
    _, engine, _ = _resolution_run_access(resolution_run_id, user)
    from fraudguard.resolution_store import list_recommendations
    rows, total = list_recommendations(engine, resolution_run_id, action=action,
                                       limit=limit, offset=offset)
    response = {"items": rows, "limit": limit, "offset": offset, "total": total}
    _check_resolution_response_size(response)
    return response


@app.get("/resolution/runs/{resolution_run_id}/summary", response_model=ResolutionRunSummary,
         tags=["fraud resolution"])
def resumen_resolution_run(resolution_run_id: str,
                           user: Principal = Depends(allow("analista", "administrador"))):
    _, engine, run = _resolution_run_access(resolution_run_id, user)
    from fraudguard.resolution_store import action_counts
    return {"resolution_run_id": run.resolution_run_id, "operational_run_id": run.operational_run_id,
            "status": run.status, "eligible_cases": run.eligible_cases,
            "processed_cases": run.processed_cases, "recommendation_count": run.recommendation_count,
            "abstention_count": run.abstention_count, "error_count": run.error_count,
            "actions": action_counts(engine, run.resolution_run_id), "started_at": run.started_at,
            "finished_at": run.finished_at, "shadow_mode": True}


@app.get("/resolution/runs/{resolution_run_id}/recommendations/{recommendation_id}",
         response_model=ResolutionRecommendation, tags=["fraud resolution"])
def detalle_resolution_recommendation(resolution_run_id: str, recommendation_id: str,
                                      user: Principal = Depends(allow("analista", "administrador"))):
    _, engine, _ = _resolution_run_access(resolution_run_id, user)
    if not re.fullmatch(r"[a-f0-9]{32}", recommendation_id):
        raise HTTPException(404, "Recomendación experimental no encontrada")
    from fraudguard.resolution_store import get_recommendation
    recommendation = get_recommendation(engine, resolution_run_id, recommendation_id)
    if recommendation is None:
        raise HTTPException(404, "Recomendación experimental no encontrada")
    _check_resolution_response_size(recommendation)
    return recommendation


def _resolution_analytics_call(resolution_run_id: str, user: Principal, method: str, **kwargs):
    _, engine, _ = _resolution_run_access(resolution_run_id, user)
    from fraudguard import resolution_analytics
    try:
        result = getattr(resolution_analytics, method)(engine, resolution_run_id, **kwargs)
    except KeyError as exc:
        raise HTTPException(404, "Ejecución experimental no encontrada") from exc
    except PermissionError as exc:
        raise HTTPException(403, "Caso fuera del alcance de esta ejecución") from exc
    except ValueError as exc:
        raise HTTPException(422, "Filtro analítico inválido") from exc
    except RuntimeError as exc:
        raise HTTPException(503, "El registro experimental de revisión humana no está disponible") from exc
    _check_resolution_response_size(result)
    return result


@app.get("/resolution/runs/{resolution_run_id}/analytics/candidates", tags=["fraud resolution"])
def resolution_candidates(resolution_run_id: str, limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0), action: Optional[ResolutionAction] = None,
        priority: Optional[str] = Query(default=None, max_length=24),
        category: Optional[str] = Query(default=None, max_length=40),
        score_min: Optional[float] = Query(default=None, ge=0, le=1),
        score_max: Optional[float] = Query(default=None, ge=0, le=1),
        score_type: str = Query(default="model_score", pattern="^(model_score|rule_score)$"),
        origin: Optional[str] = Query(default=None, max_length=40),
        origins: Optional[list[str]] = Query(default=None, max_length=5),
        generative_status: Optional[str] = Query(default=None, pattern="^(UNKNOWN|ELIGIBLE|NOT_ELIGIBLE|SELECTED|ACCEPTED|REJECTED|UNAVAILABLE|NOT_SELECTED|SELECTED_NOT_PROCESSED|ACTION_CHANGED|NEW_EVIDENCE_REFS)$"),
        validation_status: Optional[str] = Query(default=None, max_length=20),
        order_by: str = Query(default="case_ref", pattern="^(case_ref|action|created_at|recommendation_origin|priority|category|model_score|rule_score|proposal_validation_status)$"),
        descending: bool = False, rule_id: Optional[str] = Query(default=None, max_length=3),
        evidence_source: Optional[str] = Query(default=None, max_length=40),
        evidence_state: Optional[str] = Query(default=None, pattern="^(AVAILABLE|UNAVAILABLE|NOT_EVALUABLE)$"),
        human_review_status: Optional[str] = Query(default=None,
            pattern="^(PENDING_REVIEW|ACCEPTED|MODIFIED|REJECTED)$"),
        case_refs: Optional[list[str]] = Query(default=None, max_length=200),
        search: Optional[str] = Query(default=None, max_length=80),
        user: Principal = Depends(allow("analista", "administrador"))):
    return _resolution_analytics_call(resolution_run_id, user, "candidates", limit=limit, offset=offset,
        action=action, priority=priority, category=category, score_min=score_min, score_max=score_max,
        score_type=score_type,
        origin=origin, origins=origins, generative_status=generative_status,
        validation_status=validation_status, order_by=order_by, descending=descending,
        rule_id=rule_id, evidence_source=evidence_source, evidence_state=evidence_state,
        human_review_status=human_review_status,
        case_refs=case_refs, search=search)


@app.get("/resolution/runs/{resolution_run_id}/analytics/summary", tags=["fraud resolution"])
def resolution_analytics_summary(resolution_run_id: str,
        user: Principal = Depends(allow("analista", "administrador"))):
    return _resolution_analytics_call(resolution_run_id, user, "summary")


def _resolution_population_filters(action, priority, category, score_min, score_max,
        score_type, origin, validation_status, rule_id, evidence_source, evidence_state, search,
        origins=None, generative_status=None, human_review_status=None):
    # FastAPI telemetry wrappers may pass StrEnum query values as plain strings.
    # Both representations are already constrained by the endpoint contract.
    return {"action": getattr(action, "value", action), "priority": priority,
        "category": category, "score_min": score_min, "score_max": score_max,
        "score_type": score_type, "origin": origin, "origins": origins,
        "generative_status": generative_status, "validation_status": validation_status,
        "rule_id": rule_id, "evidence_source": evidence_source,
        "evidence_state": evidence_state, "search": search,
        "human_review_status": human_review_status}


@app.get("/resolution/runs/{resolution_run_id}/analytics/blockers", tags=["fraud resolution"])
def resolution_blockers(resolution_run_id: str,
        scope: str = Query("FULL_POPULATION", pattern="^(FULL_POPULATION|FILTERED_POPULATION)$"),
        action: Optional[ResolutionAction] = None,
        priority: Optional[str] = Query(default=None, max_length=24),
        category: Optional[str] = Query(default=None, max_length=40),
        score_min: Optional[float] = Query(default=None, ge=0, le=1),
        score_max: Optional[float] = Query(default=None, ge=0, le=1),
        score_type: str = Query(default="model_score", pattern="^(model_score|rule_score)$"),
        origin: Optional[str] = Query(default=None, max_length=40),
        origins: Optional[list[str]] = Query(default=None, max_length=5),
        generative_status: Optional[str] = Query(default=None, pattern="^(UNKNOWN|ELIGIBLE|NOT_ELIGIBLE|SELECTED|ACCEPTED|REJECTED|UNAVAILABLE|NOT_SELECTED|SELECTED_NOT_PROCESSED|ACTION_CHANGED|NEW_EVIDENCE_REFS)$"),
        human_review_status: Optional[str] = Query(default=None, pattern="^(PENDING_REVIEW|ACCEPTED|MODIFIED|REJECTED)$"),
        validation_status: Optional[str] = Query(default=None, max_length=20),
        rule_id: Optional[str] = Query(default=None, max_length=3),
        evidence_source: Optional[str] = Query(default=None, max_length=40),
        evidence_state: Optional[str] = Query(default=None, pattern="^(AVAILABLE|UNAVAILABLE|NOT_EVALUABLE)$"),
        search: Optional[str] = Query(default=None, max_length=80),
        user: Principal = Depends(allow("analista", "administrador"))):
    filters = _resolution_population_filters(action, priority, category, score_min, score_max,
        score_type, origin, validation_status, rule_id, evidence_source, evidence_state, search,
        origins, generative_status, human_review_status)
    if scope == "FULL_POPULATION" and any(value is not None for key, value in filters.items() if key != "score_type"):
        raise HTTPException(422, "Seleccione FILTERED_POPULATION para aplicar filtros analíticos")
    if scope == "FILTERED_POPULATION":
        return _resolution_analytics_call(resolution_run_id, user, "filtered_blockers", **filters)
    return _resolution_analytics_call(resolution_run_id, user, "blockers")


@app.get("/resolution/runs/{resolution_run_id}/analytics/distribution", tags=["fraud resolution"])
def resolution_distribution(resolution_run_id: str,
        scope: str = Query("FULL_POPULATION", pattern="^(FULL_POPULATION|FILTERED_POPULATION)$"),
        action: Optional[ResolutionAction] = None,
        priority: Optional[str] = Query(default=None, max_length=24),
        category: Optional[str] = Query(default=None, max_length=40),
        score_min: Optional[float] = Query(default=None, ge=0, le=1),
        score_max: Optional[float] = Query(default=None, ge=0, le=1),
        score_type: str = Query(default="model_score", pattern="^(model_score|rule_score)$"),
        origin: Optional[str] = Query(default=None, max_length=40),
        origins: Optional[list[str]] = Query(default=None, max_length=5),
        generative_status: Optional[str] = Query(default=None, pattern="^(UNKNOWN|ELIGIBLE|NOT_ELIGIBLE|SELECTED|ACCEPTED|REJECTED|UNAVAILABLE|NOT_SELECTED|SELECTED_NOT_PROCESSED|ACTION_CHANGED|NEW_EVIDENCE_REFS)$"),
        human_review_status: Optional[str] = Query(default=None, pattern="^(PENDING_REVIEW|ACCEPTED|MODIFIED|REJECTED)$"),
        validation_status: Optional[str] = Query(default=None, max_length=20),
        rule_id: Optional[str] = Query(default=None, max_length=3),
        evidence_source: Optional[str] = Query(default=None, max_length=40),
        evidence_state: Optional[str] = Query(default=None, pattern="^(AVAILABLE|UNAVAILABLE|NOT_EVALUABLE)$"),
        search: Optional[str] = Query(default=None, max_length=80),
        user: Principal = Depends(allow("analista", "administrador"))):
    filters = _resolution_population_filters(action, priority, category, score_min, score_max,
        score_type, origin, validation_status, rule_id, evidence_source, evidence_state, search,
        origins, generative_status, human_review_status)
    if scope == "FULL_POPULATION" and any(value is not None for key, value in filters.items() if key != "score_type"):
        raise HTTPException(422, "Seleccione FILTERED_POPULATION para aplicar filtros analíticos")
    if scope == "FILTERED_POPULATION":
        return _resolution_analytics_call(resolution_run_id, user, "filtered_distribution", **filters)
    return _resolution_analytics_call(resolution_run_id, user, "distribution")


@app.get("/resolution/runs/{resolution_run_id}/analytics/generative-impact", tags=["fraud resolution"])
def resolution_generative_impact(resolution_run_id: str, user: Principal = Depends(allow("analista", "administrador"))):
    return _resolution_analytics_call(resolution_run_id, user, "generative_impact")


@app.get("/resolution/runs/{resolution_run_id}/analytics/performance", tags=["fraud resolution"])
def resolution_performance(resolution_run_id: str, user: Principal = Depends(allow("analista", "administrador"))):
    return _resolution_analytics_call(resolution_run_id, user, "performance")


@app.get("/resolution/runs/{resolution_run_id}/analytics/policy-comparison", tags=["fraud resolution"])
def resolution_policy_comparison(resolution_run_id: str,
        custom_overrides: Optional[str] = Query(default=None, max_length=2400),
        user: Principal = Depends(allow("analista", "administrador"))):
    _, engine, run = _resolution_run_access(resolution_run_id, user)
    from fraudguard.resolution_analytics import policy_comparison
    try:
        overrides = json.loads(custom_overrides) if custom_overrides is not None else None
        if overrides is not None and not isinstance(overrides, dict):
            raise ValueError("custom_policy_overrides_must_be_object")
        result = policy_comparison(engine, run, overrides)
    except (KeyError, ValueError) as exc:
        raise HTTPException(422, "No fue posible simular las políticas sobre el snapshot autorizado") from exc
    _check_resolution_response_size(result)
    return result


@app.get("/resolution/runs/{resolution_run_id}/analytics/compare", tags=["fraud resolution"])
def resolution_compare_groups(resolution_run_id: str,
        group_a: list[str] = Query(..., min_length=1, max_length=200),
        group_b: Optional[list[str]] = Query(default=None, min_length=1, max_length=200),
        user: Principal = Depends(allow("analista", "administrador"))):
    try:
        req = ResolutionGroupCompareRequest(group_a=group_a, group_b=group_b)
    except Exception as exc:
        raise HTTPException(422, "Grupos de comparación inválidos") from exc
    return _resolution_analytics_call(resolution_run_id, user, "compare_groups",
        group_a=req.group_a, group_b=req.group_b)


@app.get("/resolution/runs/{resolution_run_id}/analytics/recommendations/{case_ref}", tags=["fraud resolution"])
def resolution_explain(resolution_run_id: str,
        case_ref: str = Path(..., min_length=9, max_length=9, pattern=r"^CASE-\d{4}$"),
        user: Principal = Depends(allow("analista", "administrador"))):
    result = _resolution_analytics_call(resolution_run_id, user, "explain", case_ref=case_ref)
    if result is None:
        raise HTTPException(404, "Recomendación no encontrada")
    return result


@app.get("/resolution/runs/{resolution_run_id}/reviews", tags=["revisión humana experimental"])
def listar_resolution_reviews(resolution_run_id: str, limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0), user: Principal = Depends(allow("analista", "administrador"))):
    _, engine, _ = _resolution_run_access(resolution_run_id, user)
    from fraudguard.human_review_store import list_reviews
    try:
        return list_reviews(engine, resolution_run_id, limit=limit, offset=offset)
    except RuntimeError as exc:
        raise HTTPException(503, "El registro de feedback experimental no está inicializado") from exc


@app.get("/resolution/runs/{resolution_run_id}/reviews/summary", tags=["revisión humana experimental"])
def resumen_resolution_reviews(resolution_run_id: str,
        user: Principal = Depends(allow("analista", "administrador"))):
    return _resolution_analytics_call(resolution_run_id, user, "human_review_summary")


@app.get("/resolution/runs/{resolution_run_id}/reviews/preview", tags=["revisión humana experimental"])
def previsualizar_resolution_reviews(resolution_run_id: str,
        case_refs: list[str] = Query(..., min_length=1, max_length=50),
        compact: bool = Query(False),
        user: Principal = Depends(allow("analista", "administrador"))):
    """Read only preview for exact selected aliases; compact mode omits detail payloads for bulk review."""
    _, _, run = _resolution_run_access(resolution_run_id, user)
    if run.status != "COMPLETED" or not run.shadow_mode:
        raise HTTPException(409, "La revisión requiere una ejecución completada en Shadow Mode")
    result = _resolution_analytics_call(resolution_run_id, user, "review_preview",
        case_refs=case_refs, compact=compact)
    _check_resolution_response_size(result)
    return result


@app.post("/resolution/runs/{resolution_run_id}/reviews", status_code=201,
          tags=["revisión humana experimental"])
def registrar_resolution_review(resolution_run_id: str, req: ResolutionHumanReviewRequest,
        user: Principal = Depends(allow("analista", "administrador"))):
    """Record explicit experimental feedback; operational cases and decisions are never modified."""
    _, engine, run = _resolution_run_access(resolution_run_id, user)
    if run.status != "COMPLETED" or not run.shadow_mode:
        raise HTTPException(409, "El feedback requiere una ejecución completada en Shadow Mode")
    from fraudguard.resolution_store import get_recommendation, resolution_recommendations
    recommendations = []
    for item in req.items:
        with engine.connect() as connection:
            row = connection.execute(select(resolution_recommendations.c.recommendation_id).where(
                resolution_recommendations.c.resolution_run_id == resolution_run_id,
                resolution_recommendations.c.case_ref == item.case_ref)).first()
        if row is None:
            raise HTTPException(422, "La selección contiene un caso sin recomendación en esta ejecución")
        recommendation = get_recommendation(engine, resolution_run_id, row[0])
        if recommendation is None:
            raise HTTPException(409, "La recomendación seleccionada ya no está disponible")
        if item.decision == "MODIFY" and item.modified_action == recommendation.action:
            raise HTTPException(422, "MODIFY debe registrar una acción distinta de la recomendación original")
        recommendations.append(recommendation.model_dump(mode="json"))
    from fraudguard.human_review_store import ReviewConflict, record_batch
    try:
        rows = record_batch(engine, request_id=req.request_id, actor=user.subject,
            run=run.model_dump(mode="json"), recommendations=recommendations,
            items=[item.model_dump(mode="json") for item in req.items])
    except ReviewConflict as exc:
        raise HTTPException(409, "Una recomendación ya fue revisada o el identificador de solicitud se reutilizó") from exc
    except RuntimeError as exc:
        raise HTTPException(503, "El registro de feedback experimental no está inicializado") from exc
    except ValueError as exc:
        raise HTTPException(422, "El lote de feedback no es válido") from exc
    return {"request_id": req.request_id, "resolution_run_id": resolution_run_id,
            "reviewed": len(rows), "shadow_mode": True, "operational_mutation": False,
            "items": [{"case_ref": row["case_ref"], "recommendation_id": row["recommendation_id"],
                       "review_id": row["review_id"], "reason": row["reason"],
                       "decision": row["decision"], "original_action": row["original_action"],
                       "modified_action": row["modified_action"], "actor": row["actor"],
                       "created_at": row["created_at"]} for row in rows]}


@app.post("/investigations", response_model=InvestigationResponse, tags=["investigación"],
          dependencies=[Depends(allow("analista", "administrador"))])
async def investigar(req: InvestigationRequest,
                     user: Principal = Depends(allow("analista", "administrador"))):
    """Consulta de solo lectura, aislada a un caso. Deshabilitada por defecto."""
    if not config.INVESTIGATOR_ENABLED:
        raise HTTPException(404, "Investigator no está habilitado")
    from fraudguard.investigator_service import (InvestigatorConversationContextInvalid,
        InvestigatorServiceError, investigate_case)
    try:
        return await investigate_case(req, user)
    except InvestigatorConversationContextInvalid as exc:
        raise HTTPException(exc.status_code, exc.public_message) from exc
    except InvestigatorServiceError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(403, "No tiene autorización para esta investigación") from exc
    except ValueError as exc:
        # Request-body validation is handled by FastAPI before entering this handler.
        # A ValueError here is an internal/service failure, never proof of scope abuse.
        log.error("investigator_internal_validation_failure exception_type=%s",
                  type(exc).__name__)
        raise HTTPException(500, "No se pudo completar la investigación") from exc


@app.post("/investigations/compare", response_model=InvestigationResponse,
          tags=["investigación"], dependencies=[Depends(allow("analista", "administrador"))])
async def investigar_comparativo(req: InvestigationCompareRequest,
                                 user: Principal = Depends(allow("analista", "administrador"))):
    """Read-only comparison inside one completed run; aliases are re-resolved server-side."""
    if not config.INVESTIGATOR_ENABLED:
        raise HTTPException(404, "Investigator no está habilitado")
    from fraudguard.investigator_service import (InvestigatorConversationContextInvalid,
        InvestigatorServiceError, investigate_case)
    try:
        return await investigate_case(req, user)
    except InvestigatorConversationContextInvalid as exc:
        raise HTTPException(exc.status_code, exc.public_message) from exc
    except InvestigatorServiceError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(403, "No tiene autorización para esta investigación") from exc
    except ValueError as exc:
        log.error("investigator_internal_validation_failure exception_type=%s",
                  type(exc).__name__)
        raise HTTPException(500, "No se pudo completar la investigación") from exc


@app.post("/investigations/unified", response_model=InvestigationResponse,
          tags=["investigación"], dependencies=[Depends(allow("analista", "administrador"))])
async def investigar_unificado(req: InvestigationUnifiedRequest,
                               user: Principal = Depends(allow("analista", "administrador"))):
    """One read-only endpoint chooses single, selected-case, or complete-run scope server-side."""
    if not config.INVESTIGATOR_ENABLED:
        raise HTTPException(404, "Investigator no está habilitado")
    from fraudguard.investigator_service import (InvestigatorConversationContextInvalid,
        InvestigatorServiceError, investigate_case)
    try:
        return await investigate_case(req, user)
    except InvestigatorConversationContextInvalid as exc:
        raise HTTPException(exc.status_code, exc.public_message) from exc
    except InvestigatorServiceError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(403, "No tiene autorización para esta investigación") from exc
    except ValueError as exc:
        log.error("investigator_internal_validation_failure exception_type=%s",
                  type(exc).__name__)
        raise HTTPException(500, "No se pudo completar la investigación") from exc


@app.get("/investigations/availability", tags=["investigación"],
         dependencies=[Depends(allow("analista", "administrador"))])
def disponibilidad_investigacion(run_id: str = Query(min_length=12, max_length=32,
        pattern=r"^[a-f0-9]{12,32}$"), case_ref: str = Query(min_length=9, max_length=9,
        pattern=r"^CASE-\d{4}$"), user: Principal = Depends(allow("analista", "administrador"))):
    """Only authenticated, run-scoped source availability and safe question suggestions."""
    from fraudguard.investigator_service import InvestigatorServiceError, case_availability
    try:
        return case_availability(run_id, case_ref, user)
    except InvestigatorServiceError as exc:
        raise HTTPException(exc.status_code, "Ejecución o alias de caso no disponible") from exc
    except (PermissionError, ValueError) as exc:
        raise HTTPException(404, "Ejecución o alias de caso no disponible") from exc


@app.get("/investigations/budget", tags=["investigación"],
         dependencies=[Depends(allow("analista", "administrador"))])
def investigator_budget(_: Principal = Depends(allow("analista", "administrador"))):
    """Read budget state while recording authorized increases without resetting prior spend."""
    from fraudguard.investigator_store import InvestigatorAuditStore, make_engine
    engine = make_engine(config.DB_URL)
    try:
        store = InvestigatorAuditStore(engine)
        return store.session_budget_status(config.INVESTIGATOR_SESSION_ID,
            config.INVESTIGATOR_SESSION_BUDGET_USD)
    finally:
        engine.dispose()


class InvestigatorExportRequest(BaseModel):
    model_config = {"extra": "forbid"}
    investigation_ids: list[str] = Field(default_factory=list, max_length=12)
    conversation_id: Optional[str] = Field(default=None, min_length=32, max_length=32,
        pattern=r"^[a-f0-9]{32}$")
    format: Literal["html"] = "html"


@app.post("/investigations/export-records", tags=["investigación"],
          dependencies=[Depends(allow("analista", "administrador"))])
def export_investigator_records(req: InvestigatorExportRequest,
                                user: Principal = Depends(allow("analista", "administrador"))):
    """Return actor-owned, sanitized audit metadata and append a transcript-free export event."""
    if len(req.investigation_ids) != len(set(req.investigation_ids)) or any(
            not re.fullmatch(r"[a-f0-9]{32}", item) for item in req.investigation_ids):
        raise HTTPException(422, "La lista de investigaciones no es válida")
    from fraudguard.investigator_store import InvestigatorAuditStore, make_engine
    actor_refs = {item: hmac.new((config.HASH_SALT or item).encode("utf-8"),
        user.subject.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        for item in req.investigation_ids}
    actor_ref = hmac.new((config.HASH_SALT or "fraudguard-investigator-export-audit-v1").encode("utf-8"),
        user.subject.encode("utf-8"), hashlib.sha256).hexdigest()
    context_ref = None
    if req.conversation_id:
        try:
            from fraudguard.investigator_context import conversation_ref
            context_ref = conversation_ref(req.conversation_id)
        except ValueError:
            context_ref = None
    engine = make_engine(config.DB_URL)
    try:
        from fraudguard.investigator_store import schema_available
        if not schema_available(engine):
            raise HTTPException(503, "El registro de auditoría de Investigator no está inicializado")
        return InvestigatorAuditStore(engine).export_records(req.investigation_ids, actor_refs,
            actor_ref=actor_ref, conversation_ref=context_ref, export_format=req.format)
    except PermissionError as exc:
        raise HTTPException(404, "Registro de investigación no disponible") from exc
    except ValueError as exc:
        raise HTTPException(422, "La solicitud de exportación no es válida") from exc
    finally:
        engine.dispose()


class ConfigurationChangeRequest(BaseModel):
    model_config = {"extra": "forbid"}
    expected_version_id: str = Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")
    changes: dict[str, object] = Field(min_length=1, max_length=32)
    reason: str = Field(min_length=5, max_length=500)


class ConfigurationRollbackRequest(BaseModel):
    model_config = {"extra": "forbid"}
    expected_version_id: str = Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")
    target_version_id: str = Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")
    reason: str = Field(min_length=5, max_length=500)


class InvestigatorBudgetChangeRequest(BaseModel):
    model_config = {"extra": "forbid"}
    expected_current_usd: float = Field(ge=0, le=10)
    new_total_usd: float = Field(gt=0, le=10)
    reason: str = Field(min_length=5, max_length=120)


def _configuration_engine():
    from fraudguard.configuration_store import make_engine
    return make_engine(config.DB_URL)


def _configuration_compatible_models(engine) -> set[str] | None:
    from fraudguard.configuration_store import configuration_metadata_cache, read_metadata
    catalog = read_metadata(engine, "openrouter.models")
    if not catalog:
        return None
    with engine.connect() as conn:
        cache_rows = conn.execute(select(configuration_metadata_cache)).mappings().all()
    cache = {row["cache_key"]: json.loads(row["payload_json"]) for row in cache_rows}
    result = set()
    for model in catalog["payload"].get("models", []):
        endpoints = cache.get(f"openrouter.endpoints:{model.get('id', '')}")
        capabilities = set(model.get("supported_parameters") or [])
        privacy_endpoints = (endpoints or {}).get("endpoints", [])
        privacy_verified = any(item.get("zdr") is True for item in privacy_endpoints)
        if "tools" in capabilities and {"response_format", "structured_outputs"} & capabilities and privacy_verified:
            result.add(model["id"])
    return result


def _catalog_view(engine) -> dict:
    from fraudguard.configuration_store import configuration_metadata_cache, read_metadata
    cached = read_metadata(engine, "openrouter.models")
    if not cached:
        return {"status": "NOT_AVAILABLE", "updated_at": None, "age_seconds": None,
                "models": [], "provider_routing": {"allow_fallbacks": False,
                    "data_collection": "deny", "zdr": True}}
    from datetime import datetime, timezone
    try:
        age = max(0, int((datetime.now(timezone.utc) - datetime.fromisoformat(
            cached["updated_at"])).total_seconds()))
    except (ValueError, TypeError): age = None
    with engine.connect() as conn:
        cache_rows = conn.execute(select(configuration_metadata_cache)).mappings().all()
    endpoint_cache = {row["cache_key"]: json.loads(row["payload_json"]) for row in cache_rows}
    models, cached_models = [], cached["payload"].get("models", [])
    for row in cached_models:
        model_id = row.get("id")
        if not isinstance(model_id, str): continue
        endpoints_cache = endpoint_cache.get(f"openrouter.endpoints:{model_id}")
        endpoints = (endpoints_cache or {}).get("endpoints", [])
        parameters = row.get("supported_parameters")
        parameters = parameters if isinstance(parameters, list) else None
        incompatible = []
        if parameters is None: compatibility = "UNKNOWN"
        else:
            if "tools" not in parameters: incompatible.append("Tool calling is not confirmed by model metadata.")
            if not ({"response_format", "structured_outputs"} & set(parameters)):
                incompatible.append("Structured JSON Schema output is not confirmed by model metadata.")
            if incompatible: compatibility = "INCOMPATIBLE"
            elif not endpoints_cache: compatibility = "UNKNOWN"
            elif not any(item.get("zdr") is True for item in endpoints):
                compatibility = "INCOMPATIBLE"
                incompatible.append("No endpoint is verified as Zero Data Retention.")
            else: compatibility = "COMPATIBLE"
        pricing = row.get("pricing") if isinstance(row.get("pricing"), dict) else {}
        providers = [{"name": item.get("provider_name") or item.get("name") or "Unknown",
            "model": item.get("model_name"), "zdr": item.get("zdr") if isinstance(item.get("zdr"), bool) else None,
            "input_price_per_million": item.get("pricing", {}).get("prompt"),
            "output_price_per_million": item.get("pricing", {}).get("completion"),
            "context_length": item.get("context_length"),
            "supported_parameters": item.get("supported_parameters")}
            for item in endpoints if isinstance(item, dict)]
        models.append({"id": model_id, "name": row.get("name") or model_id,
            "context_window": row.get("context_length"),
            "max_output_tokens": (row.get("top_provider") or {}).get("max_completion_tokens"),
            "input_price_per_million": pricing.get("prompt"),
            "output_price_per_million": pricing.get("completion"),
            "supported_parameters": parameters,
            "tool_calling": True if parameters is not None and "tools" in parameters else False if parameters is not None else None,
            "structured_output": True if parameters is not None and ("response_format" in parameters or "structured_outputs" in parameters) else False if parameters is not None else None,
            "reasoning": True if parameters is not None and "reasoning" in parameters else False if parameters is not None else None,
            "providers": providers, "compatibility": compatibility,
            "incompatibility_reasons": incompatible,
            "privacy_requirement": "Requests require deny + ZDR + provider fallback disabled; only ZDR-verified endpoints are compatible."})
    stale = age is not None and age > 86400
    return {"status": "STALE" if stale else "AVAILABLE", "metadata_stale": stale,
        "cache_ttl_seconds": 86400, "updated_at": cached["updated_at"], "age_seconds": age,
        "models": models, "provider_routing": {"allow_fallbacks": False,
            "data_collection": "deny", "zdr": True}, "metadata_source": "OpenRouter model metadata API; no inference requests"}


@app.get("/configuration/effective", tags=["governance"],
         dependencies=[Depends(allow("administrador"))])
def effective_configuration(_: Principal = Depends(allow("administrador"))):
    from fraudguard.configuration_store import (active_configuration, controls_catalog,
        list_versions, numeric_constraints_catalog)
    engine = _configuration_engine()
    try:
        active = active_configuration(engine)
        payload = active["payload"]
        policy_catalog = __import__("fraudguard.resolution_policy", fromlist=["POLICY_PROFILES"]).POLICY_PROFILES
        from fraudguard.configuration_store import environment_defaults
        from fraudguard.investigator_store import investigator_budget_sessions
        from sqlalchemy import select as sql_select
        budget = {"turn_cap_usd": payload["investigator"]["max_cost_usd"],
                  "session_configured_usd": config.INVESTIGATOR_SESSION_BUDGET_USD,
                  "session_maximum_usd": config.INVESTIGATOR_SESSION_BUDGET_USD,
                  "session_consumed_usd": None, "session_reserved_usd": None,
                  "session_remaining_usd": None, "session_id": config.INVESTIGATOR_SESSION_ID,
                  "session_ledger_available": False,
                  "resolution_global_budget_status": "Not available as an application-wide live control"}
        if "investigator_budget_sessions" in inspect(engine).get_table_names():
            with engine.connect() as conn:
                row = conn.execute(sql_select(investigator_budget_sessions).where(
                    investigator_budget_sessions.c.session_id == config.INVESTIGATOR_SESSION_ID)).mappings().first()
            if row:
                budget.update({"session_consumed_usd": float(row["spent_usd"]),
                    "session_reserved_usd": float(row["reserved_usd"]),
                    "session_remaining_usd": max(0.0, float(row["budget_usd"])-float(row["spent_usd"])-float(row["reserved_usd"])),
                    "session_configured_usd": float(row["budget_usd"]), "session_ledger_available": True})
        return {"status": "ACTIVE", "environment": "fraudguard-f16-demo" if config.DEMO else "configured-environment",
            "updated_at": now(), "configuration_version": active["version_id"],
            "generation": active["generation"], "activation_status": active["activation_status"],
            "restart_required": active["restart_required"], "previous_version_id": active.get("previous_version_id"),
            "source_precedence": ["mandatory security ceilings", "persisted active configuration for new runs",
                "environment values captured at bootstrap", "code defaults"],
            "values": payload, "environment_defaults": environment_defaults(),
            "numeric_constraints": numeric_constraints_catalog(),
            "budget": budget, "features": {"investigator": bool(config.INVESTIGATOR_ENABLED),
                "resolution": bool(config.RESOLUTION_ENABLED),
                "generative_resolution_enabled": bool(config.RESOLUTION_ENABLED and config.llm_enabled()
                    and config.OPENROUTER_API_KEY),
                "generative_resolution_authorized": bool(config.llm_enabled() and config.OPENROUTER_API_KEY),
                "global_llm_enabled": config.llm_enabled(),
                "fraud_dna": bool(config.DNA_ENABLED), "network_intelligence": bool(config.NETWORK_ENABLED),
                "fraud_memory": bool(config.RAG_ENABLED)}, "values_status": "Effective for new executions",
            "controls": controls_catalog(payload),
            "settings": [{"name": item["display_name"], "value": item["current_value"], "unit": item["allowed_range"],
                "source": "persisted" if item["mutable"] else "protected environment/code",
                "environment_key": item["configuration_source"], "restart_required": item["restart_required"],
                "editable_in_app": item["mutable"]} for item in controls_catalog(payload)],
            "credentials": {"openrouter_configured": bool(config.OPENROUTER_API_KEY),
                "mlflow_configured": bool(config.MLFLOW_TRACKING_URI), "database_configured": bool(config.DB_URL),
                "values_exposed": False},
            "policy_profiles": {name: value for name, value in policy_catalog.items()},
            "guardrails": [{"name": item["display_name"], "description": item["functional_description"],
                "status": "ENFORCED", "editable": False} for item in controls_catalog(payload)
                if item["security_classification"] == "GUARDRAIL"],
            "history": {"available": True, "versions": list_versions(engine, 50)},
            "limitations": ["Only fields marked IMPLEMENTED are mutable; feature flags, per-stage model separation, reasoning controls, and routing preferences remain read-only. Investigator session budget increases use a separate audited increase-only control; Resolution has no application-wide cumulative budget ledger.",
                "Changes apply to new executions; in-flight Investigator and Resolution executions retain their captured configuration version.",
                "OpenRouter model/provider metadata refresh is manual and may be unavailable offline."]}
    finally:
        engine.dispose()


@app.get("/configuration/history", tags=["governance"],
         dependencies=[Depends(allow("administrador"))])
def configuration_history(limit: int = Query(50, ge=1, le=100),
                          _: Principal = Depends(allow("administrador"))):
    from fraudguard.configuration_store import list_versions
    engine = _configuration_engine()
    try: return {"versions": list_versions(engine, limit)}
    finally: engine.dispose()


@app.post("/configuration/budget/investigator/preview", tags=["governance"],
          dependencies=[Depends(allow("administrador"))])
def preview_investigator_budget(req: InvestigatorBudgetChangeRequest,
                                _: Principal = Depends(allow("administrador"))):
    from fraudguard.investigator_store import InvestigatorAuditStore, make_engine
    if req.new_total_usd <= req.expected_current_usd:
        raise HTTPException(422, "El nuevo total debe superar el presupuesto acumulado actual.")
    if req.new_total_usd > config.INVESTIGATOR_SESSION_BUDGET_USD:
        raise HTTPException(422, "El nuevo total supera el límite de sesión configurado en el entorno.")
    engine = make_engine(config.DB_URL)
    try:
        state = InvestigatorAuditStore(engine).session_budget_status(
            config.INVESTIGATOR_SESSION_ID, config.INVESTIGATOR_SESSION_BUDGET_USD)
        if abs(state["session_budget_usd"]-req.expected_current_usd) > 1e-9:
            raise HTTPException(409, "El presupuesto cambió; actualiza la vista antes de previsualizar.")
        return {"status": "VALID", "agent": "Investigator", "current_total_usd": state["session_budget_usd"],
            "new_total_usd": req.new_total_usd, "requested_increase_usd": req.new_total_usd-state["session_budget_usd"],
            "confirmed_consumption_usd": state["session_spent_usd"],
            "reserved_and_unknown_exposure_usd": state["session_reserved_usd"],
            "available_balance_usd": state["session_remaining_usd"],
            "projected_balance_usd": max(0.0, req.new_total_usd-state["session_spent_usd"]-state["session_reserved_usd"]),
            "reason": req.reason, "requires_explicit_apply": True,
            "limitation": "Investigator session budget only; per-turn cap and concurrency controls remain unchanged."}
    finally: engine.dispose()


@app.post("/configuration/budget/investigator/apply", tags=["governance"],
          dependencies=[Depends(allow("administrador"))])
def apply_investigator_budget(req: InvestigatorBudgetChangeRequest,
                              user: Principal = Depends(allow("administrador"))):
    from fraudguard.investigator_store import InvestigatorAuditStore, make_engine
    if req.new_total_usd <= req.expected_current_usd:
        raise HTTPException(422, "El nuevo total debe superar el presupuesto acumulado actual.")
    if req.new_total_usd > config.INVESTIGATOR_SESSION_BUDGET_USD:
        raise HTTPException(422, "El nuevo total supera el límite de sesión configurado en el entorno.")
    engine = make_engine(config.DB_URL)
    try:
        state = InvestigatorAuditStore(engine).increase_session_budget(
            config.INVESTIGATOR_SESSION_ID, config.INVESTIGATOR_SESSION_BUDGET_USD,
            req.new_total_usd, req.expected_current_usd, req.reason, user.subject)
        return {"status": "APPLIED", "agent": "Investigator", **state}
    except ValueError as exc:
        status_code = 409 if "changed_since_preview" in str(exc) else 422
        raise HTTPException(status_code, "El presupuesto no pudo aplicarse; recarga el saldo y vuelve a previsualizar.") from exc
    finally: engine.dispose()


@app.post("/configuration/preview", tags=["governance"],
          dependencies=[Depends(allow("administrador"))])
def preview_configuration(req: ConfigurationChangeRequest,
                          _: Principal = Depends(allow("administrador"))):
    from fraudguard.configuration_store import (active_configuration, diff_payload,
        merge_changes, validate_payload)
    engine = _configuration_engine()
    try:
        active = active_configuration(engine)
        if active["version_id"] != req.expected_version_id:
            raise HTTPException(409, "La configuración cambió; recarga antes de previsualizar.")
        candidate = validate_payload(merge_changes(active["payload"], req.changes))
        changes = diff_payload(active["payload"], candidate)
        if any(item["parameter"].startswith("models.") for item in changes):
            compatible = _configuration_compatible_models(engine)
            if compatible is None: raise HTTPException(409, "Actualiza el catálogo y la metadata de proveedores antes de cambiar modelos.")
            for item in changes:
                if item["parameter"].startswith("models.") and item["new"] not in compatible:
                    raise HTTPException(422, "El modelo no tiene compatibilidad verificada con herramientas, JSON Schema y ZDR.")
        warnings = []
        if any(item["parameter"].startswith("prices.") for item in changes):
            warnings.append("Price caps affect conservative budget reservations for new Investigator and Resolution runs.")
        if any(item["parameter"].startswith(("investigator.", "resolution.")) for item in changes):
            warnings.append("Execution limits apply only to new runs; active runs retain their captured version.")
        if any(item["parameter"].startswith("policy.") for item in changes):
            warnings.append("Policy changes affect future Resolution runs only. Positive evidence, contradiction, critical-rule, Shadow Mode and Human Review protections remain mandatory.")
        return {"status": "VALID", "expected_version_id": active["version_id"], "changes": changes,
            "warnings": warnings, "validation_errors": [], "restart_required": False,
            "activation_scope": "new executions only", "requires_explicit_apply": True}
    except (ValueError, ValidationError) as exc:
        raise HTTPException(422, str(exc)) from exc
    finally: engine.dispose()


@app.post("/configuration/apply", tags=["governance"],
          dependencies=[Depends(allow("administrador"))])
def apply_configuration(req: ConfigurationChangeRequest,
                        user: Principal = Depends(allow("administrador"))):
    from fraudguard.configuration_store import ConfigurationConflict, apply_changes
    engine = _configuration_engine()
    try:
        result = apply_changes(engine, expected_version_id=req.expected_version_id,
            changes=req.changes, actor_ref=user.subject, reason=req.reason,
            compatible_models=_configuration_compatible_models(engine))
        return {"status": "APPLIED", **result}
    except ConfigurationConflict as exc:
        raise HTTPException(409, "La configuración cambió en otra sesión; recarga para continuar.") from exc
    except (ValueError, ValidationError) as exc:
        raise HTTPException(422, str(exc)) from exc
    finally: engine.dispose()


@app.post("/configuration/rollback", tags=["governance"],
          dependencies=[Depends(allow("administrador"))])
def rollback_configuration(req: ConfigurationRollbackRequest,
                           user: Principal = Depends(allow("administrador"))):
    from fraudguard.configuration_store import ConfigurationConflict, apply_changes, get_version
    engine = _configuration_engine()
    try:
        target = get_version(engine, req.target_version_id)
        if target is None: raise HTTPException(404, "La versión histórica no existe.")
        result = apply_changes(engine, expected_version_id=req.expected_version_id, changes={},
            actor_ref=user.subject, reason=req.reason, compatible_models=_configuration_compatible_models(engine),
            rollback_payload=target["payload"])
        return {"status": "ROLLED_BACK_AS_NEW_VERSION", "restored_from": req.target_version_id, **result}
    except ConfigurationConflict as exc:
        raise HTTPException(409, "La configuración cambió en otra sesión; recarga para continuar.") from exc
    except (ValueError, ValidationError) as exc:
        raise HTTPException(422, str(exc)) from exc
    finally: engine.dispose()


@app.get("/configuration/model-catalog", tags=["governance"],
         dependencies=[Depends(allow("administrador"))])
def configuration_model_catalog(_: Principal = Depends(allow("administrador"))):
    engine = _configuration_engine()
    try: return _catalog_view(engine)
    finally: engine.dispose()


@app.post("/configuration/model-catalog/refresh", tags=["governance"],
          dependencies=[Depends(allow("administrador"))])
def refresh_configuration_model_catalog(model_id: str | None = Query(None, max_length=128),
                                        _: Principal = Depends(allow("administrador"))):
    import httpx
    from fraudguard.configuration_store import cache_metadata, read_metadata
    engine = _configuration_engine()
    cache_key = f"openrouter.endpoints:{model_id}" if model_id else "openrouter.models"
    safe_model = model_id is None or bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{1,127}", model_id))
    if not safe_model:
        engine.dispose(); raise HTTPException(422, "Model ID inválido.")
    url = (f"https://openrouter.ai/api/v1/models/{quote(model_id, safe='')}/endpoints" if model_id
           else "https://openrouter.ai/api/v1/models")
    try:
        response = httpx.get(url, timeout=15.0, headers={"Accept": "application/json"})
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict) or len(response.content) > 20_000_000:
            raise ValueError("catalog_response_invalid")
        if model_id:
            data = body.get("data") if isinstance(body.get("data"), dict) else body
            endpoints = data.get("endpoints", [])
            if not isinstance(endpoints, list): raise ValueError("endpoint_metadata_invalid")
            payload = {"model_id": model_id, "endpoints": endpoints}
        else:
            rows = body.get("data")
            if not isinstance(rows, list): raise ValueError("model_metadata_invalid")
            fields = ("id", "name", "context_length", "architecture", "pricing", "supported_parameters", "top_provider")
            models = [{key: row.get(key) for key in fields} for row in rows if isinstance(row, dict)
                      and isinstance(row.get("id"), str)]
            payload = {"models": models, "source": "OpenRouter model metadata API"}
        cache_metadata(engine, cache_key, payload)
        result = _catalog_view(engine)
        return {**result, "refresh_status": "UPDATED", "refreshed_key": cache_key}
    except (httpx.HTTPError, ValueError) as exc:
        cached = read_metadata(engine, cache_key)
        result = _catalog_view(engine)
        if cached:
            return {**result, "refresh_status": "FAILED_USING_LAST_VALID", "metadata_error": type(exc).__name__}
        raise HTTPException(503, "Metadata de modelos no disponible; no se hicieron llamadas de inferencia.") from exc
    finally: engine.dispose()


@app.get("/governance/summary", tags=["governance"],
         dependencies=[Depends(allow("administrador"))])
def ai_governance_summary(period: Literal["24h", "7d", "30d", "all"] = "30d",
                          model: str | None = Query(None, max_length=128),
                          status: str | None = Query(None, max_length=24),
                          _: Principal = Depends(allow("administrador"))):
    from fraudguard.governance import governance_summary
    from fraudguard.investigator_store import make_engine
    engine = make_engine(config.DB_URL)
    try:
        return governance_summary(engine, period=period, model=model, status=status)
    finally:
        engine.dispose()


@app.get("/governance/traces", tags=["governance"],
         dependencies=[Depends(allow("administrador"))])
def ai_governance_traces(period: Literal["24h", "7d", "30d", "all"] = "30d",
                         model: str | None = Query(None, max_length=128),
                         status: str | None = Query(None, max_length=24),
                         limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
                         _: Principal = Depends(allow("administrador"))):
    from fraudguard.governance import governance_traces
    from fraudguard.investigator_store import make_engine
    engine = make_engine(config.DB_URL)
    try:
        return governance_traces(engine, period=period, model=model, status=status,
                                 limit=limit, offset=offset)
    finally:
        engine.dispose()


@app.post("/fraud-memory/search", tags=["fraud memory"],
          dependencies=[Depends(allow("analista", "administrador"))])
def buscar_memoria_fraude(req: FraudMemorySearchRequest):
    """Recuperación documental de solo lectura; no consulta ni modifica casos."""
    if not config.RAG_ENABLED:
        raise HTTPException(404, "Fraud Memory no está habilitado")
    if not config.RAG_DATABASE_URL:
        raise HTTPException(503, "Fraud Memory no está configurado")
    if req.as_of is not None and (req.as_of.tzinfo is None or req.as_of.utcoffset() is None):
        raise HTTPException(422, "as_of debe incluir zona horaria")
    if req.sources and not set(req.sources) <= set(config.RAG_ALLOWED_SOURCES):
        raise HTTPException(422, "Filtro de fuente fuera del alcance autorizado")
    try:
        from datetime import timezone
        import time
        from fraudguard.fraud_memory import RetrievalRequest
        from fraudguard.fraud_memory_runtime import get_retriever
        request = RetrievalRequest(query=req.query, top_k=min(req.top_k, config.RAG_MAX_RESULTS),
            sources=req.sources, as_of=req.as_of.astimezone(timezone.utc).date() if req.as_of else None)
        started = time.monotonic()
        with observabilidad.span("fraud_memory_api_search", observabilidad.activo(),
                herramienta="fraud_memory_api_search") as trace:
            result = get_retriever().search(request, strategy=config.RAG_STRATEGY)
            observabilidad.salidas(trace, fraud_memory_status=result.status,
                fraud_memory_results=len(result.results), fraud_memory_source_count=len(
                    {row.source for row in result.results}), latency_ms=(time.monotonic()-started)*1000,
                evidence_ref_count=len(result.results))
        return result.model_dump(mode="json")
    except Exception:
        raise HTTPException(503, "Fraud Memory no disponible") from None


# ------------------------------------------------------------------ vistas experimentales de solo lectura
@app.get("/fraud-dna/profiles", tags=["fraud dna"],
         dependencies=[Depends(allow("analista", "administrador"))])
def listar_perfiles_fraud_dna(limite: int = Query(100, ge=1, le=500)):
    """Lista snapshots disponibles sin devolver identificadores de entidad persistentes."""
    if not config.DNA_ENABLED:
        raise HTTPException(404, "Fraud DNA no está habilitado")
    audit = _audit()
    from sqlalchemy import inspect, text
    if "fraud_dna_profiles" not in inspect(audit.engine).get_table_names():
        return {"status": "SOURCE_UNAVAILABLE", "reason": "profile_storage_not_initialized", "profiles": []}
    with audit.engine.connect() as conn:
        rows = conn.execute(text("""SELECT snapshot_id, entity_id, as_of, window_days,
            profile_version, feature_version, source_id, source_version, profile_state,
            n_observations FROM fraud_dna_profiles ORDER BY as_of DESC, window_days DESC LIMIT :limit"""),
            {"limit": limite}).mappings().all()
    entity_aliases = {value: f"ENTITY-{i:04d}" for i, value in enumerate(
        sorted({row["entity_id"] for row in rows}), 1)}
    return {"status": "AVAILABLE" if rows else "SOURCE_UNAVAILABLE",
            "reason": None if rows else "no_profile_snapshots",
            "profiles": [{"snapshot_id": row["snapshot_id"], "entity_ref": entity_aliases[row["entity_id"]],
                "as_of": row["as_of"], "window_days": row["window_days"],
                "profile_version": row["profile_version"], "feature_version": row["feature_version"],
                "source_id": row["source_id"], "source_version": row["source_version"],
                "state": row["profile_state"], "observations": row["n_observations"]} for row in rows]}


@app.get("/fraud-dna/profiles/{snapshot_id}", tags=["fraud dna"],
         dependencies=[Depends(allow("analista", "administrador"))])
def detalle_perfil_fraud_dna(snapshot_id: str):
    if not config.DNA_ENABLED:
        raise HTTPException(404, "Fraud DNA no está habilitado")
    from sqlalchemy import inspect, text
    audit = _audit()
    if "fraud_dna_profiles" not in inspect(audit.engine).get_table_names():
        raise HTTPException(404, "Snapshot no disponible")
    with audit.engine.connect() as conn:
        row = conn.execute(text("SELECT payload_json FROM fraud_dna_profiles WHERE snapshot_id=:id"),
                           {"id": snapshot_id}).mappings().first()
    if not row:
        raise HTTPException(404, "Snapshot no disponible")
    payload = json.loads(row["payload_json"])
    payload.get("assessment", {}).pop("entity_id", None)
    payload.get("assessment", {}).pop("event_id", None)
    return payload


@app.get("/fraud-network/snapshots", tags=["fraud network"],
         dependencies=[Depends(allow("analista", "administrador"))])
def listar_snapshots_fraud_network(limite: int = Query(50, ge=1, le=100)):
    if not config.NETWORK_ENABLED:
        raise HTTPException(404, "Fraud Network no está habilitado")
    from sqlalchemy import inspect, text
    audit = _audit()
    if "fraud_network_snapshots" not in inspect(audit.engine).get_table_names():
        return {"status": "SOURCE_UNAVAILABLE", "snapshots": []}
    with audit.engine.connect() as conn:
        rows = conn.execute(text("""SELECT snapshot_id, as_of, window_days, graph_version,
            feature_version, source_id, source_version, node_count, edge_count
            FROM fraud_network_snapshots ORDER BY as_of DESC LIMIT :limit"""), {"limit": limite}).mappings().all()
    return {"status": "AVAILABLE" if rows else "SOURCE_UNAVAILABLE",
        "snapshots": [dict(row) for row in rows]}


@app.get("/fraud-network/snapshots/{snapshot_id}", tags=["fraud network"],
         dependencies=[Depends(allow("analista", "administrador"))])
def detalle_snapshot_fraud_network(snapshot_id: str):
    if not config.NETWORK_ENABLED:
        raise HTTPException(404, "Fraud Network no está habilitado")
    from sqlalchemy import inspect, text
    audit = _audit()
    if "fraud_network_snapshots" not in inspect(audit.engine).get_table_names():
        raise HTTPException(404, "Snapshot no disponible")
    with audit.engine.connect() as conn:
        row = conn.execute(text("SELECT payload_json FROM fraud_network_snapshots WHERE snapshot_id=:id"),
                           {"id": snapshot_id}).mappings().first()
    if not row:
        raise HTTPException(404, "Snapshot no disponible")
    from fraudguard.schemas import GraphSnapshot
    graph = GraphSnapshot.model_validate_json(row["payload_json"])
    ordered = sorted(graph.nodes, key=lambda node: (node.node_type, node.node_id))
    aliases = {node.node_id: f"{node.node_type}-{i:04d}" for i, node in enumerate(ordered, 1)}
    customer_aliases = {node.node_id.rsplit(":", 1)[-1]: aliases[node.node_id]
                        for node in ordered if node.node_type == "CUSTOMER"}
    return {"status": "AVAILABLE", "snapshot_id": graph.snapshot_id, "as_of": graph.as_of,
        "window_days": graph.window_days, "source_id": graph.source_id,
        "source_version": graph.source_version, "source_complete": graph.source_complete,
        "nodes": [{"id": aliases[node.node_id], "type": node.node_type} for node in ordered],
        "edges": [{"id": edge.edge_id, "source": aliases[edge.source], "target": aliases[edge.target],
                   "relation": edge.relation, "event_count": edge.event_count,
                   "first_seen_at": edge.first_seen_at, "last_seen_at": edge.last_seen_at,
                   "window_days": edge.window_days} for edge in graph.edges],
        "metrics": [{"node": aliases[item.node_id], "degree": item.degree,
                     "degree_centrality": item.degree_centrality,
                     "betweenness_centrality": item.betweenness_centrality,
                     "pagerank": item.pagerank, "component_size": item.component_size,
                     "community_id": item.community_id} for item in graph.metrics],
        "evidence": [{**item.model_dump(mode="json"),
                      "entity_id": customer_aliases.get(item.entity_id, "ENTITY-UNAVAILABLE")}
                     for item in graph.evidence],
        "limitation": "La estructura de relaciones no constituye una probabilidad ni una conclusión de fraude."}


@app.get("/auditoria/{run_id}", tags=["auditoría"],
         dependencies=[Depends(allow("analista", "administrador"))])
def auditoria_ejecucion(run_id: str):
    """Trazabilidad acotada: estados y métricas permitidos, nunca prompts ni payloads completos."""
    from sqlalchemy import select
    audit = _audit()
    run = audit.query(select(ejecuciones).where(ejecuciones.c.run_id == run_id))
    if not run:
        raise HTTPException(404, "Ejecución no encontrada")
    steps = audit.query(select(pasos_agente.c.agente, pasos_agente.c.inicio, pasos_agente.c.fin,
        pasos_agente.c.latencia_ms, pasos_agente.c.estado, pasos_agente.c.herramientas,
        pasos_agente.c.error).where(pasos_agente.c.run_id == run_id).order_by(pasos_agente.c.id))
    llm = audit.query(select(llamadas_llm.c.agente, llamadas_llm.c.modelo,
        llamadas_llm.c.modelo_usado, llamadas_llm.c.proveedor, llamadas_llm.c.inicio,
        llamadas_llm.c.latencia_ms, llamadas_llm.c.input_tokens, llamadas_llm.c.output_tokens,
        llamadas_llm.c.reasoning_tokens, llamadas_llm.c.costo_usd, llamadas_llm.c.stop_reason,
        llamadas_llm.c.error).where(llamadas_llm.c.run_id == run_id).order_by(llamadas_llm.c.id))
    requests = audit.query(select(solicitudes_http_llm.c.agente, solicitudes_http_llm.c.modelo,
        solicitudes_http_llm.c.secuencia, solicitudes_http_llm.c.estado,
        solicitudes_http_llm.c.emitida, solicitudes_http_llm.c.status_code,
        solicitudes_http_llm.c.latencia_ms, solicitudes_http_llm.c.tipo_error)
        .where(solicitudes_http_llm.c.run_id == run_id).order_by(solicitudes_http_llm.c.id))
    decisions = audit.query(select(decisiones_analista.c.decision_analista,
        decisiones_analista.c.categoria_sistema, decisiones_analista.c.analista,
        decisiones_analista.c.decidido_en).where(decisiones_analista.c.run_id == run_id))
    for item in steps:
        if item.get("herramientas"):
            item["herramientas"] = json.loads(item["herramientas"])
    run_view = _attach_dataset_lineage([_fila_ejecucion(run[0])], audit)[0]
    return {"run": run_view, "agents": steps, "llm_calls": llm,
            "http_requests": requests, "human_decisions": decisions,
            "privacy": "Prompt y payloads completos excluidos por diseño."}


# ------------------------------------------------------------------ métricas y modelo
@app.get("/metricas", tags=["operación"], dependencies=[Depends(allow("analista", "administrador"))])
def metricas():
    """KPIs operativos: latencia por corte, filtrado de falsos positivos, correcciones del analista y costo."""
    audit = _audit()
    ej = audit.table("ejecuciones")
    ok = ej[ej["estado"] == "completado"] if not ej.empty else ej
    cs = audit.table("casos")
    dec = audit.table("decisiones_analista")
    ll = audit.table("llamadas_llm")
    out = {"cortes_procesados": int(len(ok)), "cortes_con_error": int((ej["estado"] != "completado").sum()) if not ej.empty else 0}
    if not ok.empty:
        out["latencia_s"] = {"media": round(float(ok["latencia_s"].mean()), 2),
                             "p95": round(float(ok["latencia_s"].quantile(.95)), 2),
                             "max": round(float(ok["latencia_s"].max()), 2),
                             "meta_menor_120s": bool(ok["latencia_s"].max() < 120)}
    if not cs.empty:
        out["casos"] = int(len(cs))
        out["por_categoria"] = cs["categoria"].value_counts().to_dict()
        out["filtrados_como_fp_pct"] = round(100 * float((cs["categoria"] == config.CAT_FP).mean()), 1)
        out["escalados_al_analista"] = int(cs["escalado_humano"].sum())
        out["por_fuente"] = cs["fuente"].value_counts().to_dict()
    if not dec.empty:
        out["revision_analista"] = {
            "casos_revisados": int(len(dec)),
            "correcciones_pct": round(100 * float((dec["decision_analista"] != dec["categoria_sistema"]).mean()), 1),
            "fp_del_sistema_que_el_analista_escalo": int(((dec["categoria_sistema"] == config.CAT_FP)
                                                          & (dec["decision_analista"] != config.CAT_FP)).sum()),
        }
    if not ll.empty:
        guardrail = ll["stop_reason"].fillna("").str.startswith("guardrail:")
        llamadas = ll[~guardrail]
        out["llm"] = {"llamadas": int(len(llamadas)), "errores": int(llamadas["error"].notna().sum()),
                      "guardrails_activados": int(guardrail.sum()),
                      "costo_usd": round(float(llamadas["costo_usd"].fillna(0).sum()), 4),
                      "latencia_ms_media": round(float(llamadas["latencia_ms"].mean()), 0) if len(llamadas) else 0,
                      "por_modelo": llamadas["modelo"].value_counts().to_dict()}
    out["modelo_riesgo"] = {"version": risk_model.version(), "metricas": risk_model.metricas_modelo()}
    return out


@app.post("/metricas/registrar", tags=["operación"], dependencies=[Depends(allow("servicio_airflow", "administrador"))])
def registrar_metricas():
    """Guarda una foto de los KPIs en MLflow (experimento fraudguard-monitoreo). Lo llama Airflow cada día."""
    if not observabilidad.ping(max_edad_s=0)[0]:
        raise HTTPException(503, "MLflow no disponible")
    import mlflow

    m = metricas()
    planos = {"cortes_procesados": m["cortes_procesados"], "cortes_con_error": m["cortes_con_error"]}
    for k in ("media", "p95", "max"):
        if "latencia_s" in m:
            planos[f"latencia_{k}_s"] = m["latencia_s"][k]
    for k in ("casos", "filtrados_como_fp_pct", "escalados_al_analista"):
        if k in m:
            planos[k] = m[k]
    if "revision_analista" in m:
        planos["correcciones_analista_pct"] = m["revision_analista"]["correcciones_pct"]
        planos["fp_escalados_por_analista"] = m["revision_analista"]["fp_del_sistema_que_el_analista_escalo"]
    if "llm" in m:
        planos.update(llm_llamadas=m["llm"]["llamadas"], llm_errores=m["llm"]["errores"],
                      llm_costo_usd=m["llm"]["costo_usd"],
                      llm_guardrails_activados=m["llm"]["guardrails_activados"])
    cliente = mlflow.MlflowClient(config.MLFLOW_TRACKING_URI)
    exp = cliente.get_experiment_by_name("fraudguard-monitoreo")
    exp_id = exp.experiment_id if exp else cliente.create_experiment("fraudguard-monitoreo")
    run = cliente.create_run(exp_id, run_name=f"kpis-{now()[:10]}",
                             tags={"modelo_riesgo": risk_model.version(), "modelo_llm": config.LLM_MODEL})
    for k, v in planos.items():
        cliente.log_metric(run.info.run_id, k, float(v))
    cliente.set_terminated(run.info.run_id)
    return {"run_id": run.info.run_id, "metricas": planos}


@app.post("/modelo/recargar", tags=["operación"], dependencies=[Depends(allow("administrador"))])
def recargar_modelo():
    """Vuelve a leer el campeón del Model Registry (tras promover un modelo nuevo)."""
    b = risk_model.cargar(forzar=True)
    return {"modelo_riesgo": b.get("version", "sin modelo"), "metricas": b.get("metrics", {})}
