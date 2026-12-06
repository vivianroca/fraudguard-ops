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
import threading
from contextlib import asynccontextmanager
from typing import Literal, Optional

import pandas as pd
from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from fraudguard import __version__, config, observabilidad, risk_model
from fraudguard.agents import AgentError
from fraudguard.audit import AuditLog, casos, decisiones_analista, ejecuciones, now, revisiones_analista
from fraudguard.auth import Principal, allow
from fraudguard.orchestrator import PersistenceError, run_pipeline

log = logging.getLogger("fraudguard.api")
ARCHIVO_VALIDO = re.compile(r"^alerta_\d{8}_\d{4}\.csv$")
_lock_bandeja = threading.Lock()


@asynccontextmanager
async def lifespan(_: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    AuditLog()  # crea el esquema si no existe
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


def _fila_caso(row: dict) -> dict:
    row = dict(row)
    row.pop("id", None)
    for k in ("reglas_activadas", "hallazgos", "metricas"):
        if row.get(k):
            row[k] = json.loads(row[k])
    return row


# ------------------------------------------------------------------ salud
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
    return [_fila_ejecucion(r) for r in _audit().query(q)]


@app.get("/alertas/{run_id}", tags=["alertas"], dependencies=[Depends(allow("analista", "administrador"))])
def detalle_alerta(run_id: str, solo_escalados: bool = False):
    audit = _audit()
    filas = audit.query(select(ejecuciones).where(ejecuciones.c.run_id == run_id))
    if not filas:
        raise HTTPException(404, "Ejecución no encontrada")
    q = select(casos).where(casos.c.run_id == run_id)
    if solo_escalados:
        q = q.where(casos.c.escalado_humano.is_(True))
    lista = [_fila_caso(r) for r in audit.query(q)]
    orden = {config.CAT_FRAUDE: 0, config.CAT_SEGUIMIENTO: 1, config.CAT_FP: 2}
    lista.sort(key=lambda c: (orden[c["categoria"]], c["prioridad"] != "Alta", -(c["score_modelo"] or 0)))
    return {**_fila_ejecucion(filas[0]), "casos": lista}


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
