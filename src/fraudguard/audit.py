"""Bitácora y base del producto (PostgreSQL en Docker, SQLite en pruebas y uso local).

Registra cada ejecución: ID de alerta, timestamps, agente activo, payloads de entrada/salida,
herramientas invocadas, latencia, llamadas al LLM, los casos dictaminados y la decisión del analista.
Las decisiones del analista son las etiquetas con las que se evalúa (y luego se reentrena) el sistema.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import pandas as pd
from sqlalchemy import (Boolean, Column, Float, Integer, MetaData, String, Table, Text, create_engine, delete,
                        insert, select, update)

from fraudguard import config

MAX_PAYLOAD_CHARS = 200_000
AUDIT_FIELDS = {"estado", "status", "agente", "run_id", "latencia_ms", "duracion_ms", "conteo", "n_casos",
                "n_transacciones", "categoria", "fuente", "regla_id", "herramientas", "bytes", "corte",
                "llm_habilitado", "modelo", "input_tokens", "output_tokens", "costo_usd", "stop_reason",
                "tipo_error", "version_modelo", "escalado_humano"}
SENSITIVE_TEXT = re.compile(r"(?i)([\w.+-]+@[\w.-]+\.[a-z]{2,}|(?:sk|or)-[A-Za-z0-9_-]{12,})")
CARD_NUMBER = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")

meta = MetaData()

ejecuciones = Table(
    "ejecuciones", meta,
    Column("run_id", String(32), primary_key=True), Column("id_alerta", String(64), index=True),
    Column("corte", String(8)), Column("archivo", String(255), index=True), Column("origen", String(32)),
    Column("inicio", String(40)), Column("fin", String(40)), Column("latencia_s", Float),
    Column("estado", String(20)), Column("n_casos", Integer), Column("llm_habilitado", Boolean),
    Column("modelo", String(128)), Column("version_modelo_riesgo", String(64)),
    Column("dictamen_reporte", String(64)), Column("conteo_por_categoria", Text),
    Column("resumen_fuente", String(16)), Column("informe_markdown", Text), Column("error", Text),
)
pasos_agente = Table(
    "pasos_agente", meta,
    Column("id", Integer, primary_key=True, autoincrement=True), Column("run_id", String(32), index=True),
    Column("agente", String(80)), Column("inicio", String(40)), Column("fin", String(40)),
    Column("latencia_ms", Float), Column("estado", String(20)), Column("payload_entrada", Text),
    Column("payload_salida", Text), Column("herramientas", Text), Column("error", Text),
)
llamadas_llm = Table(
    "llamadas_llm", meta,
    Column("id", Integer, primary_key=True, autoincrement=True), Column("run_id", String(32), index=True),
    Column("invocacion_id", String(32), index=True),
    Column("agente", String(80)), Column("modelo", String(128)), Column("inicio", String(40)),
    Column("latencia_ms", Float), Column("input_tokens", Integer), Column("output_tokens", Integer),
    Column("stop_reason", Text), Column("costo_usd", Float), Column("error", Text),
    Column("proveedor", String(128)), Column("modelo_usado", String(128)), Column("reasoning_tokens", Integer),
    Column("validez_estructural", Boolean), Column("validez_evidencia", Boolean),
    Column("request_id", String(128)), Column("costo_estimado_usd", Float),
)
solicitudes_http_llm = Table(
    "solicitudes_http_llm", meta,
    Column("id", Integer, primary_key=True, autoincrement=True), Column("run_id", String(32), index=True),
    Column("invocacion_id", String(32), index=True), Column("agente", String(80)),
    Column("modelo", String(128)), Column("secuencia", Integer), Column("inicio", String(40)),
    Column("fin", String(40)), Column("estado", String(24)), Column("emitida", Boolean, default=False),
    Column("status_code", Integer),
    Column("latencia_ms", Float), Column("tipo_error", String(80)),
)
casos = Table(
    "casos", meta,
    Column("id", Integer, primary_key=True, autoincrement=True), Column("run_id", String(32), index=True),
    Column("id_alerta", String(64)), Column("corte", String(8)), Column("cliente_id", String(64), index=True),
    Column("segmento", String(16)), Column("categoria", String(64)), Column("confianza", Float),
    Column("fuente", String(20)), Column("motivo", Text), Column("escalado_humano", Boolean),
    Column("prioridad", String(8)), Column("score_reglas", Float), Column("score_modelo", Float),
    Column("sin_historial", Boolean), Column("n_tx", Integer), Column("monto_total", Float),
    Column("reglas_activadas", Text), Column("hallazgos", Text), Column("metricas", Text),
    Column("sugerencia_llm", String(64)), Column("confianza_llm", Float),
)
decisiones_analista = Table(
    "decisiones_analista", meta,
    Column("id", Integer, primary_key=True, autoincrement=True), Column("run_id", String(32), index=True),
    Column("id_alerta", String(64)), Column("cliente_id", String(64), index=True),
    Column("categoria_sistema", String(64)), Column("decision_analista", String(64)),
    Column("comentario", Text), Column("analista", String(80)), Column("decidido_en", String(40)),
    Column("segundos_revision", Float),
)
revisiones_analista = Table(
    "revisiones_analista", meta,
    Column("run_id", String(32), primary_key=True), Column("id_alerta", String(64)),
    Column("analista", String(80)), Column("inicio", String(40)), Column("fin", String(40)),
    Column("segundos", Float), Column("n_casos", Integer), Column("n_escalados", Integer),
    Column("n_correcciones", Integer),
)
TABLAS = {t.name: t for t in (ejecuciones, pasos_agente, llamadas_llm, solicitudes_http_llm, casos, decisiones_analista,
                              revisiones_analista)}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _dump(obj) -> str:
    if obj is None:
        return ""
    if hasattr(obj, "model_dump"):
        obj = obj.model_dump()
    def safe(value):
        if isinstance(value, dict):
            return {k: safe(v) for k, v in value.items() if k in AUDIT_FIELDS}
        if isinstance(value, (list, tuple)):
            return [safe(v) for v in value[:100]]
        if isinstance(value, str):
            return CARD_NUMBER.sub("[REDACTADO]", SENSITIVE_TEXT.sub("[REDACTADO]", value[:500]))
        if value is None or isinstance(value, (int, float, bool)):
            return value
        return type(value).__name__
    s = json.dumps(safe(obj), default=str, ensure_ascii=False)
    return s if len(s) <= MAX_PAYLOAD_CHARS else s[:MAX_PAYLOAD_CHARS] + "...[truncado]"


def _safe_error(error) -> str | None:
    if error is None:
        return None
    raw = str(error)
    attempt = re.search(r"\[(principal|respaldo) intento \d+/\d+\]", raw)
    label = f"{attempt.group(1)} intento {attempt.group(0).split()[-1][:-1]}" if attempt else None
    category = "salida inválida" if "salida inválida" in raw.lower() else None
    if any(x in raw.lower() for x in ("429", "rate limit", "credits", "402")):
        category = "limite_proveedor"
    elif "timeout" in raw.lower() or "lento" in raw.lower():
        category = "timeout"
    elif "connection" in raw.lower() or "caida" in raw.lower():
        category = "conexion"
    elif "ok [" in raw.lower():
        category = "reintento_correcto"
    elif category is None:
        category = type(error).__name__
    return " ".join(x for x in (category, label) if x)


def _url(db: Path | str | None) -> str:
    if db is None:
        return config.DB_URL
    s = str(db)
    return s if "://" in s else f"sqlite:///{s}"


def _safe_filename(value: str) -> str:
    name = Path(value).name
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:120] or "reporte.csv"


_ENGINES: dict[str, object] = {}


class AuditLog:
    def __init__(self, db: Path | str | None = None):
        url = _url(db)
        if url.startswith("sqlite:///"):
            Path(url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
        if url not in _ENGINES:
            eng = create_engine(url, pool_pre_ping=True, future=True)
            meta.create_all(eng)
            _ENGINES[url] = eng
        self.engine = _ENGINES[url]

    def _exec(self, stmt):
        with self.engine.begin() as c:
            return c.execute(stmt)

    # --- ejecuciones ---
    def start_run(self, archivo: str, llm_habilitado: bool, modelo: str, origen: str = "manual",
                  version_modelo_riesgo: Optional[str] = None) -> str:
        run_id = uuid.uuid4().hex[:12]
        self._exec(insert(ejecuciones).values(run_id=run_id, archivo=_safe_filename(archivo), origen=origen, inicio=now(),
                                              estado="en_proceso", llm_habilitado=llm_habilitado, modelo=modelo,
                                              version_modelo_riesgo=version_modelo_riesgo))
        return run_id

    def end_run(self, run_id: str, *, estado: str, latencia_s: float, id_alerta=None, corte=None,
                n_casos=None, dictamen_reporte=None, error=None, informe=None) -> None:
        extra = {}
        if informe is not None:
            extra = dict(conteo_por_categoria=json.dumps(informe.conteo_por_categoria, ensure_ascii=False),
                         resumen_fuente=informe.resumen_fuente, informe_markdown=informe.markdown)
        self._exec(update(ejecuciones).where(ejecuciones.c.run_id == run_id).values(
            fin=now(), estado=estado, latencia_s=latencia_s, id_alerta=id_alerta, corte=corte, n_casos=n_casos,
            dictamen_reporte=dictamen_reporte, error=_safe_error(error), **extra))

    # --- pasos ---
    def log_step(self, run_id: str, agente: str, inicio: str, latencia_ms: float, estado: str,
                 entrada=None, salida=None, herramientas: list[str] | None = None, error: str | None = None) -> None:
        self._exec(insert(pasos_agente).values(
            run_id=run_id, agente=agente, inicio=inicio, fin=now(), latencia_ms=latencia_ms, estado=estado,
            payload_entrada=_dump(entrada), payload_salida=_dump(salida),
            herramientas=json.dumps(herramientas or [], ensure_ascii=False),
            error=(type(error).__name__ if error else None)))

    def log_llm(self, run_id: str, agente: str, modelo: str, inicio: str, latencia_ms: float,
                input_tokens=None, output_tokens=None, stop_reason=None, error=None, costo_usd=None,
                proveedor=None, modelo_usado=None, reasoning_tokens=None, validez_estructural=None,
                validez_evidencia=None, request_id=None, costo_estimado_usd=None, invocacion_id=None) -> None:
        self._exec(insert(llamadas_llm).values(
            run_id=run_id, invocacion_id=invocacion_id, agente=agente, modelo=modelo, inicio=inicio,
            latencia_ms=latencia_ms,
            input_tokens=input_tokens, output_tokens=output_tokens, stop_reason=stop_reason,
            costo_usd=costo_usd, error=_safe_error(error), proveedor=proveedor, modelo_usado=modelo_usado,
            reasoning_tokens=reasoning_tokens, validez_estructural=validez_estructural,
            validez_evidencia=validez_evidencia, request_id=request_id,
            costo_estimado_usd=costo_estimado_usd))

    def begin_http_request(self, run_id: str, invocacion_id: str, agente: str, modelo: str,
                           secuencia: int) -> int:
        """Persiste la reserva antes de emitir HTTP; no almacena URL, headers ni payload."""
        result = self._exec(insert(solicitudes_http_llm).values(
            run_id=run_id, invocacion_id=invocacion_id, agente=agente, modelo=modelo,
            secuencia=secuencia, inicio=now(), estado="reservada", emitida=False,
        ))
        return int(result.inserted_primary_key[0])

    def mark_http_request_emitted(self, row_id: int) -> None:
        self._exec(update(solicitudes_http_llm).where(solicitudes_http_llm.c.id == row_id).values(
            inicio=now(), estado="emitida", emitida=True,
        ))

    def finish_http_request(self, row_id: int, status_code: int | None, latencia_ms: float,
                            error_type: str | None = None, emitted: bool = True) -> None:
        if not emitted:
            state = "bloqueada_antes_de_envio"
        elif error_type:
            state = "error_transporte"
        elif status_code is not None and 200 <= status_code < 300:
            state = "respuesta_exitosa"
        else:
            state = "respuesta_error"
        self._exec(update(solicitudes_http_llm).where(solicitudes_http_llm.c.id == row_id).values(
            fin=now(), estado=state, status_code=status_code, latencia_ms=latencia_ms,
            tipo_error=error_type, emitida=emitted,
        ))

    # --- casos dictaminados ---
    def guardar_casos(self, run_id: str, auditoria, clasificacion) -> None:
        from fraudguard.revision import prioridad

        aud = {c.cliente_id: c for c in auditoria.casos}
        filas = []
        for d in clasificacion.dictamenes:
            c = aud[d.cliente_id]
            s = c.metricas.score_modelo_max
            filas.append(dict(
                run_id=run_id, id_alerta=clasificacion.id_alerta, corte=clasificacion.corte,
                cliente_id=d.cliente_id, segmento=d.segmento, categoria=d.categoria, confianza=d.confianza,
                fuente=d.fuente, motivo=d.motivo, escalado_humano=d.escalado_humano,
                prioridad=prioridad(d.categoria, s), score_reglas=d.score_reglas, score_modelo=s,
                sin_historial=c.sin_historial, n_tx=c.metricas.tx_en_corte, monto_total=c.metricas.monto_total,
                reglas_activadas=json.dumps(d.reglas_activadas),
                hallazgos=json.dumps([h.model_dump() for h in c.hallazgos], ensure_ascii=False),
                metricas=c.metricas.model_dump_json(), sugerencia_llm=d.sugerencia_llm,
                confianza_llm=d.confianza_llm))
        with self.engine.begin() as conn:
            conn.execute(delete(casos).where(casos.c.run_id == run_id))
            if filas:
                conn.execute(insert(casos), filas)

    # --- Human-in-the-Loop ---
    def log_decision(self, run_id: str, id_alerta: str, cliente_id: str, categoria_sistema: str,
                     decision_analista: str, comentario: str = "", segundos_revision: float | None = None,
                     analista: str | None = None) -> None:
        self._exec(insert(decisiones_analista).values(
            run_id=run_id, id_alerta=id_alerta, cliente_id=cliente_id, categoria_sistema=categoria_sistema,
            decision_analista=decision_analista, comentario=comentario, analista=analista, decidido_en=now(),
            segundos_revision=segundos_revision))

    def registrar_revision(self, run_id: str, id_alerta: str, analista: str, inicio: str, segundos: float,
                           decisiones: list[dict]) -> None:
        """Guarda la revisión de un reporte: una fila en revisiones_analista y una por caso en
        decisiones_analista. Si el analista vuelve a registrar el mismo reporte, se reemplaza.

        decisiones: dicts con cliente_id, categoria_sistema, decision_analista y comentario.
        """
        n_esc = sum(d["categoria_sistema"] != config.CAT_FP for d in decisiones)
        n_corr = sum(d["decision_analista"] != d["categoria_sistema"] for d in decisiones)
        fin = now()
        with self.engine.begin() as c:
            # revisiones_analista.run_id es PK: no reemplazar decisiones previas; mantener historial íntegro.
            c.execute(insert(revisiones_analista).values(
                run_id=run_id, id_alerta=id_alerta, analista=analista, inicio=inicio, fin=fin, segundos=segundos,
                n_casos=len(decisiones), n_escalados=n_esc, n_correcciones=n_corr))
            if decisiones:
                c.execute(insert(decisiones_analista), [dict(
                    run_id=run_id, id_alerta=id_alerta, cliente_id=d["cliente_id"],
                    categoria_sistema=d["categoria_sistema"], decision_analista=d["decision_analista"],
                    comentario=d.get("comentario") or "", analista=analista, decidido_en=fin,
                    segundos_revision=segundos) for d in decisiones])

    # --- consulta / exportación ---
    def table(self, name: str, run_id: str | None = None) -> pd.DataFrame:
        if name not in TABLAS:
            raise ValueError(f"tabla desconocida: {name}")
        t = TABLAS[name]
        q = select(t)
        if run_id:
            q = q.where(t.c.run_id == run_id)
        with self.engine.connect() as c:
            return pd.read_sql(q, c)

    def query(self, stmt) -> list[dict]:
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(stmt)]

    def export_json(self, run_id: str | None = None) -> str:
        data = {t: self.table(t, run_id).to_dict(orient="records") for t in TABLAS}
        return json.dumps(data, ensure_ascii=False, indent=1, default=str)
