"""Contratos de entrada/salida de cada agente (gobernanza por esquema).

Cada agente sólo acepta su modelo de entrada y sólo puede emitir su modelo de salida;
el orquestador valida ambos lados.
"""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, FiniteFloat

Categoria = Literal[
    "Sin Anomalía (Falso Positivo)",
    "Requiere Seguimiento Menor",
    "Posible Fraude Confirmado",
]
Segmento = Literal["Alto", "Medio", "Bajo"]
Corte = Literal["09:00", "12:00", "16:00"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------- Agente 1: Ingesta y Segmentación ----------
class Transaccion(Strict):
    transaction_id: int
    fecha_hora: datetime
    cliente_id: str = Field(min_length=8)
    tarjeta_id: Optional[str] = None
    monto: FiniteFloat = Field(ge=0)
    producto: Optional[str] = None
    tipo_tarjeta: Optional[str] = None
    red_tarjeta: Optional[str] = None
    region: Optional[FiniteFloat] = None
    distancia: Optional[FiniteFloat] = None
    dominio_email: Optional[str] = None
    tipo_dispositivo: Optional[str] = None
    dispositivo_id: Optional[str] = None
    segmento_tx: Segmento


class CasoSegmentado(Strict):
    cliente_id: str
    segmento: Segmento
    n_tx: int
    monto_total: FiniteFloat
    transacciones: list[Transaccion]


class IngestaInput(Strict):
    nombre_archivo: str
    corte_declarado: Optional[Corte] = None
    contenido_csv: bytes
    id_provenance: Literal["raw", "hmac_sha256_v1", "sha256_legacy_v0", "demo_legacy_v0"] = "raw"


class IngestaOutput(Strict):
    id_alerta: str
    corte: Corte
    n_transacciones: int
    pii_removida: list[str]
    casos: list[CasoSegmentado]


# ---------- Agente 2: Auditor de Reglas e Historial ----------
class Hallazgo(Strict):
    regla_id: str
    nombre: str
    dura: bool
    peso: FiniteFloat
    evidencia: str
    transaction_ids: list[int] = []


class MetricasCaso(Strict):
    tx_en_corte: int
    monto_total: FiniteFloat
    monto_max: FiniteFloat
    z_tx: Optional[FiniteFloat] = None
    z_monto_max: Optional[FiniteFloat] = None
    ratio_monto_vs_media: Optional[FiniteFloat] = None
    dias_historial: int = 0
    n_tarjetas: int
    n_dispositivos: int
    share_producto_riesgo: FiniteFloat
    score_modelo_max: Optional[FiniteFloat] = None
    score_modelo_medio: Optional[FiniteFloat] = None


class CasoAuditado(Strict):
    cliente_id: str
    segmento: Segmento
    sin_historial: bool
    metricas: MetricasCaso
    hallazgos: list[Hallazgo]
    score_reglas: FiniteFloat = Field(ge=0, le=1)


class AuditorOutput(Strict):
    id_alerta: str
    corte: Corte
    casos: list[CasoAuditado]


# ---------- Agente 3: Clasificador y Filtro de FP ----------
class DictamenLLM(BaseModel):
    """Salida estructurada que se le exige al LLM (Structured Outputs)."""
    model_config = ConfigDict(extra="forbid", strict=True)

    caso_ref: str = Field(min_length=9, max_length=9, pattern=r"^caso-\d{4}$")
    categoria: Categoria
    confianza: float = Field(ge=0, le=1, allow_inf_nan=False)
    reglas_citadas: list[Annotated[str, Field(min_length=3, max_length=4, pattern=r"^R\d{2}$")]] = Field(max_length=12)
    evidencia_refs: list[Annotated[str, Field(min_length=8, max_length=32,
                                              pattern=r"^EV-C\d{4}-(?:METRICAS|R\d{2})$")]] = Field(
                                                  min_length=1, max_length=20)

class LoteDictamenesLLM(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    dictamenes: list[DictamenLLM] = Field(min_length=1, max_length=25)


class Dictamen(Strict):
    cliente_id: str
    segmento: Segmento
    categoria: Categoria
    confianza: FiniteFloat = Field(ge=0, le=1)
    fuente: Literal["reglas", "llm", "politica_hitl"]
    motivo: str
    escalado_humano: bool
    score_reglas: FiniteFloat
    reglas_activadas: list[str]
    # Lo que sugirió el LLM aunque la política lo haya escalado (None si el caso no pasó por el LLM).
    sugerencia_llm: Optional[Categoria] = None
    confianza_llm: Optional[FiniteFloat] = Field(default=None, ge=0, le=1)


class ClasificadorOutput(Strict):
    id_alerta: str
    corte: Corte
    dictamenes: list[Dictamen]


# ---------- Agente 4: Sintetizador Ejecutivo ----------
class EvidenciaSeleccionada(Strict):
    model_config = ConfigDict(extra="forbid", strict=True)
    caso_ref: str = Field(min_length=9, max_length=9, pattern=r"^caso-\d{4}$")
    evidencia_refs: list[Annotated[str, Field(min_length=8, max_length=32,
                                             pattern=r"^EV-C\d{4}-(?:METRICAS|R\d{2})$")]] = Field(
                                                 min_length=1, max_length=20)


class ResumenLLM(BaseModel):
    """Solo selecciona evidencia catalogada; nunca redacta afirmaciones de informe."""
    model_config = ConfigDict(extra="forbid", strict=True)
    selecciones: list[EvidenciaSeleccionada] = Field(min_length=1, max_length=30)


class SintetizadorInput(Strict):
    auditoria: AuditorOutput
    clasificacion: ClasificadorOutput


class InformeEjecutivo(Strict):
    id_alerta: str
    corte: Corte
    dictamen_reporte: Categoria
    conteo_por_categoria: dict[str, int]
    resumen: str
    resumen_fuente: Literal["llm", "plantilla"]
    markdown: str
