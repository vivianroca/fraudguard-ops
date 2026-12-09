"""Contratos de entrada/salida de cada agente (gobernanza por esquema).

Cada agente sólo acepta su modelo de entrada y sólo puede emitir su modelo de salida;
el orquestador valida ambos lados.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, field_validator, model_validator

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
    id_provenance: Literal["raw", "hmac_sha256_v1", "sha256_legacy_v0", "demo_legacy_v0",
                           "synthetic_sha256_v1"] = "raw"


class IngestaOutput(Strict):
    id_alerta: str
    corte: Corte
    n_transacciones: int
    pii_removida: list[str]
    casos: list[CasoSegmentado]
    id_provenance: Literal["raw", "hmac_sha256_v1", "sha256_legacy_v0", "demo_legacy_v0",
                           "synthetic_sha256_v1"] = "raw"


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
    fraud_dna: Optional["FraudDnaRunOutput"] = None
    fraud_network: Optional["NetworkAvailability"] = None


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


# ---------- Fraud DNA (perfilamiento conductual en shadow mode) ----------
class FraudDnaEvent(Strict):
    """Evento mínimo de perfilamiento; no acepta etiquetas ni identificadores en claro."""
    event_id: str = Field(min_length=8, max_length=128)
    entity_id: str = Field(min_length=8, max_length=128)
    event_time: datetime
    amount: FiniteFloat = Field(ge=0)
    product: Optional[Literal["goods", "services", "cash", "digital", "fuel", "other",
                              "W", "C", "H", "R", "S"]] = None
    card_id: Optional[str] = Field(default=None, min_length=8, max_length=128)
    device_id: Optional[str] = Field(default=None, min_length=8, max_length=128)
    region_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    identifier_namespace: Literal["synthetic_fraud_dna", "fraudguard_customer"]
    pseudonymization_version: Literal["synthetic_sha256_v1", "hmac_sha256_v1"]
    key_version: str = Field(min_length=1, max_length=64)
    source_id: str = Field(min_length=1, max_length=128)
    source_version: str = Field(min_length=1, max_length=128)

    @field_validator("event_time")
    @classmethod
    def require_utc_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None or value.utcoffset().total_seconds() != 0:
            raise ValueError("event_time debe tener zona horaria UTC explícita")
        return value

    @model_validator(mode="after")
    def require_pseudonymous_identifiers(self):
        values = (self.entity_id, self.event_id, self.card_id, self.device_id)
        if self.identifier_namespace == "synthetic_fraud_dna":
            valid = re.fullmatch(r"syn_ent_[a-f0-9]{24}", self.entity_id) is not None
            valid = valid and re.fullmatch(r"syn_evt_[a-f0-9]{24}", self.event_id) is not None
            valid = valid and all(value is None or re.fullmatch(r"syn_(?:card|device)_[a-f0-9]{24}", value)
                                  for value in (self.card_id, self.device_id))
            if self.pseudonymization_version != "synthetic_sha256_v1" or not valid:
                raise ValueError("Los identificadores sintéticos deben usar namespace/version y formato explícitos")
        else:
            valid = all(value is None or re.fullmatch(r"[a-f0-9]{64}", value) for value in values)
            if self.pseudonymization_version != "hmac_sha256_v1" or not valid:
                raise ValueError("Los identificadores FraudGuard deben ser HMAC-SHA256 con versión explícita")
        return self


class FraudDnaSourceManifest(Strict):
    source_id: str = Field(min_length=1, max_length=128)
    source_version: str = Field(min_length=1, max_length=128)
    provenance: Literal["synthetic_generator_v1", "approved_complete_stream", "alert_selected_demo"]
    selection_policy: Literal["all_events", "selected_alerts"]
    event_stream_complete: bool
    coverage_start_at: datetime
    coverage_end_at: datetime
    timezone: Literal["UTC"]
    identifier_namespace: Literal["synthetic_fraud_dna", "fraudguard_customer", "demo_legacy"]
    pseudonymization_version: Literal["synthetic_sha256_v1", "hmac_sha256_v1", "demo_legacy_v0"]
    key_version: str = Field(min_length=1, max_length=64)
    generated_seed: Optional[int] = None
    declared_event_count: int = Field(ge=0)
    declared_entity_count: int = Field(ge=0)
    ground_truth_separate: bool
    coverage_days: Optional[FiniteFloat] = None
    observed_start_at: Optional[datetime] = None
    observed_end_at: Optional[datetime] = None
    generator_version: Optional[str] = Field(default=None, max_length=64)
    labels_file: Optional[str] = Field(default=None, max_length=128)
    events_file: Optional[str] = Field(default=None, max_length=128)
    targets_file: Optional[str] = Field(default=None, max_length=128)

    @field_validator("coverage_start_at", "coverage_end_at")
    @classmethod
    def require_utc_coverage(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None or value.utcoffset().total_seconds() != 0:
            raise ValueError("La cobertura temporal debe usar timestamps UTC explícitos")
        return value


class FraudDnaProfileState(Strict):
    state: Literal["NEW", "INSUFFICIENT", "ACTIVE", "STALE"]
    reason: Optional[Literal["no_prior_events", "minimum_observations", "minimum_history_age",
                             "stale_profile"]] = None
    n_observations: int = Field(ge=0)
    history_age_days: FiniteFloat = Field(ge=0)
    last_event_at: Optional[datetime] = None


class FraudDnaDistribution(Strict):
    n: int = Field(ge=0)
    median: Optional[FiniteFloat] = None
    mad: Optional[FiniteFloat] = Field(default=None, ge=0)
    q1: Optional[FiniteFloat] = None
    q3: Optional[FiniteFloat] = None
    iqr: Optional[FiniteFloat] = Field(default=None, ge=0)
    observed: Optional[FiniteFloat] = None
    robust_z: Optional[FiniteFloat] = None
    scale_method: Literal["mad", "iqr", "none"]
    evaluated: bool
    reason: Optional[Literal["insufficient_observations", "zero_mad_and_iqr", "no_observation",
                             "source_coverage_insufficient"]] = None


class FraudDnaTimeBucket(Strict):
    bucket: int = Field(ge=0, le=23)
    count: int = Field(ge=0)
    share: FiniteFloat = Field(ge=0, le=1)


class FraudDnaWeekdayBucket(Strict):
    bucket: int = Field(ge=0, le=6)
    count: int = Field(ge=0)
    share: FiniteFloat = Field(ge=0, le=1)


class FraudDnaWindowProfile(Strict):
    window_days: Literal[7, 30, 90, 180]
    window_start: datetime
    as_of: datetime
    evaluated: bool
    reason: Optional[Literal["source_coverage_insufficient", "insufficient_observations"]] = None
    n_events: int = Field(ge=0)
    active_days: int = Field(ge=0)
    amount: FraudDnaDistribution
    daily_frequency: FraudDnaDistribution
    calendar_daily_frequency: FraudDnaDistribution
    frequency_observed_unit: Literal["events_in_calendar_day_prefix"]
    frequency_elapsed_fraction: FiniteFloat = Field(ge=0, le=1)
    interarrival_minutes: FraudDnaDistribution
    hour_distribution: list[FraudDnaTimeBucket] = Field(max_length=24)
    weekday_distribution: list[FraudDnaWeekdayBucket] = Field(max_length=7)
    minutes_since_previous_event: Optional[FiniteFloat] = Field(default=None, ge=0)
    recent_frequency_per_day: Optional[FiniteFloat] = Field(default=None, ge=0)
    prior_frequency_per_day: Optional[FiniteFloat] = Field(default=None, ge=0)
    frequency_change_ratio: Optional[FiniteFloat] = None
    amount_change_ratio: Optional[FiniteFloat] = None
    product_mix_total_variation: Optional[FiniteFloat] = Field(default=None, ge=0, le=1)


class FraudDnaNovelty(Strict):
    card_new: Optional[bool] = None
    device_new: Optional[bool] = None
    region_new: Optional[bool] = None
    product_new: Optional[bool] = None
    evaluable: bool
    reason: Optional[Literal["insufficient_profile", "attribute_missing"]] = None


class FraudDnaAssessment(Strict):
    snapshot_id: str = Field(min_length=16, max_length=64)
    entity_id: str = Field(min_length=8, max_length=128)
    event_id: str = Field(min_length=8, max_length=128)
    event_time: datetime
    as_of: datetime
    profile_version: str = Field(min_length=1, max_length=64)
    feature_version: str = Field(min_length=1, max_length=64)
    source_id: str = Field(min_length=1, max_length=128)
    source_version: str = Field(min_length=1, max_length=128)
    identifier_namespace: Literal["synthetic_fraud_dna", "fraudguard_customer"]
    pseudonymization_version: Literal["synthetic_sha256_v1", "hmac_sha256_v1"]
    key_version: str = Field(min_length=1, max_length=64)
    profile_state: FraudDnaProfileState
    windows: list[FraudDnaWindowProfile] = Field(max_length=4)
    novelty: FraudDnaNovelty


class FraudDnaRunOutput(Strict):
    status: Literal["DISABLED", "SOURCE_UNAVAILABLE", "AVAILABLE"]
    reason: Optional[str] = Field(default=None, max_length=256)
    source_id: Optional[str] = None
    source_version: Optional[str] = None
    events_seen: int = Field(default=0, ge=0)
    entities_seen: int = Field(default=0, ge=0)
    missing_values: dict[str, int] = Field(default_factory=dict)
    assessments: list[FraudDnaAssessment] = Field(default_factory=list, max_length=10000)


# ---------- Fraud Network (análisis relacional experimental, independiente del dictamen) ----------
class GraphNode(Strict):
    node_id: str = Field(min_length=12, max_length=256)
    node_type: Literal["CUSTOMER", "CARD", "DEVICE"]
    identifier_namespace: Literal["synthetic_fraud_dna", "fraudguard_customer"]
    pseudonymization_version: Literal["synthetic_sha256_v1", "hmac_sha256_v1"]

    @model_validator(mode="after")
    def validate_namespace_node_key(self):
        expected = f"{self.node_type}:{self.identifier_namespace}:"
        if not self.node_id.startswith(expected):
            raise ValueError("node_id debe declarar tipo y namespace")
        return self


class GraphEdge(Strict):
    edge_id: str = Field(min_length=16, max_length=64)
    source: str = Field(min_length=12, max_length=256)
    target: str = Field(min_length=12, max_length=256)
    relation: Literal["CUSTOMER_USES_CARD", "CUSTOMER_USES_DEVICE"]
    event_count: int = Field(ge=1)
    first_seen_at: datetime
    last_seen_at: datetime
    amount_total: FiniteFloat = Field(ge=0)
    window_days: Literal[7, 30, 90, 180]
    source_id: str = Field(min_length=1, max_length=128)
    source_version: str = Field(min_length=1, max_length=128)

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def edge_timestamps_are_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() != timedelta(0):
            raise ValueError("GraphEdge requiere timestamps UTC explícitos")
        return value


class NetworkMetrics(Strict):
    node_id: str = Field(min_length=12, max_length=256)
    degree: int = Field(ge=0)
    degree_centrality: FiniteFloat = Field(ge=0)
    betweenness_centrality: FiniteFloat = Field(ge=0, le=1)
    pagerank: FiniteFloat = Field(ge=0, le=1)
    component_size: int = Field(ge=1)
    customer_projection_betweenness: Optional[FiniteFloat] = Field(default=None, ge=0, le=1)
    community_id: Optional[str] = Field(default=None, max_length=64)


class GraphSnapshot(Strict):
    snapshot_id: str = Field(min_length=16, max_length=64)
    as_of: datetime
    window_days: Literal[7, 30, 90, 180]
    graph_version: str = Field(min_length=1, max_length=64)
    feature_version: str = Field(min_length=1, max_length=64)
    source_id: str = Field(min_length=1, max_length=128)
    source_version: str = Field(min_length=1, max_length=128)
    identifier_namespace: Literal["synthetic_fraud_dna", "fraudguard_customer"]
    pseudonymization_version: Literal["synthetic_sha256_v1", "hmac_sha256_v1"]
    key_version: str = Field(min_length=1, max_length=64)
    source_complete: bool
    event_count: int = Field(ge=0)
    nodes: list[GraphNode] = Field(max_length=1000)
    edges: list[GraphEdge] = Field(max_length=3000)
    metrics: list[NetworkMetrics] = Field(max_length=1000)
    evidence: list["NetworkEvidence"] = Field(default_factory=list, max_length=10000)
    communities_seed: int = 42

    @field_validator("as_of")
    @classmethod
    def snapshot_as_of_is_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() != timedelta(0):
            raise ValueError("GraphSnapshot.as_of requiere UTC explícito")
        return value

    @model_validator(mode="after")
    def validate_references(self):
        node_ids = [node.node_id for node in self.nodes]
        edge_ids = [edge.edge_id for edge in self.edges]
        if len(node_ids) != len(set(node_ids)) or len(edge_ids) != len(set(edge_ids)):
            raise ValueError("GraphSnapshot no permite nodos o aristas duplicados")
        known = set(node_ids)
        if any(edge.source not in known or edge.target not in known for edge in self.edges):
            raise ValueError("Toda arista debe referenciar nodos del snapshot")
        by_id = {node.node_id: node.node_type for node in self.nodes}
        for edge in self.edges:
            if by_id[edge.source] != "CUSTOMER" or by_id[edge.target] not in {"CARD", "DEVICE"}:
                raise ValueError("Las aristas deben enlazar CUSTOMER con CARD/DEVICE")
            if (edge.relation == "CUSTOMER_USES_CARD") != (by_id[edge.target] == "CARD"):
                raise ValueError("El tipo de relación debe corresponder al nodo destino")
            window_start = self.as_of - timedelta(days=self.window_days)
            if edge.first_seen_at < window_start or edge.first_seen_at > edge.last_seen_at \
                    or edge.last_seen_at >= self.as_of:
                raise ValueError("La arista contiene tiempo futuro o fechas inconsistentes")
        refs = set(edge_ids)
        if any(ref not in refs for item in self.evidence for ref in item.evidence_refs):
            raise ValueError("Toda evidencia debe referenciar aristas verificables")
        return self


class EntityNeighborhood(Strict):
    entity_id: str = Field(min_length=8, max_length=128)
    depth: int = Field(ge=0, le=2)
    node_ids: list[str] = Field(max_length=1000)
    edge_ids: list[str] = Field(max_length=3000)


class NetworkEvidence(Strict):
    evidence_id: str = Field(min_length=16, max_length=64)
    signal_type: Literal["shared_device", "shared_card", "new_connection", "bridge_entity",
                         "community_membership", "connection_concentration", "structural_change"]
    entity_id: str = Field(min_length=8, max_length=128)
    observed_value: FiniteFloat = Field(ge=0)
    window_days: Literal[7, 30, 90, 180]
    as_of: datetime
    graph_version: str = Field(min_length=1, max_length=64)
    evidence_refs: list[str] = Field(min_length=1, max_length=20)
    limitation: str = Field(min_length=1, max_length=256)

    @field_validator("as_of")
    @classmethod
    def evidence_as_of_is_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() != timedelta(0):
            raise ValueError("NetworkEvidence.as_of requiere UTC explícito")
        return value


class SharedEntityLink(Strict):
    """Una entidad distinta al cliente investigado y refs que prueban el uso común."""
    entity_alias: str = Field(min_length=8, max_length=32, pattern=r"^ENTITY-\d{4}$")
    evidence_refs: list[str] = Field(min_length=2, max_length=4)

    @field_validator("evidence_refs")
    @classmethod
    def evidence_refs_unique(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("evidence_refs duplicadas")
        return value


class SharedArtifactRelation(Strict):
    artifact_type: Literal["DEVICE", "CARD"]
    artifact_alias: str = Field(min_length=10, max_length=32,
                                pattern=r"^ARTIFACT-\d{4,6}$")
    related_entities: list[SharedEntityLink] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def related_entities_unique(self):
        aliases = [item.entity_alias for item in self.related_entities]
        if len(aliases) != len(set(aliases)):
            raise ValueError("entidades relacionadas duplicadas dentro de un artefacto")
        return self


class SharedEntitiesResult(Strict):
    """Bounded, alias-only result for the MCP shared-entity query."""
    status: Literal["AVAILABLE", "NO_RELATIONS", "UNAVAILABLE", "OUT_OF_SCOPE",
                    "LIMIT_EXCEEDED"]
    target_alias: str = Field(min_length=8, max_length=32, pattern=r"^ENTITY-\d{4}$")
    snapshot_id: Optional[str] = Field(default=None, min_length=16, max_length=64)
    as_of: Optional[datetime] = None
    window_days: Optional[Literal[7, 30, 90, 180]] = None
    source_complete: bool = False
    related_entity_count: int = Field(default=0, ge=0, le=100)
    device_related_entity_count: int = Field(default=0, ge=0, le=100)
    card_related_entity_count: int = Field(default=0, ge=0, le=100)
    relations: list[SharedArtifactRelation] = Field(default_factory=list, max_length=50)
    evidence_refs: list[str] = Field(default_factory=list, max_length=100)
    limitation: str = Field(default="", max_length=256)

    @field_validator("as_of")
    @classmethod
    def shared_as_of_is_utc(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() != timedelta(0)):
            raise ValueError("as_of requiere UTC explícito")
        return value

    @model_validator(mode="after")
    def counts_and_refs_are_consistent(self):
        aliases: set[str] = set()
        expected_refs: set[str] = set()
        device_aliases: set[str] = set()
        card_aliases: set[str] = set()
        for relation in self.relations:
            target = device_aliases if relation.artifact_type == "DEVICE" else card_aliases
            target.add(relation.artifact_alias)
            for linked in relation.related_entities:
                if linked.entity_alias == self.target_alias:
                    raise ValueError("la entidad objetivo se excluye de related_entities")
                aliases.add(linked.entity_alias)
                expected_refs.update(linked.evidence_refs)
        device_entities = {link.entity_alias for relation in self.relations
                           if relation.artifact_type == "DEVICE" for link in relation.related_entities}
        card_entities = {link.entity_alias for relation in self.relations
                         if relation.artifact_type == "CARD" for link in relation.related_entities}
        if self.related_entity_count != len(aliases):
            raise ValueError("related_entity_count no coincide con aliases únicos")
        if self.device_related_entity_count != len(device_entities):
            raise ValueError("device_related_entity_count no coincide")
        if self.card_related_entity_count != len(card_entities):
            raise ValueError("card_related_entity_count no coincide")
        if set(self.evidence_refs) != expected_refs:
            raise ValueError("evidence_refs no coincide con relaciones")
        if len(self.evidence_refs) != len(expected_refs):
            raise ValueError("evidence_refs globales duplicadas")
        if self.status == "AVAILABLE" and self.relations and not self.source_complete:
            raise ValueError("no se admite conteo completo de fuente parcial")
        if self.status == "NO_RELATIONS" and (self.relations or self.evidence_refs or not self.source_complete):
            raise ValueError("NO_RELATIONS requiere fuente completa y resultado vacío")
        return self


class NetworkWindowAvailability(Strict):
    window_days: Literal[7, 30, 90, 180]
    status: Literal["AVAILABLE", "SOURCE_UNAVAILABLE"]
    reason: Optional[str] = Field(default=None, max_length=256)
    snapshot: Optional[GraphSnapshot] = None
    snapshot_id: Optional[str] = Field(default=None, min_length=16, max_length=64)
    snapshot_event_count: Optional[int] = Field(default=None, ge=0)
    snapshot_node_count: Optional[int] = Field(default=None, ge=0)
    snapshot_edge_count: Optional[int] = Field(default=None, ge=0)
    snapshot_payload_bytes: Optional[int] = Field(default=None, ge=0)
    build_elapsed_ms: Optional[FiniteFloat] = Field(default=None, ge=0)
    evidence: list[NetworkEvidence] = Field(default_factory=list, max_length=10000)

    @model_validator(mode="after")
    def snapshot_reference_is_consistent(self):
        if self.status == "AVAILABLE" and self.snapshot is None and self.snapshot_id is None:
            raise ValueError("available network window requires a snapshot or a persisted snapshot reference")
        if self.snapshot is not None and self.snapshot_id not in {None, self.snapshot.snapshot_id}:
            raise ValueError("network snapshot reference does not match embedded snapshot")
        return self


class NetworkAvailability(Strict):
    status: Literal["DISABLED", "SOURCE_UNAVAILABLE", "AVAILABLE"]
    reason: Optional[str] = Field(default=None, max_length=256)
    events_seen: int = Field(default=0, ge=0)
    customers_seen: int = Field(default=0, ge=0)
    source_complete: Optional[bool] = None
    requested_window_count: int = Field(default=4, ge=0, le=4)
    available_window_count: int = Field(default=0, ge=0, le=4)
    elapsed_ms: Optional[FiniteFloat] = Field(default=None, ge=0)
    windows: list[NetworkWindowAvailability] = Field(default_factory=list, max_length=4)


# ---------- Investigator Copilot (respuesta local estructurada; sin identidad en el prompt) ----------
InvestigatorIntent = Literal[
    "CONVERSATIONAL", "INFORMATIONAL", "ANALYSIS", "COMPARISON", "RECOMMENDATION",
    "FOLLOW_UP", "OUT_OF_SCOPE", "UNAUTHORIZED_ACTION", "CLARIFICATION", "INSUFFICIENT",
]
InvestigatorFocus = Literal[
    "CONVERSATION", "RULE_FREQUENCY", "HITL_LOAD", "EXECUTION_SUMMARY", "PRIORITIZATION",
    "PRIORITY_DISTRIBUTION", "CASE_EVIDENCE", "CASE_STATUS", "CASE_COMPARISON", "BEHAVIOR_PROFILE", "BEHAVIOR_CHANGE",
    "NETWORK_RELATIONSHIPS", "POLICY_DOCUMENTATION", "RISK_PROBABILITY", "RULE_COOCCURRENCE",
    "SCORE_DISTRIBUTION", "RISK_GROUP_PROFILE", "RISK_GROUP_COMPARISON",
    "OUT_OF_SCOPE", "UNAUTHORIZED_ACTION", "OTHER",
]


class InvestigatorConversationMessage(Strict):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=1200)
    evidence_refs: list[Annotated[str, Field(min_length=8, max_length=64,
                         pattern=r"^[A-Z0-9-]+$")]] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def only_assistant_messages_cite_evidence(self):
        if self.role == "user" and self.evidence_refs:
            raise ValueError("user conversation messages cannot introduce evidence refs")
        return self


class InvestigatorClaim(Strict):
    kind: Literal["FACT", "INFERENCE", "RECOMMENDATION"]
    text: str = Field(min_length=1, max_length=420)
    topics: list[InvestigatorFocus] = Field(min_length=1, max_length=5)
    evidence_refs: list[Annotated[str, Field(min_length=8, max_length=64,
                         pattern=r"^[A-Z0-9-]+$")]] = Field(min_length=1, max_length=10)


class InvestigatorSynthesisDraft(Strict):
    claims: list[InvestigatorClaim] = Field(min_length=1, max_length=12)
    limitations: list[Annotated[str, Field(min_length=1, max_length=120,
                             pattern=r"^[a-z0-9_:-]+$")]] = Field(default_factory=list, max_length=10)


INVESTIGATION_RESPONSE_MAX_CHARS = 6000


class InvestigationRequest(Strict):
    run_id: str = Field(min_length=12, max_length=32, pattern=r"^[a-f0-9]{12,32}$")
    case_ref: str = Field(min_length=9, max_length=9, pattern=r"^CASE-\d{4}$")
    question: str = Field(min_length=3, max_length=3000)


class InvestigationCompareRequest(Strict):
    run_id: str = Field(min_length=12, max_length=32, pattern=r"^[a-f0-9]{12,32}$")
    case_refs: list[Annotated[str, Field(min_length=9, max_length=9,
                         pattern=r"^CASE-\d{4}$")]] = Field(min_length=2, max_length=20)
    question: str = Field(min_length=3, max_length=3000)

    @model_validator(mode="after")
    def unique_aliases(self):
        if len(set(self.case_refs)) != len(self.case_refs):
            raise ValueError("case_refs debe contener aliases únicos")
        return self


class InvestigationResolutionGroups(Strict):
    group_a: list[Annotated[str, Field(min_length=9, max_length=9,
                                      pattern=r"^CASE-\d{4}$")]] = Field(min_length=1, max_length=20)
    group_b: list[Annotated[str, Field(min_length=9, max_length=9,
                                      pattern=r"^CASE-\d{4}$")]] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def groups_are_disjoint(self):
        if len(set(self.group_a)) != len(self.group_a) or len(set(self.group_b)) != len(self.group_b):
            raise ValueError("resolution_group_aliases_must_be_unique")
        if set(self.group_a) & set(self.group_b):
            raise ValueError("resolution_groups_must_be_disjoint")
        return self


class InvestigationUnifiedRequest(Strict):
    """Unified UI scope: one/many aliases, or a server-resolved complete run."""
    run_id: str = Field(min_length=12, max_length=32, pattern=r"^[a-f0-9]{12,32}$")
    case_refs: list[Annotated[str, Field(min_length=9, max_length=9,
                         pattern=r"^CASE-\d{4}$")]] = Field(default_factory=list, max_length=20)
    all_cases: bool = False
    exclude_case_refs: list[Annotated[str, Field(min_length=9, max_length=9,
                         pattern=r"^CASE-\d{4}$")]] = Field(default_factory=list, max_length=20)
    question: str = Field(min_length=3, max_length=3000)
    conversation_id: Optional[str] = Field(default=None, min_length=32, max_length=32,
                                           pattern=r"^[a-f0-9]{32}$")
    continuity_token: Optional[str] = Field(default=None, min_length=40, max_length=1200)
    # Optional experimental context; the server verifies owner and operational-run match.
    resolution_run_id: Optional[str] = Field(default=None, min_length=32, max_length=32,
                                             pattern=r"^[a-f0-9]{32}$")
    resolution_groups: Optional["InvestigationResolutionGroups"] = None
    conversation: list[InvestigatorConversationMessage] = Field(default_factory=list, max_length=10)

    @model_validator(mode="after")
    def validate_scope(self):
        if self.all_cases and self.case_refs:
            raise ValueError("full-run scope cannot include a partial alias list")
        if self.exclude_case_refs and not self.all_cases:
            raise ValueError("case exclusions are valid only for full-run scope")
        if len(set(self.exclude_case_refs)) != len(self.exclude_case_refs):
            raise ValueError("exclude_case_refs debe contener aliases únicos")
        if not self.all_cases and not 1 <= len(self.case_refs) <= 20:
            raise ValueError("select one to twenty cases, or explicitly request the full run")
        if len(set(self.case_refs)) != len(self.case_refs):
            raise ValueError("case_refs debe contener aliases únicos")
        if self.resolution_groups is not None:
            if self.resolution_run_id is None or self.all_cases:
                raise ValueError("resolution_groups_require_explicit_resolution_selection")
            group_refs = set(self.resolution_groups.group_a) | set(self.resolution_groups.group_b)
            if group_refs != set(self.case_refs):
                raise ValueError("resolution_groups_must_match_selected_aliases")
        if bool(self.conversation_id) != bool(self.continuity_token) or (
                bool(self.conversation) != bool(self.continuity_token)):
            raise ValueError("conversation context requires its signed continuity token")
        if self.conversation and self.conversation[-1].role != "assistant":
            raise ValueError("conversation context must end with an assistant turn")
        return self


class FraudMemorySearchRequest(Strict):
    query: str = Field(min_length=3, max_length=1000)
    top_k: int = Field(default=5, ge=1, le=8)
    sources: list[str] = Field(default_factory=list, max_length=10)
    as_of: Optional[datetime] = None


class InvestigationFinding(Strict):
    evidence_ref: str = Field(min_length=8, max_length=64)
    source: Literal["case", "fraud_dna", "fraud_network", "fraud_memory", "investigator_analytics"]
    summary: str = Field(min_length=1, max_length=500)
    facts: dict[str, str | int | float | bool | None] = Field(default_factory=dict, max_length=20)


class InvestigationBudget(Strict):
    logical_calls: int = Field(ge=0, le=15)
    http_requests: int = Field(ge=0, le=15)
    tool_calls: int = Field(ge=0, le=12)
    iterations: int = Field(ge=0, le=15)
    deadline_seconds: float = Field(gt=0, le=180)
    latency_ms: Optional[FiniteFloat] = Field(default=None, ge=0)
    input_tokens: Optional[int] = Field(default=None, ge=0)
    output_tokens: Optional[int] = Field(default=None, ge=0)
    reasoning_tokens: Optional[int] = Field(default=None, ge=0)
    cost_estimated_usd: Optional[FiniteFloat] = Field(default=None, ge=0)
    cost_actual_usd: Optional[FiniteFloat] = Field(default=None, ge=0)
    cost_reported_sum_usd: Optional[FiniteFloat] = Field(default=None, ge=0)
    cost_complete: bool = False
    session_budget_usd: Optional[FiniteFloat] = Field(default=None, ge=0)
    session_spent_usd: Optional[FiniteFloat] = Field(default=None, ge=0)
    session_reserved_usd: Optional[FiniteFloat] = Field(default=None, ge=0)
    session_remaining_usd: Optional[FiniteFloat] = Field(default=None, ge=0)


class ResolutionAdministrativeLimits(Strict):
    """Typed per-run ceilings editable through the versioned administrator Configuration."""
    max_logical_calls: int = Field(ge=2, le=200)
    max_http_requests: int = Field(ge=2, le=200)
    max_tool_calls: int = Field(ge=1, le=300)
    max_iterations: int = Field(ge=1, le=200)
    deadline_seconds: int = Field(ge=10, le=3600)
    max_cost_usd: FiniteFloat = Field(ge=0.001, le=1.0)


class InvestigationResponse(Strict):
    investigation_id: str = Field(min_length=32, max_length=32)
    case_ref: str = Field(min_length=8, max_length=32)
    mode: Literal["SINGLE_CASE", "COMPARE_CASES", "FULL_RUN"] = "SINGLE_CASE"
    case_refs: list[Annotated[str, Field(min_length=9, max_length=9,
                         pattern=r"^CASE-\d{4}$")]] = Field(default_factory=list, max_length=20)
    status: Literal["ANSWERED", "PARTIAL", "INSUFFICIENT", "UNAVAILABLE", "BLOCKED", "ERROR",
                    "CONVERSATIONAL", "OUT_OF_SCOPE", "UNAUTHORIZED_ACTION", "CLARIFICATION"]
    response_mode: Literal["GENERATED_VERIFIED", "DETERMINISTIC_VERIFIED", "INSUFFICIENT",
                           "CONVERSATIONAL", "OUT_OF_SCOPE", "UNAUTHORIZED_ACTION", "CLARIFICATION"]
    intent: InvestigatorIntent = "ANALYSIS"
    response: str = Field(min_length=1, max_length=INVESTIGATION_RESPONSE_MAX_CHARS)
    tools_used: list[Annotated[str, Field(min_length=1, max_length=80)]] = Field(default_factory=list, max_length=8)
    findings: list[InvestigationFinding] = Field(default_factory=list, max_length=20)
    claims: list[InvestigatorClaim] = Field(default_factory=list, max_length=12)
    data_gaps: list[str] = Field(default_factory=list, max_length=20)
    limitations: list[str] = Field(default_factory=list, max_length=20)
    budget: InvestigationBudget
    conversation_id: Optional[str] = Field(default=None, min_length=32, max_length=32,
                                           pattern=r"^[a-f0-9]{32}$")
    continuity_token: Optional[str] = Field(default=None, min_length=40, max_length=1200)


class InvestigatorDraft(Strict):
    """Salida interna del modelo: únicamente selecciona refs y códigos locales."""
    status: Literal["ANSWERED", "INSUFFICIENT"]
    intent: InvestigatorIntent
    topics: list[InvestigatorFocus] = Field(min_length=1, max_length=5)
    evidence_refs: list[Annotated[str, Field(min_length=8, max_length=64,
                                              pattern=r"^[A-Z0-9-]+$")]] = Field(max_length=20)
    limitation_codes: list[Annotated[str, Field(min_length=1, max_length=80,
                                                pattern=r"^[a-z0-9_:-]+$")]] = Field(max_length=10)

    @model_validator(mode="after")
    def consistent_status_and_evidence(self):
        no_evidence_intents = {"CONVERSATIONAL", "OUT_OF_SCOPE", "UNAUTHORIZED_ACTION", "CLARIFICATION"}
        if self.status == "ANSWERED" and self.intent in no_evidence_intents and self.evidence_refs:
            raise ValueError("non-investigative intents cannot select operational evidence")
        if self.status == "ANSWERED" and self.intent not in no_evidence_intents and not self.evidence_refs:
            raise ValueError("ANSWERED requiere referencias verificables")
        if self.status == "INSUFFICIENT" and self.evidence_refs:
            raise ValueError("INSUFFICIENT no debe seleccionar evidencia")
        if self.intent in no_evidence_intents and self.topics == ["OTHER"]:
            raise ValueError("non-investigative intent must declare its topic")
        if len(set(self.evidence_refs)) != len(self.evidence_refs):
            raise ValueError("Las referencias no se pueden duplicar")
        return self


# ---------- Fraud Resolution Agent (experimental; Shadow Mode is mandatory) ----------
ResolutionAction = Literal["CLOSURE_CANDIDATE", "CONTINUE_INVESTIGATION", "PRIORITY_ESCALATION", "ABSTAIN"]
ResolutionStatus = Literal["CREATED", "RUNNING", "COMPLETED", "PARTIAL", "FAILED"]
ResolutionSource = Literal[
    "operational_case", "operational_rules", "risk_model", "fraud_dna", "fraud_network",
    "fraud_memory", "human_review", "data_availability", "independent_case_mitigation",
]


class ResolutionPolicyConditions(Strict):
    require_sufficient_history: bool = True
    require_positive_evidence: bool = True
    require_independent_mitigation: bool = True
    require_score_consistency: bool = True
    require_no_active_rules: bool = True
    require_original_false_positive_category: bool = False
    require_behavioral_stability: bool = True
    require_escalation_for_high_priority_hitl: bool = False


class ResolutionPolicyThresholds(Strict):
    model_score_ceiling: Annotated[float, Field(ge=0.0, le=0.30)] = 0.20
    rule_score_ceiling: Annotated[float, Field(ge=0.0, le=0.30)] = 0.20
    score_disagreement_delta: Annotated[float, Field(ge=0.05, le=0.45)] = 0.30
    minimum_history_observations: Annotated[int, Field(ge=1, le=10000)] = 20
    minimum_evidence_count: Annotated[int, Field(ge=1, le=12)] = 2
    # Mandatory freshness gate; no policy profile may disable it.
    behavioral_snapshot_max_age_days: Annotated[int, Field(ge=1, le=180)] = 30


class ResolutionPolicySnapshot(Strict):
    policy_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    policy_version: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_.-]*$")
    profile: Literal["STRICT", "BALANCED", "FLEXIBLE", "CUSTOM"]
    conditions: ResolutionPolicyConditions
    thresholds: ResolutionPolicyThresholds
    actor_ref: str = Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9_.:-]+$")
    created_at: datetime
    config_hash: Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[a-f0-9]{64}$")]

    @field_validator("created_at")
    @classmethod
    def policy_timestamp_is_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None or value.utcoffset().total_seconds() != 0:
            raise ValueError("policy snapshot timestamp must use UTC")
        return value

    @model_validator(mode="after")
    def hash_matches_effective_configuration(self):
        payload = {"policy_id": self.policy_id, "policy_version": self.policy_version,
            "profile": self.profile, "conditions": self.conditions.model_dump(mode="json"),
            "thresholds": self.thresholds.model_dump(mode="json")}
        import hashlib, json
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()
        if digest != self.config_hash:
            raise ValueError("policy snapshot hash mismatch")
        return self


def _validate_resolution_text(value: str) -> str:
    if re.search(r"(?i)[\w.+-]+@[\w.-]+\.[a-z]{2,}", value):
        raise ValueError("resolution text cannot contain email addresses")
    if re.search(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", value):
        raise ValueError("resolution text cannot contain payment card numbers")
    if re.search(r"(?i)\b[a-f0-9]{32,64}\b", value):
        raise ValueError("resolution text cannot contain persistent identifiers")
    return value


class ResolutionEvidence(Strict):
    evidence_ref: Annotated[str, Field(min_length=8, max_length=64,
                                       pattern=r"^[A-Z0-9][A-Z0-9_-]+$")]
    source: ResolutionSource
    summary: str = Field(min_length=1, max_length=320)
    operational_run_id: Annotated[str, Field(min_length=12, max_length=32,
                                              pattern=r"^[a-f0-9]{12,32}$")]
    case_ref: Annotated[str, Field(min_length=9, max_length=9, pattern=r"^CASE-\d{4}$")]
    observed_at: Optional[datetime]
    window: Optional[str] = Field(default=None, max_length=80)
    metrics: dict[Annotated[str, Field(min_length=1, max_length=64,
                                       pattern=r"^[a-z][a-z0-9_]*$")],
                    str | int | FiniteFloat | bool | None] = Field(default_factory=dict, max_length=24)
    limitations: list[Annotated[str, Field(min_length=1, max_length=100,
                                           pattern=r"^[a-z0-9_:-]+$")]] = Field(default_factory=list, max_length=8)
    provenance: str = Field(min_length=1, max_length=80, pattern=r"^[a-z][a-z0-9_:-]*$")
    component_version: str = Field(min_length=1, max_length=64)

    @field_validator("summary")
    @classmethod
    def summary_is_minimized(cls, value: str) -> str:
        return _validate_resolution_text(value)

    @field_validator("observed_at")
    @classmethod
    def evidence_timestamp_is_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None
                                  or value.utcoffset().total_seconds() != 0):
            raise ValueError("evidence timestamps must use UTC")
        return value

    @field_validator("metrics")
    @classmethod
    def evidence_metrics_are_minimized(cls, value):
        for metric, item in value.items():
            if isinstance(item, str):
                _validate_resolution_text(item)
        return value


class ResolutionStatement(Strict):
    text: str = Field(min_length=1, max_length=420)
    evidence_refs: list[Annotated[str, Field(min_length=8, max_length=64,
                                              pattern=r"^[A-Z0-9][A-Z0-9_-]+$")]] = Field(
                                                  min_length=1, max_length=10)

    @field_validator("text")
    @classmethod
    def statement_is_minimized(cls, value: str) -> str:
        return _validate_resolution_text(value)


class ResolutionRun(Strict):
    resolution_run_id: Annotated[str, Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")]
    operational_run_id: Annotated[str, Field(min_length=12, max_length=32, pattern=r"^[a-f0-9]{12,32}$")]
    owner_ref: str = Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9_.:-]+$")
    status: ResolutionStatus
    started_at: datetime
    finished_at: Optional[datetime] = None
    eligible_cases: int = Field(ge=0, le=10000)
    processed_cases: int = Field(ge=0, le=10000)
    recommendation_count: int = Field(ge=0, le=10000)
    abstention_count: int = Field(ge=0, le=10000)
    error_count: int = Field(ge=0, le=10000)
    component_version: str = Field(min_length=1, max_length=64)
    policy_version: str = Field(min_length=1, max_length=64)
    config_version: str = Field(min_length=1, max_length=64)
    trace_id: Annotated[str, Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")]
    source_fingerprint: Optional[Annotated[str, Field(min_length=64, max_length=64,
                                                       pattern=r"^[a-f0-9]{64}$")]] = None
    policy_snapshot: Optional[ResolutionPolicySnapshot] = None
    configuration_snapshot: dict[str, Any] = Field(default_factory=dict, max_length=32)
    performance_metrics: dict[Annotated[str, Field(min_length=1, max_length=64,
                                                     pattern=r"^[a-z][a-z0-9_]*$")],
                               FiniteFloat | Annotated[str, Field(min_length=1, max_length=128)]] = Field(
                                                         default_factory=dict, max_length=96)
    shadow_mode: Literal[True] = True

    @field_validator("started_at", "finished_at")
    @classmethod
    def resolution_timestamps_are_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None
                                  or value.utcoffset().total_seconds() != 0):
            raise ValueError("resolution timestamps must use UTC")
        return value

    @model_validator(mode="after")
    def counts_and_lifecycle_are_consistent(self):
        if self.policy_snapshot is not None and (
                self.policy_snapshot.policy_version != self.policy_version
                or self.policy_snapshot.actor_ref != self.owner_ref):
            raise ValueError("policy snapshot version or actor must match Resolution Run")
        if self.processed_cases + self.error_count > self.eligible_cases:
            raise ValueError("processed_cases + error_count no puede exceder eligible_cases")
        if self.recommendation_count > self.processed_cases or self.abstention_count > self.recommendation_count:
            raise ValueError("conteos de recomendaciones incompatibles")
        if self.status in {"CREATED", "RUNNING"} and self.finished_at is not None:
            raise ValueError("una ejecución activa no puede tener finished_at")
        if self.status in {"COMPLETED", "PARTIAL", "FAILED"} and self.finished_at is None:
            raise ValueError("una ejecución terminal requiere finished_at")
        if self.status == "COMPLETED" and (self.error_count or self.processed_cases != self.eligible_cases):
            raise ValueError("COMPLETED requiere todos los casos procesados y ningún error")
        return self


class ResolutionRecommendation(Strict):
    recommendation_id: Annotated[str, Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")]
    resolution_run_id: Annotated[str, Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")]
    operational_run_id: Annotated[str, Field(min_length=12, max_length=32, pattern=r"^[a-f0-9]{12,32}$")]
    case_ref: Annotated[str, Field(min_length=9, max_length=9, pattern=r"^CASE-\d{4}$")]
    operational_category: Categoria
    action: ResolutionAction
    # `action` remains the authoritative final experimental recommendation. The extra fields
    # preserve the deterministic baseline and any separately validated model proposal.
    deterministic_action: Optional[ResolutionAction] = None
    deterministic_rationale: Optional[ResolutionStatement] = None
    generative_proposed_action: Optional[ResolutionAction] = None
    generative_rationale: list[ResolutionStatement] = Field(default_factory=list, max_length=8)
    generative_evidence_refs: list[Annotated[str, Field(min_length=8, max_length=64,
        pattern=r"^[A-Z0-9][A-Z0-9_-]+$")]] = Field(default_factory=list, max_length=24)
    proposal_validation_status: Literal["NOT_PROPOSED", "ACCEPTED", "REJECTED", "UNAVAILABLE"] = "NOT_PROPOSED"
    proposal_rejection_reasons: list[Annotated[str, Field(min_length=1, max_length=80,
        pattern=r"^[a-z][a-z0-9_:-]*$")]] = Field(default_factory=list, max_length=12)
    recommendation_origin: Literal["DETERMINISTIC_ONLY", "GENERATIVE_ENRICHED", "GENERATIVE_ACTION_CHANGED",
        "GENERATIVE_REJECTED", "GENERATIVE_UNAVAILABLE"] = "DETERMINISTIC_ONLY"
    human_review_still_required: Literal[True] = True
    rationale: Optional[ResolutionStatement] = None
    facts: list[ResolutionStatement] = Field(default_factory=list, max_length=12)
    inferences: list[ResolutionStatement] = Field(default_factory=list, max_length=8)
    favorable_evidence: list[ResolutionEvidence] = Field(default_factory=list, max_length=12)
    contradictory_evidence: list[ResolutionEvidence] = Field(default_factory=list, max_length=12)
    residual_risk_signals: list[ResolutionStatement] = Field(default_factory=list, max_length=8)
    information_limitations: list[Annotated[str, Field(min_length=1, max_length=100,
                                                         pattern=r"^[a-z0-9_:-]+$")]] = Field(
                                                             default_factory=list, max_length=12)
    available_sources: list[ResolutionSource] = Field(default_factory=list, max_length=8)
    unavailable_sources: list[ResolutionSource] = Field(default_factory=list, max_length=8)
    abstention_reason: Optional[Annotated[str, Field(min_length=1, max_length=100,
                                                      pattern=r"^[a-z0-9_:-]+$")]] = None
    component_version: str = Field(min_length=1, max_length=64)
    policy_version: str = Field(min_length=1, max_length=64)
    created_at: datetime
    trace_id: Annotated[str, Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")]
    shadow_mode: Literal[True] = True

    @field_validator("created_at")
    @classmethod
    def recommendation_timestamp_is_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None or value.utcoffset().total_seconds() != 0:
            raise ValueError("created_at must use UTC")
        return value

    @model_validator(mode="after")
    def validate_evidence_and_abstention(self):
        all_evidence = [*self.favorable_evidence, *self.contradictory_evidence]
        refs = [item.evidence_ref for item in all_evidence]
        if len(refs) != len(set(refs)):
            raise ValueError("Una referencia no puede aparecer como favorable y contradictoria ni duplicarse")
        catalog = set(refs)
        if self.deterministic_action is not None and self.deterministic_rationale is not None:
            if not set(self.deterministic_rationale.evidence_refs) <= catalog:
                raise ValueError("deterministic rationale cites unattached evidence")
        if not set(self.generative_evidence_refs) <= catalog:
            raise ValueError("generative rationale cites unattached evidence")
        for statement in self.generative_rationale:
            if not set(statement.evidence_refs) <= catalog:
                raise ValueError("generative rationale cites unattached evidence")
        cited = ([ref for row in [*self.facts, *self.inferences, *self.residual_risk_signals]
                 for ref in row.evidence_refs]
                 + (self.rationale.evidence_refs if self.rationale is not None else []))
        if not set(cited) <= catalog:
            raise ValueError("Las afirmaciones deben citar evidencia asociada a la recomendación")
        if set(self.available_sources) & set(self.unavailable_sources):
            raise ValueError("una fuente no puede estar disponible y no disponible simultáneamente")
        if (self.action == "ABSTAIN") != (self.abstention_reason is not None):
            raise ValueError("ABSTAIN requiere motivo; las demás acciones no lo aceptan")
        if self.action == "ABSTAIN" and (self.facts or self.inferences or self.residual_risk_signals):
            raise ValueError("ABSTAIN no presenta afirmaciones analíticas")
        if self.action == "ABSTAIN" and self.rationale is not None:
            raise ValueError("ABSTAIN utiliza abstention_reason en vez de una justificación de acción")
        if self.proposal_validation_status == "ACCEPTED" and self.generative_proposed_action is None:
            raise ValueError("accepted proposal requires a proposed action")
        if self.proposal_validation_status == "REJECTED" and not self.proposal_rejection_reasons:
            raise ValueError("rejected proposal requires rejection reasons")
        if self.recommendation_origin == "GENERATIVE_ACTION_CHANGED" and (
                self.generative_proposed_action is None
                or self.generative_proposed_action != self.action
                or self.deterministic_action == self.action):
            raise ValueError("changed action origin requires a different accepted proposal")
        if self.human_review_still_required is not True:
            raise ValueError("Resolution recommendations never replace human decisions")
        if self.action != "ABSTAIN" and (self.rationale is None or not self.favorable_evidence
                                          or not (self.facts or self.inferences)):
            raise ValueError("una recomendación requiere justificación y afirmaciones con evidencia")
        return self


class ResolutionRunSummary(Strict):
    resolution_run_id: str
    operational_run_id: str
    status: ResolutionStatus
    eligible_cases: int
    processed_cases: int
    recommendation_count: int
    abstention_count: int
    error_count: int
    actions: dict[ResolutionAction, int]
    started_at: datetime
    finished_at: Optional[datetime] = None
    shadow_mode: Literal[True] = True


class ResolutionRunView(Strict):
    """Public response for an authorized caller; omits the internal owner reference."""
    resolution_run_id: str
    operational_run_id: str
    status: ResolutionStatus
    started_at: datetime
    finished_at: Optional[datetime] = None
    eligible_cases: int
    processed_cases: int
    recommendation_count: int
    abstention_count: int
    error_count: int
    component_version: str
    policy_version: str
    config_version: str
    trace_id: str
    performance_metrics: dict[str, FiniteFloat | Annotated[str, Field(min_length=1, max_length=128)]]
    shadow_mode: Literal[True] = True


class ResolutionRunListItem(Strict):
    """Compact authorized selector item; detailed telemetry remains in the run detail endpoint."""
    resolution_run_id: str
    operational_run_id: str
    status: ResolutionStatus
    started_at: datetime
    finished_at: Optional[datetime] = None
    eligible_cases: int
    processed_cases: int
    recommendation_count: int
    shadow_mode: Literal[True] = True


class ResolutionRunListResponse(Strict):
    items: list[ResolutionRunListItem] = Field(max_length=100)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    total: int = Field(ge=0)


class ResolutionRecommendationListResponse(Strict):
    items: list[ResolutionRecommendation] = Field(max_length=100)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
    total: int = Field(ge=0)


class ResolutionGroupCompareRequest(Strict):
    group_a: list[Annotated[str, Field(min_length=9, max_length=9, pattern=r"^CASE-\d{4}$")]] = Field(min_length=1, max_length=200)
    group_b: Optional[list[Annotated[str, Field(min_length=9, max_length=9, pattern=r"^CASE-\d{4}$")]]] = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def groups_are_disjoint(self):
        if len(set(self.group_a)) != len(self.group_a) or (self.group_b and
                len(set(self.group_b)) != len(self.group_b)):
            raise ValueError("resolution_group_duplicates_invalid")
        if self.group_b and set(self.group_a) & set(self.group_b):
            raise ValueError("resolution_groups_overlap")
        return self


class ResolutionHumanReviewItem(Strict):
    case_ref: Annotated[str, Field(min_length=9, max_length=9, pattern=r"^CASE-\d{4}$")]
    decision: Literal["ACCEPT", "MODIFY", "REJECT"]
    modified_action: Optional[ResolutionAction] = None
    reason: Optional[str] = Field(default=None, max_length=500)

    @field_validator("reason")
    @classmethod
    def reason_is_trimmed(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        value = value.strip()
        return value or None

    @model_validator(mode="after")
    def decision_fields_are_consistent(self):
        if self.decision == "MODIFY":
            if self.modified_action is None:
                raise ValueError("MODIFY requires a different action")
        elif self.modified_action is not None:
            raise ValueError("modified_action is only valid for MODIFY")
        return self


class ResolutionHumanReviewRequest(Strict):
    request_id: Annotated[str, Field(min_length=36, max_length=36,
                                     pattern=r"^[a-f0-9-]{36}$")]
    items: list[ResolutionHumanReviewItem] = Field(min_length=1, max_length=50)

    @model_validator(mode="after")
    def selected_cases_are_unique(self):
        refs = [item.case_ref for item in self.items]
        if len(refs) != len(set(refs)):
            raise ValueError("duplicate case_ref in review batch")
        return self


class ResolutionRunStartRequest(Strict):
    operational_run_id: Annotated[str, Field(min_length=12, max_length=32,
        pattern=r"^[a-f0-9]{12,32}$")]
    policy_profile: Literal["STRICT", "BALANCED", "FLEXIBLE", "CUSTOM"] | None = None
    execution_mode: Literal["deterministic", "generative"] = "deterministic"
    shadow_mode: Literal[True]
    policy_overrides: dict[str, bool | int | float] = Field(default_factory=dict, max_length=14)

    @model_validator(mode="after")
    def custom_policy_is_valid(self):
        if self.policy_overrides and self.policy_profile != "CUSTOM":
            raise ValueError("policy_overrides_require_custom_profile")
        if self.policy_overrides:
            from fraudguard.resolution_policy import build_policy_snapshot
            build_policy_snapshot(actor_ref="request-validation", profile="CUSTOM",
                                  overrides=self.policy_overrides)
        return self

AuditorOutput.model_rebuild()
SintetizadorInput.model_rebuild()
GraphSnapshot.model_rebuild()
