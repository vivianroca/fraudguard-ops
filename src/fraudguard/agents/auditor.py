"""Agente 2 - Auditor de Reglas e Historial.

Cruza cada caso contra listas de bloqueo y reglas vigentes, y calcula desviaciones (Z-score)
frente a la Base Histórica. 100% determinista (Pandas): el LLM nunca calcula métricas.
Los segmentos Alto / Medio / Bajo se auditan en paralelo.
"""
from __future__ import annotations

import json
import hashlib
import hmac
from concurrent.futures import ThreadPoolExecutor
from datetime import timezone
from functools import lru_cache
from typing import Optional
from zoneinfo import ZoneInfo

import pandas as pd

from fraudguard import config, risk_model
from fraudguard.agents.base import AgentError, BaseAgent
from fraudguard.fraud_dna import (FraudDnaConfig, FraudDnaEngine, load_source, target_from_transaction,
                                 unavailable_output)
from fraudguard.fraud_network import analyze_and_persist_windows
from fraudguard.schemas import (AuditorOutput, CasoAuditado, CasoSegmentado, FraudDnaEvent, FraudDnaRunOutput,
                                Hallazgo, IngestaOutput, MetricasCaso, NetworkAvailability)


@lru_cache(maxsize=1)
def base_historica() -> tuple[pd.DataFrame, dict]:
    perfiles_path = config.PROCESSED_DIR / "perfiles_clientes.parquet"
    listas_path = config.PROCESSED_DIR / "listas_bloqueo.json"
    if not perfiles_path.exists() or not listas_path.exists():
        raise AgentError("No existe la Base Histórica. Ejecute: python -m fraudguard.data_prep")
    perfiles = pd.read_parquet(perfiles_path).set_index("cliente_id")
    with open(listas_path, encoding="utf-8") as f:
        listas = json.load(f)
    for k in ("clientes", "tarjetas", "dispositivos", "dominios_email_riesgo"):
        listas[k] = set(listas[k])
    return perfiles, listas


class AuditorAgent(BaseAgent[IngestaOutput, AuditorOutput]):
    nombre = "Agente 2 - Auditor de Reglas e Historial"
    input_model = IngestaOutput
    output_model = AuditorOutput
    herramientas_permitidas = ("consulta_base_historica", "consulta_listas_bloqueo", "motor_reglas", "zscore",
                               "modelo_riesgo")

    def __init__(self, audit, run_id, perfiles: Optional[pd.DataFrame] = None, listas: Optional[dict] = None,
                 usar_modelo: Optional[bool] = None, fraud_dna_enabled: Optional[bool] = None,
                 fraud_dna_engine: Optional[FraudDnaEngine] = None):
        super().__init__(audit, run_id)
        self._perfiles, self._listas = perfiles, listas
        self._usar_modelo = risk_model.disponible() if usar_modelo is None else usar_modelo
        self._fraud_dna_enabled = config.DNA_ENABLED if fraud_dna_enabled is None else fraud_dna_enabled
        self._fraud_dna_engine = fraud_dna_engine

    def _run(self, data: IngestaOutput) -> AuditorOutput:
        self.use_tool("consulta_base_historica")
        self.use_tool("consulta_listas_bloqueo")
        if self._perfiles is None:
            self._perfiles, self._listas = base_historica()
        self.use_tool("motor_reglas")
        self.use_tool("zscore")
        if self._usar_modelo:
            self.use_tool("modelo_riesgo")
            # Una sola inferencia vectorizada para todo el reporte (antes de auditar en paralelo)
            ids = [t.transaction_id for c in data.casos for t in c.transacciones]
            self._scores = risk_model.score_transacciones(ids)
        por_segmento: dict[str, list[CasoSegmentado]] = {}
        for c in data.casos:
            por_segmento.setdefault(c.segmento, []).append(c)
        with ThreadPoolExecutor(max_workers=3) as ex:
            resultados = list(ex.map(lambda casos: [self.auditar(c) for c in casos], por_segmento.values()))
        auditados = {c.cliente_id: c for lote in resultados for c in lote}
        casos = [auditados[c.cliente_id] for c in data.casos]  # conserva el orden de ingesta
        dna = self._fraud_dna(data)
        self._log_dna_metrics(dna)
        network = self._fraud_network(data)
        self._log_network_metrics(network)
        return AuditorOutput(id_alerta=data.id_alerta, corte=data.corte, casos=casos, fraud_dna=dna,
                             fraud_network=network)

    def _fraud_network(self, data: IngestaOutput) -> NetworkAvailability:
        if not config.NETWORK_ENABLED:
            return NetworkAvailability(status="DISABLED", reason="feature_flag_off")
        if not config.DNA_EVENTS_PATH or not config.DNA_MANIFEST_PATH:
            return NetworkAvailability(status="SOURCE_UNAVAILABLE", reason="complete_event_source_or_manifest_not_configured")
        try:
            events, manifest = load_source(config.DNA_EVENTS_PATH, config.DNA_MANIFEST_PATH)
            expected_provenance = {
                "hmac_sha256_v1": ("fraudguard_customer", "hmac_sha256_v1"),
                "synthetic_sha256_v1": ("synthetic_fraud_dna", "synthetic_sha256_v1"),
            }
            if expected_provenance.get(data.id_provenance) != (
                    manifest.identifier_namespace, manifest.pseudonymization_version):
                return NetworkAvailability(status="SOURCE_UNAVAILABLE",
                                           reason="target_identifier_namespace_not_linkable")
            timestamps = [tx.fecha_hora for case in data.casos for tx in case.transacciones]
            if not timestamps:
                return NetworkAvailability(status="SOURCE_UNAVAILABLE", reason="empty_current_cut")
            tz = ZoneInfo(config.DNA_INPUT_TIMEZONE)
            as_of = min(ts.replace(tzinfo=tz) if ts.tzinfo is None else ts for ts in timestamps).astimezone(timezone.utc)
            result = analyze_and_persist_windows(
                events, manifest, as_of, enabled=True,
                engine=self.audit.engine,
                max_nodes=config.NETWORK_MAX_NODES, max_edges=config.NETWORK_MAX_EDGES,
                max_runtime_seconds=config.NETWORK_MAX_RUNTIME_SECONDS,
                max_response_bytes=config.NETWORK_MAX_RESPONSE_BYTES,
            )
            return result
        except Exception:
            # Graph failures remain isolated from rules, scores, category and HITL.
            return NetworkAvailability(status="SOURCE_UNAVAILABLE", reason="source_or_snapshot_persistence_unavailable")

    @staticmethod
    def _log_network_metrics(result: NetworkAvailability) -> None:
        from fraudguard import observabilidad
        with observabilidad.span("fraud_network_shadow", observabilidad.activo(),
                                 agente="fraud_network", version_modelo="fraud-network-features-v1") as span:
            observabilidad.salidas(span, fraud_network_status=result.status,
                                    fraud_network_events=result.events_seen,
                                    fraud_network_customers=result.customers_seen,
                                    fraud_network_nodes=sum((len(window.snapshot.nodes)
                                        if window.snapshot is not None else window.snapshot_node_count or 0)
                                        for window in result.windows),
                                    fraud_network_edges=sum((len(window.snapshot.edges)
                                        if window.snapshot is not None else window.snapshot_edge_count or 0)
                                        for window in result.windows),
                                    fraud_network_reason=result.reason)

    def _fraud_dna(self, data: IngestaOutput) -> FraudDnaRunOutput:
        if not self._fraud_dna_enabled:
            return FraudDnaRunOutput(status="DISABLED", reason="feature_flag_off")
        if not config.DNA_EVENTS_PATH or not config.DNA_MANIFEST_PATH:
            return unavailable_output("complete_event_source_or_manifest_not_configured")
        try:
            events, manifest = load_source(config.DNA_EVENTS_PATH, config.DNA_MANIFEST_PATH)
        except Exception:  # No incluir rutas locales, filas ni valores en errores/bitácoras.
            return unavailable_output("source_load_or_contract_invalid")
        engine = self._fraud_dna_engine or FraudDnaEngine(FraudDnaConfig(
            min_observations=config.DNA_MIN_OBSERVATIONS,
            min_history_days=config.DNA_MIN_HISTORY_DAYS,
            stale_after_days=config.DNA_STALE_AFTER_DAYS,
            window_min_observations=config.DNA_WINDOW_MIN_OBSERVATIONS,
            min_source_coverage_days=config.DNA_MIN_SOURCE_COVERAGE_DAYS,
        ))
        gate = engine.validate(events, manifest)
        if not gate.eligible:
            return unavailable_output(";".join(gate.reasons), events_seen=gate.events_seen,
                                     entities_seen=gate.entities_seen, missing_values=gate.missing_values,
                                     source_id=manifest.source_id, source_version=manifest.source_version)
        expected_provenance = {
            "hmac_sha256_v1": ("fraudguard_customer", "hmac_sha256_v1"),
            "synthetic_sha256_v1": ("synthetic_fraud_dna", "synthetic_sha256_v1"),
        }
        provenance = expected_provenance.get(data.id_provenance)
        if provenance is None or provenance != (manifest.identifier_namespace, manifest.pseudonymization_version):
            return unavailable_output("target_identifier_namespace_not_linkable", events_seen=gate.events_seen,
                                     entities_seen=gate.entities_seen, missing_values=gate.missing_values,
                                     source_id=manifest.source_id, source_version=manifest.source_version)
        try:
            tz = ZoneInfo(config.DNA_INPUT_TIMEZONE)
            targets = []
            for case in data.casos:
                for tx in case.transacciones:
                    timestamp = tx.fecha_hora
                    if timestamp.tzinfo is None:
                        timestamp = timestamp.replace(tzinfo=tz)
                    timestamp = timestamp.astimezone(timezone.utc)
                    event_id = _dna_target_event_id(self.run_id, tx.transaction_id, data.id_provenance)
                    targets.append(target_from_transaction(
                        event_id=event_id, entity_id=case.cliente_id, event_time=timestamp,
                        amount=float(tx.monto), product=tx.producto, card_id=tx.tarjeta_id,
                        device_id=tx.dispositivo_id,
                        region_id=None if tx.region is None else str(tx.region), manifest=manifest))
        except Exception:
            return unavailable_output("target_time_or_identifier_invalid", events_seen=gate.events_seen,
                                     entities_seen=gate.entities_seen, missing_values=gate.missing_values,
                                     source_id=manifest.source_id, source_version=manifest.source_version)
        result = engine.assess(events, manifest, targets)
        if result.status != "AVAILABLE":
            return result
        try:
            from fraudguard.fraud_dna_store import persist_shadow

            persist_shadow(self.audit.engine, events, targets, result.assessments)
        except Exception:
            # Missing migration/observability must not change existing Auditor decisions or block the API.
            return unavailable_output("shadow_persistence_schema_unavailable", events_seen=gate.events_seen,
                                     entities_seen=gate.entities_seen, missing_values=gate.missing_values,
                                     source_id=manifest.source_id, source_version=manifest.source_version)
        return result

    @staticmethod
    def _log_dna_metrics(result: FraudDnaRunOutput) -> None:
        from fraudguard import observabilidad

        with observabilidad.span("fraud_dna_shadow", observabilidad.activo(),
                                 agente="fraud_dna", version_modelo="fraud-dna-features-v1") as span:
            observabilidad.salidas(span, fraud_dna_status=result.status,
                                   fraud_dna_events=result.events_seen,
                                   fraud_dna_entities=result.entities_seen,
                                   fraud_dna_assessments=len(result.assessments),
                                   fraud_dna_reason=result.reason)

    def auditar(self, caso: CasoSegmentado) -> CasoAuditado:
        cfg, reglas, listas = config.rules()["auditor"], config.rules()["reglas"], self._listas
        tx = pd.DataFrame([t.model_dump() for t in caso.transacciones])
        perfil = self._perfiles.loc[caso.cliente_id] if caso.cliente_id in self._perfiles.index else None
        dias_hist = int(perfil["dias_activos"]) if perfil is not None else 0
        sin_historial = dias_hist < cfg["min_dias_historial"]

        monto_max = float(tx["monto"].max())
        z_tx = z_monto = ratio = None
        if perfil is not None:
            z_tx = (len(tx) - perfil["tx_diarias_media"]) / max(perfil["tx_diarias_std"], 1.0)
            z_monto = (monto_max - perfil["monto_medio"]) / max(perfil["monto_std"], 1.0)
            ratio = monto_max / max(perfil["monto_medio"], 1.0)
        tarjetas = tx["tarjeta_id"].dropna().unique()
        dispositivos = tx["dispositivo_id"].dropna().unique()
        share_riesgo = float(tx["producto"].isin(cfg["productos_riesgo"]).mean())

        H: list[Hallazgo] = []

        def add(rid: str, evidencia: str, ids=None):
            r = reglas[rid]
            H.append(Hallazgo(regla_id=rid, nombre=r["nombre"], dura=r["dura"], peso=r["peso"],
                              evidencia=evidencia, transaction_ids=[int(i) for i in (ids if ids is not None else [])]))

        if caso.cliente_id in listas["clientes"]:
            add("R01", "Cliente con fraude confirmado en la Base Histórica", tx["transaction_id"])
        hit = tx[tx["tarjeta_id"].isin(listas["tarjetas"])]
        if len(hit):
            add("R02", f"{len(hit)} tx con tarjeta en lista de bloqueo", hit["transaction_id"])
        hit = tx[tx["dispositivo_id"].isin(listas["dispositivos"])]
        if len(hit):
            add("R03", f"{len(hit)} tx desde dispositivo en lista de bloqueo", hit["transaction_id"])
        if z_tx is not None and not sin_historial and z_tx >= cfg["z_count_umbral"]:
            add("R04", f"{len(tx)} tx en el corte vs. media diaria {perfil['tx_diarias_media']:.1f} (Z={z_tx:.1f})")
        if z_monto is not None and not sin_historial and (
                z_monto >= cfg["z_monto_umbral"] or ratio >= cfg["ratio_monto_umbral"]):
            top = tx.loc[tx["monto"].idxmax(), "transaction_id"]
            add("R05", f"Monto máx {monto_max:,.2f} vs. media {perfil['monto_medio']:,.2f} "
                       f"(Z={z_monto:.1f}, x{ratio:.1f})", [top])
        hit = tx[tx["dominio_email"].isin(listas["dominios_email_riesgo"])]
        if len(hit):
            add("R06", f"{len(hit)} tx con dominio de alto riesgo ({', '.join(hit['dominio_email'].unique())})",
                hit["transaction_id"])
        if sin_historial:
            add("R07", f"Cliente con {dias_hist} día(s) en la Base Histórica: 'Sin Historial'")
        if len(tarjetas) >= 2:
            add("R08", f"{len(tarjetas)} tarjetas distintas en el mismo corte")
        if share_riesgo >= cfg["share_producto_riesgo"]:
            add("R09", f"{share_riesgo:.0%} de las tx en producto de alto riesgo {cfg['productos_riesgo']}")
        rafaga = _rafaga(tx, cfg["rafaga_minutos"], cfg["rafaga_n_tx"])
        if rafaga:
            add("R10", f"≥{cfg['rafaga_n_tx']} tx en {cfg['rafaga_minutos']} min", rafaga)

        s_max = s_mean = None
        if self._usar_modelo:
            mcfg = config.rules()["modelo_riesgo"]
            sc = self._scores.reindex(tx["transaction_id"].astype(int)).dropna()
            if len(sc):
                s_max, s_mean = float(sc.max()), float(sc.mean())
                if s_max >= mcfg["umbral_alto"]:
                    hit = sc[sc >= mcfg["umbral_alto"]]
                    add("R11", f"{len(hit)} tx con score de modelo ≥ {mcfg['umbral_alto']} (máx {s_max:.2f})", hit.index)
                elif s_max >= mcfg["umbral_medio"]:
                    hit = sc[sc >= mcfg["umbral_medio"]]
                    add("R12", f"{len(hit)} tx con score de modelo ≥ {mcfg['umbral_medio']} (máx {s_max:.2f})",
                        hit.index)

        score = 1.0
        for h in H:  # noisy-OR: combina pesos sin exceder 1
            score *= (1 - h.peso)
        metricas = MetricasCaso(
            tx_en_corte=len(tx), monto_total=round(float(tx["monto"].sum()), 2), monto_max=round(monto_max, 2),
            z_tx=_r(z_tx), z_monto_max=_r(z_monto), ratio_monto_vs_media=_r(ratio), dias_historial=dias_hist,
            n_tarjetas=len(tarjetas), n_dispositivos=len(dispositivos), share_producto_riesgo=round(share_riesgo, 3),
            score_modelo_max=_r(s_max, 4), score_modelo_medio=_r(s_mean, 4),
        )
        return CasoAuditado(cliente_id=caso.cliente_id, segmento=caso.segmento, sin_historial=sin_historial,
                            metricas=metricas, hallazgos=H, score_reglas=round(1 - score, 4))


def _rafaga(tx: pd.DataFrame, minutos: int, n: int) -> list[int]:
    if len(tx) < n:
        return []
    t = tx.sort_values("fecha_hora")
    ts = pd.to_datetime(t["fecha_hora"]).reset_index(drop=True)
    ids = t["transaction_id"].reset_index(drop=True)
    for i in range(len(ts) - n + 1):
        if ts[i + n - 1] - ts[i] <= pd.Timedelta(minutes=minutos):
            j = i + n - 1
            while j + 1 < len(ts) and ts[j + 1] - ts[i] <= pd.Timedelta(minutes=minutos):
                j += 1
            return ids[i:j + 1].astype(int).tolist()
    return []


def _dna_target_event_id(run_id: str, transaction_id: int, provenance: str) -> str:
    material = f"{run_id}|{transaction_id}".encode()
    if provenance == "synthetic_sha256_v1":
        return "syn_evt_" + hashlib.sha256(material).hexdigest()[:24]
    if provenance == "hmac_sha256_v1" and config.HASH_SALT:
        key = hashlib.sha256(config.HASH_SALT.encode()).digest()
        return hmac.new(key, material, hashlib.sha256).hexdigest()
    raise ValueError("target event identifier cannot be derived from configured provenance")


def _r(v, nd: int = 2) -> Optional[float]:
    return None if v is None else round(float(v), nd)
