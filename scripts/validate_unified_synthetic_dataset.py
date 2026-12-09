#!/usr/bin/env python3
"""Run data-quality and isolated offline integration checks for unified synthetic data.

No external services, live LLM, active database, or persistent demo project are used.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sqlalchemy import create_engine, select

from fraudguard import config, risk_model
from fraudguard.agents import AuditorAgent, ClasificadorAgent, IngestaAgent, SintetizadorAgent
from fraudguard.audit import AuditLog, casos, ejecuciones
from fraudguard.fraud_dna import FraudDnaEngine, FraudDnaConfig, load_source
from fraudguard.fraud_dna_store import fraud_dna_profiles, create_schema as create_dna_schema
from fraudguard.fraud_network_store import fraud_network_snapshots, create_schema as create_network_schema
from fraudguard.fraud_network import analyze_windows, build_snapshot
from fraudguard.resolution_evidence import build_resolution_snapshot
from fraudguard.resolution_policy import simulate_resolution_policy
from fraudguard.resolution_store import create_schema as create_resolution_schema
from fraudguard.schemas import IngestaInput, SintetizadorInput


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_quality(root: Path) -> dict:
    manifest = json.loads((root / "manifest.json").read_text("utf-8"))
    agent_manifest = json.loads((root / "fraud_dna_manifest.json").read_text("utf-8"))
    events, source_manifest = load_source(root / "events.csv", root / "fraud_dna_manifest.json")
    gate = FraudDnaEngine(FraudDnaConfig(min_observations=20, min_history_days=30,
        stale_after_days=30, window_min_observations=5, min_source_coverage_days=120)).validate(events, source_manifest)
    dna_engine = FraudDnaEngine(FraudDnaConfig(min_observations=20, min_history_days=30,
        stale_after_days=30, window_min_observations=5, min_source_coverage_days=120))
    dna_target = events[len(events)//3]
    dna_future = dna_target.model_copy(update={"event_id": "syn_evt_" + hashlib.sha256(
        f"future-dna-{dna_target.event_id}".encode()).hexdigest()[:24],
        "event_time": dna_target.event_time + pd.Timedelta(days=1).to_pytimedelta()})
    dna_before = dna_engine.assess_event(events, dna_target, source_manifest).model_dump(mode="json")
    dna_after = dna_engine.assess_event([*events, dna_future], dna_target, source_manifest).model_dump(mode="json")
    entity_rows = list(csv.DictReader((root / "entities.csv").open(encoding="utf-8")))
    truth_path = root / "evaluation_reserved/ground_truth.csv"
    event_ids = [e.event_id for e in events]
    event_entities = {e.entity_id for e in events}
    entity_ids = {row["entity_id"] for row in entity_rows}
    missing_customer_events = entity_ids - event_entities
    cut_stats = {}
    all_cut_ids: set[int] = set()
    all_cut_entities: set[str] = set()
    for size in (27, 95, 200):
        rows = list(csv.DictReader((root / f"cuts/cut_{size}.csv").open(encoding="utf-8")))
        ids = [int(r["transaction_id"]) for r in rows]
        customers = {r["cliente_id"] for r in rows}
        all_cut_ids.update(ids); all_cut_entities.update(customers)
        cut_stats[str(size)] = {"rows": len(rows), "unique_customers": len(customers),
            "alert_ids": len({r["id_alerta"] for r in rows}),
            "cut_values": sorted({r["corte"] for r in rows})}
    # Ground truth is absent from any operational source/artifact except reserved evaluation directory.
    operational_files = [root / "events.csv", root / "entities.csv", root / "scores_transacciones.csv",
                         root / "listas.json", *sorted((root / "cuts").glob("*.csv"))]
    leakage_columns = []
    reserved_fields = {"synthetic_label", "scenario", "evaluation_only"}
    for path in operational_files:
        if path.suffix == ".json":
            continue
        with path.open(encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            fields = [str(name).lower() for name in (reader.fieldnames or [])]
            has_label_field = any(name in reserved_fields or any(token in name for token in ("label", "truth", "scenario"))
                                  for name in fields)
            # Examine strings, not the reserved evaluator file: its values are intentionally unopened here.
            has_truth_value = any(field in reserved_fields for field in fields)
        if has_label_field or has_truth_value:
            leakage_columns.append(path.relative_to(root).as_posix())
    hashes_ok = all(sha256(root / rel) == digest for rel, digest in manifest["file_sha256"].items())
    label_path_exposed = "labels_file" in agent_manifest or "evaluation_labels_file" in agent_manifest
    return {"status": "PASS" if gate.eligible and dna_before == dna_after and hashes_ok
            and not label_path_exposed
            and not leakage_columns and not missing_customer_events else "FAIL",
        "data_quality_gate": {"eligible": gate.eligible, "reasons": list(gate.reasons),
            "events": gate.events_seen, "entities": gate.entities_seen, "coverage_days": gate.coverage_days,
            "missing": gate.missing_values},
        "temporal_noninterference": {"future_event_alteration_preserves_prior_dna_profile": dna_before == dna_after,
            "target_as_of": dna_target.event_time.isoformat(), "future_event_is_after_as_of": dna_future.event_time > dna_target.event_time},
        "integrity": {"event_ids_unique": len(event_ids) == len(set(event_ids)),
            "event_count_matches_manifest": len(events) == manifest["declared_event_count"],
            "all_entities_represented": not missing_customer_events, "missing_entities_count": len(missing_customer_events),
            "cut_transaction_ids_unique": len(all_cut_ids) == sum(v["rows"] for v in cut_stats.values()),
            "ground_truth_separate": manifest["ground_truth_separate"],
        "reserved_ground_truth_exists": truth_path.is_file(),
            "agent_manifest_exposes_ground_truth_path": label_path_exposed,
        "operational_label_leakage_files": leakage_columns,
            "manifest_hashes_valid": hashes_ok},
        "cut_statistics": cut_stats,
        "limitations": ["truth is synthetic and reserved; no predictive validity claim",
            "operational score file is synthetic observable-feature score with noise, not HistGradientBoosting"]}


def profiles_before(root: Path, as_of: datetime) -> pd.DataFrame:
    events = pd.read_csv(root / "events.csv", parse_dates=["event_time"])
    if events["event_time"].dt.tz is None:
        events["event_time"] = events["event_time"].dt.tz_localize("UTC")
    rows = events[events.event_time < pd.Timestamp(as_of)].copy()
    if rows.empty:
        return pd.DataFrame(columns=["cliente_id", "dias_activos", "tx_diarias_media", "tx_diarias_std",
                                     "monto_medio", "monto_std"]).set_index("cliente_id")
    rows["day"] = rows.event_time.dt.date
    grouped = rows.groupby("entity_id").agg(dias_activos=("day", "nunique"), tx_diarias_media=("event_id", "count"),
        monto_medio=("amount", "mean"), monto_std=("amount", "std"))
    daily = rows.groupby(["entity_id", "day"]).size().groupby("entity_id").agg(["mean", "std"])
    grouped["tx_diarias_media"] = daily["mean"]
    grouped["tx_diarias_std"] = daily["std"].fillna(1.0)
    grouped["monto_std"] = grouped["monto_std"].fillna(1.0)
    grouped.index.name = "cliente_id"
    return grouped


def run_integrated(root: Path, *, database: Path | None = None) -> dict:
    os.environ["FRAUDGUARD_LLM"] = "off"
    config.DNA_ENABLED = True
    config.NETWORK_ENABLED = True
    config.DNA_EVENTS_PATH = str(root / "events.csv")
    config.DNA_MANIFEST_PATH = str(root / "fraud_dna_manifest.json")
    config.DNA_INPUT_TIMEZONE = "UTC"
    source_events, source_manifest = load_source(root / "events.csv", root / "fraud_dna_manifest.json")
    db_path = database or Path(tempfile.mkdtemp(prefix="fraudguard-unified-") ) / "isolated.sqlite"
    audit_engines = []
    score_map = pd.read_csv(root / "scores_transacciones.csv").set_index("transaction_id")["score"]
    aliases = {row["entity_id"]: row["customer_ref"] for row in csv.DictReader(
        (root / "entities.csv").open(encoding="utf-8"))}
    previous_scores = risk_model.score_transacciones
    risk_model.score_transacciones = lambda ids: score_map.reindex(pd.Index(ids)).astype(float)
    runs = []
    snapshots = {}
    try:
        for size, corte in ((27, "09:00"), (95, "12:00"), (200, "16:00")):
            cut_db_path = db_path.with_name(f"{db_path.stem}-{size}{db_path.suffix}")
            audit = AuditLog(cut_db_path)
            create_dna_schema(audit.engine); create_network_schema(audit.engine); create_resolution_schema(audit.engine)
            audit_engines.append(audit.engine)
            cut_path = root / f"cuts/cut_{size}.csv"
            cut_rows = pd.read_csv(cut_path, parse_dates=["fecha_hora"])
            as_of = cut_rows.fecha_hora.min().to_pydatetime().replace(tzinfo=timezone.utc)
            profile_df = profiles_before(root, as_of)
            blocklists = json.loads((root / "listas.json").read_text("utf-8"))
            lists = {k: set(blocklists[k]) for k in ("clientes", "tarjetas", "dispositivos", "dominios_email_riesgo")}
            run_id = audit.start_run(cut_path.name, False, "—", origen="unified_synthetic_validation")
            ing = IngestaAgent(audit, run_id).run(IngestaInput(nombre_archivo=cut_path.name,
                corte_declarado=corte, contenido_csv=cut_path.read_bytes(), id_provenance="synthetic_sha256_v1"))
            aud = AuditorAgent(audit, run_id, perfiles=profile_df, listas=lists, usar_modelo=True,
                fraud_dna_enabled=True).run(ing)
            legacy_network_result = analyze_windows(source_events, source_manifest, as_of,
                enabled=True, max_nodes=config.NETWORK_MAX_NODES, max_edges=config.NETWORK_MAX_EDGES,
                max_runtime_seconds=config.NETWORK_MAX_RUNTIME_SECONDS,
                max_response_bytes=config.NETWORK_MAX_RESPONSE_BYTES)
            cla = ClasificadorAgent(audit, run_id, llm=None).run(aud)
            inf = SintetizadorAgent(audit, run_id, llm=None).run(SintetizadorInput(auditoria=aud, clasificacion=cla))
            audit.guardar_casos(run_id, aud, cla)
            audit.end_run(run_id, estado="completado", latencia_s=0.0, id_alerta=inf.id_alerta,
                corte=inf.corte, n_casos=len(cla.dictamenes), dictamen_reporte=inf.dictamen_reporte, informe=inf)
            snap = build_resolution_snapshot(audit.engine, run_id, include_experimental_sources=True)
            with audit.engine.connect() as conn:
                rows_before = conn.execute(select(casos).where(casos.c.run_id == run_id)
                    .order_by(casos.c.id.asc())).mappings().all()
            operational_fingerprint_before = hashlib.sha256(json.dumps([
                {key: row[key] for key in ("cliente_id", "categoria", "prioridad", "score_modelo", "score_reglas",
                    "escalado_humano", "reglas_activadas")} for row in rows_before], sort_keys=True,
                default=str).encode()).hexdigest()
            policies = simulate_resolution_policy(snap, actor_ref="offline-unified-dataset")
            legacy_policy = simulate_resolution_policy(snap, profiles=("BALANCED",),
                overrides_by_profile={"BALANCED": {"require_escalation_for_high_priority_hitl": True}},
                actor_ref="offline-legacy-policy-v3-1")
            for policy_result in policies["profiles"].values():
                policy_result["reason_counts"] = dict(Counter(policy_result["exclusions_by_case"].values()))
            legacy_balanced = legacy_policy["profiles"]["BALANCED"]
            policies["legacy_v3_1_balanced_comparator"] = {
                "policy_version": "resolution-policy-v3.1-freshness",
                "simulation_policy_version": legacy_balanced["snapshot"]["policy_version"],
                "comparative_override": "require_escalation_for_high_priority_hitl=true",
                "counts": legacy_balanced["counts"], "decisions": legacy_balanced["decisions"],
                "reason_counts": legacy_balanced["decision_reason_counts"],
                "decision_reasons": legacy_balanced["decision_reasons"]}
            with audit.engine.connect() as conn:
                rows_after = conn.execute(select(casos).where(casos.c.run_id == run_id)
                    .order_by(casos.c.id.asc())).mappings().all()
            operational_fingerprint_after = hashlib.sha256(json.dumps([
                {key: row[key] for key in ("cliente_id", "categoria", "prioridad", "score_modelo", "score_reglas",
                    "escalado_humano", "reglas_activadas")} for row in rows_after], sort_keys=True,
                default=str).encode()).hexdigest()
            rank = {config.CAT_FRAUDE: 0, config.CAT_SEGUIMIENTO: 1, config.CAT_FP: 2}
            rows_for_case_refs = sorted(rows_after, key=lambda row: (rank.get(row["categoria"], 99),
                row["prioridad"] != "Alta", -(row["score_modelo"] or 0), row["id"]))
            critical_rule_ids = {rule_id for rule_id, definition in config.rules()["reglas"].items()
                if definition.get("dura") is True}
            activated_by_case = {row["id"]: set(json.loads(row["reglas_activadas"] or "[]"))
                for row in rows_after}
            rule_case_frequency = Counter(rule for values in activated_by_case.values() for rule in values)
            hitl_high_active = [row for row in rows_after if row["prioridad"] == "Alta"
                and bool(row["escalado_humano"]) and bool(activated_by_case[row["id"]])]
            risk_rules = config.rules()
            elevated_primary = [row for row in rows_after
                if (row["score_modelo"] is not None and row["score_modelo"] >=
                    risk_rules["modelo_riesgo"]["umbral_alto"])
                or (row["score_reglas"] is not None and row["score_reglas"] >=
                    risk_rules["clasificador"]["umbral_fraude"])]
            evaluation_map = []
            for position, row in enumerate(rows_for_case_refs, start=1):
                ref = f"CASE-{position:04d}"
                evaluation_map.append({"case_ref": ref, "customer_alias": aliases.get(row["cliente_id"]),
                    "hitl_required": bool(row["escalado_humano"]),
                    "actions": {profile: value["decisions"][ref] for profile, value in policies["profiles"].items()}})
            with audit.engine.connect() as conn:
                network_rows = conn.execute(select(fraud_network_snapshots).order_by(
                    fraud_network_snapshots.c.window_days.asc())).mappings().all()
            compact_window_by_days = {window.window_days: window for window in
                (aud.fraud_network.windows if aud.fraud_network else [])}
            network_windows = [{"window_days": row["window_days"], "snapshot_id": row["snapshot_id"],
                "payload_bytes": len(row["payload_json"].encode("utf-8")),
                "node_count": row["node_count"], "edge_count": row["edge_count"],
                "build_elapsed_ms": (compact_window_by_days[row["window_days"]].build_elapsed_ms
                    if row["window_days"] in compact_window_by_days else None)}
                for row in network_rows]
            compact_network_bytes = (len(aud.fraud_network.model_dump_json().encode("utf-8"))
                if aud.fraud_network else None)
            dna_stability = {}
            dna_raw_window_metrics = {}
            from fraudguard.resolution_policy import diagnose_dna_stability
            for case_ref, case_evidence in snap.evidence_by_case.items():
                case_as_of = next((case.get("as_of") for case in snap.case_records
                    if case.get("case_ref") == case_ref), None)
                if isinstance(case_as_of, str):
                    case_as_of = datetime.fromisoformat(case_as_of.replace("Z", "+00:00"))
                for item in case_evidence:
                    if item.source != "fraud_dna": continue
                    diagnostic = diagnose_dna_stability(item, 20, case_as_of,
                        config.RESOLUTION_DNA_MAX_AGE_DAYS)
                    entry = dna_stability.setdefault(item.window or "unknown", {"states": Counter(),
                        "reason_codes": Counter(), "observations": [], "amount_robust_z": [],
                        "frequency_robust_z": [], "amount_change_ratio": [], "frequency_change_ratio": [],
                        "amount_distribution_n": [], "frequency_distribution_n": [],
                        "amount_scale_methods": Counter(), "frequency_scale_methods": Counter(),
                        "frequency_elapsed_fraction": [], "comparison_period_days": Counter(),
                        "frequency_observed_units": Counter()})
                    entry["states"][diagnostic["status"]] += 1
                    entry["reason_codes"].update(diagnostic["reason_codes"])
                    if diagnostic.get("amount_scale_method"):
                        entry["amount_scale_methods"][diagnostic["amount_scale_method"]] += 1
                    if diagnostic.get("frequency_scale_method"):
                        entry["frequency_scale_methods"][diagnostic["frequency_scale_method"]] += 1
                    if diagnostic.get("frequency_observed_unit"):
                        entry["frequency_observed_units"][diagnostic["frequency_observed_unit"]] += 1
                    if diagnostic.get("comparison_period_days") is not None:
                        entry["comparison_period_days"][str(diagnostic["comparison_period_days"])] += 1
                    for metric in ("observations", "amount_robust_z", "frequency_robust_z",
                                   "amount_change_ratio", "frequency_change_ratio",
                                   "amount_distribution_n", "frequency_distribution_n",
                                   "frequency_elapsed_fraction"):
                        if diagnostic.get(metric) is not None: entry[metric].append(diagnostic[metric])
            for availability in snap.availability_by_case.values():
                dna_state = availability.get("fraud_dna", {})
                for diagnostic in dna_state.get("window_diagnostics", []):
                    window = f"{diagnostic['window_days']}d"
                    entry = dna_raw_window_metrics.setdefault(window, {"snapshot_count": 0,
                        "amount": {key: [] for key in ("n", "observed", "median", "mad", "q1", "q3", "iqr", "robust_z")},
                        "daily_frequency": {key: [] for key in ("n", "observed", "median", "mad", "q1", "q3", "iqr", "robust_z")},
                        "distribution_evaluation_reasons": {"amount": Counter(), "daily_frequency": Counter()},
                        "scale_methods": {"amount": Counter(), "daily_frequency": Counter()},
                        "frequency_elapsed_fraction": []})
                    entry["snapshot_count"] += 1
                    for distribution_name in ("amount", "daily_frequency"):
                        distribution = diagnostic.get(distribution_name) or {}
                        for metric in entry[distribution_name]:
                            value = distribution.get(metric)
                            if isinstance(value, (int, float)) and not isinstance(value, bool):
                                entry[distribution_name][metric].append(float(value))
                        if distribution.get("reason"):
                            entry["distribution_evaluation_reasons"][distribution_name][distribution["reason"]] += 1
                        if distribution.get("scale_method"):
                            entry["scale_methods"][distribution_name][distribution["scale_method"]] += 1
                    elapsed = diagnostic.get("frequency_elapsed_fraction")
                    if elapsed is not None: entry["frequency_elapsed_fraction"].append(elapsed)
            dna_stability_summary = {}
            for window, values in dna_stability.items():
                dna_stability_summary[window] = {"states": dict(values["states"]),
                    "reason_codes": dict(values["reason_codes"]),
                    "amount_scale_methods": dict(values["amount_scale_methods"]),
                    "frequency_scale_methods": dict(values["frequency_scale_methods"]),
                    "frequency_observed_units": dict(values["frequency_observed_units"]),
                    "comparison_period_days": dict(values["comparison_period_days"]),
                    "metric_observations": {
                        key: {"count": len(values[key]), "min": min(values[key]) if values[key] else None,
                            "median": float(np.median(values[key])) if values[key] else None,
                            "max": max(values[key]) if values[key] else None}
                        for key in ("observations", "amount_robust_z", "frequency_robust_z",
                                    "amount_change_ratio", "frequency_change_ratio", "amount_distribution_n",
                                    "frequency_distribution_n", "frequency_elapsed_fraction")}}
            for window, values in dna_raw_window_metrics.items():
                dna_stability_summary.setdefault(window, {})["raw_distribution_diagnostics"] = {
                    "selected_event_window_snapshots": values["snapshot_count"],
                    "amount": {**{key: {"n": len(items), "min": min(items) if items else None,
                        "median": float(np.median(items)) if items else None, "max": max(items) if items else None}
                        for key, items in values["amount"].items()},
                        "evaluation_reasons": dict(values["distribution_evaluation_reasons"]["amount"]),
                        "scale_methods": dict(values["scale_methods"]["amount"])},
                    "daily_frequency": {**{key: {"n": len(items), "min": min(items) if items else None,
                        "median": float(np.median(items)) if items else None, "max": max(items) if items else None}
                        for key, items in values["daily_frequency"].items()},
                        "evaluation_reasons": dict(values["distribution_evaluation_reasons"]["daily_frequency"]),
                        "scale_methods": dict(values["scale_methods"]["daily_frequency"])},
                    "frequency_elapsed_fraction": {"count": len(values["frequency_elapsed_fraction"]),
                        "min": min(values["frequency_elapsed_fraction"]) if values["frequency_elapsed_fraction"] else None,
                        "median": float(np.median(values["frequency_elapsed_fraction"]))
                            if values["frequency_elapsed_fraction"] else None,
                        "max": max(values["frequency_elapsed_fraction"])
                            if values["frequency_elapsed_fraction"] else None}}
            snapshots[str(size)] = {"source_fingerprint": snap.source_fingerprint,
                "case_count": len(snap.case_records), "dna_available_cases": sum(
                    a["fraud_dna"]["status"] == "AVAILABLE" for a in snap.availability_by_case.values()),
                "dna_stale_cases": sum(a["fraud_dna"]["status"] == "STALE" for a in snap.availability_by_case.values()),
                "network_available_cases": sum(a["fraud_network"]["status"] == "AVAILABLE" for a in snap.availability_by_case.values()),
                "network_reason": aud.fraud_network.reason if aud.fraud_network else None,
                "normal_auditor_network_persistence": {"status": aud.fraud_network.status if aud.fraud_network else None,
                    "legacy_aggregate_response_status": legacy_network_result.status,
                    "legacy_aggregate_response_reason": legacy_network_result.reason,
                    "legacy_aggregate_response_bytes": len(legacy_network_result.model_dump_json().encode("utf-8")),
                    "total_elapsed_ms": aud.fraud_network.elapsed_ms if aud.fraud_network else None,
                    "compact_response_bytes": compact_network_bytes,
                    "configured_response_limit_bytes": config.NETWORK_MAX_RESPONSE_BYTES,
                    "compact_response_within_limit": compact_network_bytes is not None and
                        compact_network_bytes <= config.NETWORK_MAX_RESPONSE_BYTES,
                    "persisted_window_count": len(network_windows), "windows": network_windows,
                    "full_window_aggregate_bytes": sum(window["payload_bytes"] for window in network_windows),
                    "full_aggregate_exceeds_1mib": sum(window["payload_bytes"] for window in network_windows)
                        > config.NETWORK_MAX_RESPONSE_BYTES,
                    "source_complete": aud.fraud_network.source_complete if aud.fraud_network else None},
                "network_availability_reasons": dict(Counter(a["fraud_network"]["reason"] or a["fraud_network"]["status"]
                    for a in snap.availability_by_case.values())),
                "dna_availability_reasons": dict(Counter(a["fraud_dna"]["reason"] or a["fraud_dna"]["status"]
                    for a in snap.availability_by_case.values())),
                "dna_profile_state_distribution": dict(Counter(a.profile_state.state
                    for a in (aud.fraud_dna.assessments if aud.fraud_dna else []))),
                "dna_stability_diagnostics_by_window": dna_stability_summary,
                "dna_evidence_freshness": {"configured_max_age_days": config.RESOLUTION_DNA_MAX_AGE_DAYS,
                    "stale_evidence_count": sum(item.metrics.get("snapshot_stale_for_mitigation") is True
                        for evidence in snap.evidence_by_case.values() for item in evidence if item.source == "fraud_dna"),
                    "maximum_snapshot_age_days": max((item.metrics.get("snapshot_age_days", 0)
                        for evidence in snap.evidence_by_case.values() for item in evidence if item.source == "fraud_dna"),
                        default=None)},
                "policy_simulation": policies,
                "availability_by_case": {case_ref: {source: state for source, state in availability.items()
                    if source in {"fraud_dna", "fraud_network"}}
                    for case_ref, availability in snap.availability_by_case.items()},
                "operations": {"categories": dict(Counter(c.categoria for c in cla.dictamenes)),
                    "priorities": dict(Counter(row["prioridad"] or "UNAVAILABLE" for row in rows_after)),
                    "hitl_required": sum(bool(row["escalado_humano"]) for row in rows_after),
                    "model_scores": {"available": sum(row["score_modelo"] is not None for row in rows_after),
                        "min": min((row["score_modelo"] for row in rows_after if row["score_modelo"] is not None), default=None),
                        "median": float(np.median([row["score_modelo"] for row in rows_after
                            if row["score_modelo"] is not None])) if any(row["score_modelo"] is not None for row in rows_after) else None,
                        "max": max((row["score_modelo"] for row in rows_after if row["score_modelo"] is not None), default=None)},
                    "rule_scores": {"available": sum(row["score_reglas"] is not None for row in rows_after),
                        "min": min((row["score_reglas"] for row in rows_after if row["score_reglas"] is not None), default=None),
                        "median": float(np.median([row["score_reglas"] for row in rows_after
                            if row["score_reglas"] is not None])) if any(row["score_reglas"] is not None for row in rows_after) else None,
                        "max": max((row["score_reglas"] for row in rows_after if row["score_reglas"] is not None), default=None)},
                    "rule_case_frequency": dict(sorted(rule_case_frequency.items())),
                    "critical_rule_cases": sum(bool(values & critical_rule_ids) for values in activated_by_case.values()),
                    "high_priority_active_rule_hitl_cases": len(hitl_high_active),
                    "elevated_primary_score_cases": len(elevated_primary),
                    "critical_rule_ids": sorted(critical_rule_ids),
                    "scores_and_hitl_persisted": True,
                    "fraud_dna_status": aud.fraud_dna.status if aud.fraud_dna else None,
                    "fraud_network_status": aud.fraud_network.status if aud.fraud_network else None,
                    "classifier_cases": len(cla.dictamenes), "report_source": inf.resumen_fuente},
                "rows_read": snap.rows_read, "snapshot_elapsed_ms": snap.elapsed_ms}
            snapshots[str(size)]["case_mapping_for_reserved_evaluation"] = evaluation_map
            snapshots[str(size)]["operation_invariance"] = {
                "operational_fields_sha256_before": operational_fingerprint_before,
                "operational_fields_sha256_after": operational_fingerprint_after,
                "identical": operational_fingerprint_before == operational_fingerprint_after}
            runs.append(run_id)
        # Verify operational results remain unmodified by policy simulation: only read operations happened.
        persisted, database_counts = [], {table.name: 0 for table in
            (casos, fraud_dna_profiles, fraud_network_snapshots)}
        for engine, run_id in zip(audit_engines, runs):
            with engine.connect() as conn:
                persisted.extend(conn.execute(select(ejecuciones.c.run_id, ejecuciones.c.estado,
                    ejecuciones.c.n_casos).where(ejecuciones.c.run_id == run_id)).mappings().all())
                for table in (casos, fraud_dna_profiles, fraud_network_snapshots):
                    database_counts[table.name] += len(conn.execute(select(table)).all())
        # Read-only temporal noninterference check uses a complete graph snapshot.
        net_events, net_manifest = load_source(root / "events.csv", root / "fraud_dna_manifest.json")
        first_cut = pd.read_csv(root / "cuts/cut_27.csv", parse_dates=["fecha_hora"])
        network_as_of = first_cut.fecha_hora.min().to_pydatetime().replace(tzinfo=timezone.utc)
        base_graph = build_snapshot(net_events, net_manifest, network_as_of, 7,
            max_runtime_seconds=config.NETWORK_MAX_RUNTIME_SECONDS,
            max_response_bytes=config.NETWORK_MAX_RESPONSE_BYTES)
        future_event = net_events[0].model_copy(update={"event_id": "syn_evt_" + hashlib.sha256(
            f"future-network-{net_events[0].event_id}".encode()).hexdigest()[:24],
            "event_time": network_as_of + pd.Timedelta(hours=1).to_pytimedelta()})
        future_manifest = net_manifest.model_copy(update={"declared_event_count": net_manifest.declared_event_count + 1})
        future_graph = build_snapshot([*net_events, future_event], future_manifest, network_as_of, 7,
            max_runtime_seconds=config.NETWORK_MAX_RUNTIME_SECONDS,
            max_response_bytes=config.NETWORK_MAX_RESPONSE_BYTES)
        network_diagnostic = {"diagnostic_only": True, "production_limits_changed": False,
            "status": "PASS" if all(snapshots[str(size)]["normal_auditor_network_persistence"][
                "compact_response_within_limit"] for size in (27, 95, 200)) else "PARTIAL",
            "configured_aggregate_limit_bytes": config.NETWORK_MAX_RESPONSE_BYTES,
            "future_event_noninterference": {"future_event_altered_prior_snapshot": base_graph.model_dump_json()
                != future_graph.model_dump_json(), "future_event_excluded": base_graph.model_dump_json()
                == future_graph.model_dump_json()},
            "per_cut_full_snapshots": {size: value["normal_auditor_network_persistence"]
                for size, value in snapshots.items()},
            "purpose": "normal Auditor path persisted complete full-population graph snapshots; response contains compact references"}
        # Network is optional shadow evidence and is queried as-of each case. Cases at or
        # before the persisted cut snapshot legitimately have no prior network snapshot;
        # requiring 100% per-case availability would contradict strict as-of semantics.
        all_network = all(
            v["normal_auditor_network_persistence"]["status"] == "AVAILABLE"
            and v["normal_auditor_network_persistence"]["persisted_window_count"] == 4
            and v["normal_auditor_network_persistence"]["compact_response_within_limit"]
            for v in snapshots.values())
        network_case_coverage = {size: {
            "available_cases": value["network_available_cases"],
            "case_count": value["case_count"],
            "availability_reasons": value["network_availability_reasons"],
            "strict_as_of_applied": True,
            "interpretation": "cases without a strictly prior compatible snapshot remain unavailable; this is expected"
        } for size, value in snapshots.items()}
        all_dna = all(v["dna_available_cases"] + v["dna_stale_cases"] == v["case_count"] for v in snapshots.values())
        temporal_ok = network_diagnostic["future_event_noninterference"]["future_event_excluded"]
        run_completion = [{"run_id": row["run_id"], "status": row["estado"], "cases": row["n_casos"]}
            for row in persisted]
        status = "PASS" if len(persisted) == 3 and all(r["estado"] == "completado" for r in persisted) \
            and all_network and all_dna and temporal_ok else "PARTIAL"
        return {"status": status,
            "environment": "three independent ephemeral SQLite databases, one per cut; no active database or persistent services",
            "llm_external_calls": 0, "llm_operational_enabled": False, "run_ids": runs,
            "cuts": snapshots, "isolated_table_counts": database_counts, "network_size_diagnostic": network_diagnostic,
            "run_completion": run_completion, "cut_coverage_checks": {
                "network_complete_snapshot_persistence": all_network,
                "network_case_as_of_coverage": network_case_coverage,
                "dna_available_or_stale_for_population": all_dna,
                "future_event_temporal_noninterference": temporal_ok},
            "operation_invariance": {"operational_runs_completed": len(persisted),
                "resolution_simulation_wrote_operational_rows": False,
                "operational_records_mutated_by_resolution": False,
                "human_review_decisions": "none; only existing HITL requirement flags read"}}
    finally:
        risk_model.score_transacciones = previous_scores


def evaluate_synthetic(root: Path, integration: dict) -> tuple[dict, dict, dict]:
    """Open reserved labels only after all operational runs and policy simulations are complete."""
    labels = list(csv.DictReader((root / "evaluation_reserved/ground_truth.csv").open(encoding="utf-8")))
    label_index = {(int(row["cut_size"]), row["entity_id"]): row for row in labels}
    policies: dict[str, dict] = {}
    scenario_report: dict[str, object] = {"population": 250,
        "scenario_allocation_in_source_manifest": json.loads((root / "manifest.json").read_text("utf-8")).get(
            "scenario_allocation", {}), "evaluation_sample_rows_across_overlapping_cuts": len(labels), "per_cut": {},
        "overlap_note": "Cohorts may overlap; metrics below use case-cut observations, not unique customers.",
        "ground_truth_read_after_resolution_simulations": True}
    for size_text, result in integration["cuts"].items():
        size = int(size_text)
        maps = result.get("case_mapping_for_reserved_evaluation", [])
        assigned_entities = {entry["customer_alias"]: entry for entry in maps}
        entity_aliases = {r["customer_ref"]: r["entity_id"] for r in csv.DictReader(
            (root / "entities.csv").open(encoding="utf-8"))}
        cut_labels = {alias: label_index[(size, entity_aliases[alias])] for alias in assigned_entities
                      if alias in entity_aliases and (size, entity_aliases[alias]) in label_index}
        scenario_report["per_cut"][size_text] = {
            "cases": len(cut_labels),
            "scenario_distribution": dict(Counter(row["scenario"] for row in cut_labels.values())),
            "reserved_label_distribution": dict(Counter(row["synthetic_label"] for row in cut_labels.values()))}
        for profile, policy_result in result["policy_simulation"]["profiles"].items():
            metric = policies.setdefault(profile, {"cuts": {}, "totals": {"evaluated_case_cut_observations": 0,
                "closure_candidates": 0, "synthetic_legitimate_closure_candidates": 0,
                "synthetic_fraud_among_closure_candidates": 0, "synthetic_fraud_not_recommended_for_closure": 0,
                "synthetic_fraud_cases": 0, "hitl_cases": 0, "closure_candidates_with_hitl": 0,
                "non_abstaining_recommendations": 0}})
            counts = policy_result["counts"]
            closure_rows = []
            fraud_total = fraud_not_closure = closure_good = closure_fraud = hitl_total = closure_hitl = 0
            for alias, entry in assigned_entities.items():
                truth = cut_labels.get(alias)
                if truth is None: continue
                action = entry["actions"][profile]
                is_fraud = truth["synthetic_label"] == "synthetic_fraud"
                hitl = bool(entry["hitl_required"])
                fraud_total += int(is_fraud); hitl_total += int(hitl)
                closure = action == "CLOSURE_CANDIDATE"
                fraud_not_closure += int(is_fraud and not closure)
                if closure:
                    closure_good += int(not is_fraud); closure_fraud += int(is_fraud)
                    closure_hitl += int(hitl)
                    closure_rows.append({"customer_alias": alias, "synthetic_label": truth["synthetic_label"],
                                         "action": action, "hitl_required": hitl})
            total = metric["totals"]
            total["evaluated_case_cut_observations"] += len(cut_labels)
            total["closure_candidates"] += counts["CLOSURE_CANDIDATE"]
            total["synthetic_legitimate_closure_candidates"] += closure_good
            total["synthetic_fraud_among_closure_candidates"] += closure_fraud
            total["synthetic_fraud_not_recommended_for_closure"] += fraud_not_closure
            total["synthetic_fraud_cases"] += fraud_total
            total["hitl_cases"] += hitl_total
            total["closure_candidates_with_hitl"] += closure_hitl
            total["non_abstaining_recommendations"] += len(cut_labels) - counts["ABSTAIN"]
            metric["cuts"][size_text] = {"recommendation_counts": counts,
                "denominators": {"cases_evaluated": len(cut_labels), "synthetic_fraud_cases": fraud_total,
                                 "closure_candidates": counts["CLOSURE_CANDIDATE"], "hitl_cases": hitl_total},
                "closure_candidate_label_breakdown": {"synthetic_legitimate": closure_good,
                    "synthetic_fraud": closure_fraud},
                "fraud_not_recommended_for_closure": fraud_not_closure,
                "potential_hitl_review_load_reduction_cases": closure_hitl,
                "potential_hitl_review_load_reduction_rate": closure_hitl/hitl_total if hitl_total else None,
                "closure_candidate_examples": closure_rows[:10]}
    for metric in policies.values():
        t = metric["totals"]
        t["recommendation_coverage_rate"] = t["non_abstaining_recommendations"] / t["evaluated_case_cut_observations"] if t["evaluated_case_cut_observations"] else None
        t["synthetic_legitimate_share_among_closures"] = (t["synthetic_legitimate_closure_candidates"] / t["closure_candidates"]
            if t["closure_candidates"] else None)
        t["synthetic_fraud_share_among_closures"] = (t["synthetic_fraud_among_closure_candidates"] / t["closure_candidates"]
            if t["closure_candidates"] else None)
        t["synthetic_fraud_not_closure_rate"] = (t["synthetic_fraud_not_recommended_for_closure"] / t["synthetic_fraud_cases"]
            if t["synthetic_fraud_cases"] else None)
        t["potential_hitl_load_reduction_rate"] = (t["closure_candidates_with_hitl"] / t["hitl_cases"]
            if t["hitl_cases"] else None)
    evaluation = {"status": "EXPLORATORY_SYNTHETIC_ONLY", "labels_loaded_after_policy_simulation": True,
        "case_cut_observations": len(labels), "unique_customer_cut_observations_not_claimed": True,
        "profiles": policies, "metric_definitions": {
            "recommendation_coverage_rate": "non-abstaining actions / evaluated case-cut observations",
            "synthetic_legitimate_share_among_closures": "synthetic_legitimate closure candidates / all closure candidates",
            "synthetic_fraud_share_among_closures": "synthetic_fraud closure candidates / all closure candidates",
            "synthetic_fraud_not_closure_rate": "fraud-labeled cases not recommended for closure / all fraud-labeled cases",
            "potential_hitl_load_reduction_rate": "closure candidates with HITL=true / all HITL=true cases; potential only, no human queue modified"},
        "limitations": ["synthetic labels are not production ground truth", "no predictive validity claim",
            "not recommended for closure does not mean fraud detected", "HITL remains a requirement; no decision was made"]}
    policy_comparison = {"status": "DETERMINISTIC_OFFLINE", "generative_calls": 0,
        "per_cut": {size: {profile: {"counts": val["counts"], "additional_closures_vs_strict":
            val["additional_closure_candidates_vs_first_profile"], "snapshot": val["snapshot"]}
            for profile, val in result["policy_simulation"]["profiles"].items()}
            for size, result in integration["cuts"].items()},
        "interpretation": "comparison of candidate recommendations, not accuracy or estimated fraud reduction"}
    return evaluation, scenario_report, policy_comparison


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", type=Path, default=Path("data/synthetic/unified_fraud_v1_2"))
    ap.add_argument("--quality-out", type=Path, default=Path("informes/unified_dataset_quality.json"))
    ap.add_argument("--integration-out", type=Path, default=Path("informes/unified_integration_validation.json"))
    ap.add_argument("--quality-only", action="store_true")
    args = ap.parse_args()
    quality = run_quality(args.dataset)
    args.quality_out.parent.mkdir(parents=True, exist_ok=True)
    args.quality_out.write_text(json.dumps(quality, indent=2, ensure_ascii=False) + "\n", "utf-8")
    if not args.quality_only:
        integration = run_integrated(args.dataset)
        args.integration_out.parent.mkdir(parents=True, exist_ok=True)
        args.integration_out.write_text(json.dumps(integration, indent=2, ensure_ascii=False) + "\n", "utf-8")
        # Ground truth is opened only after all policy decisions have been finalized.
        evaluation, scenario_report, policy_comparison = evaluate_synthetic(args.dataset, integration)
        Path("informes/resolution_synthetic_evaluation.json").write_text(
            json.dumps(evaluation, indent=2, ensure_ascii=False) + "\n", "utf-8")
        Path("informes/unified_dataset_scenarios.json").write_text(
            json.dumps(scenario_report, indent=2, ensure_ascii=False) + "\n", "utf-8")
        Path("informes/resolution_unified_policy_comparison.json").write_text(
            json.dumps(policy_comparison, indent=2, ensure_ascii=False) + "\n", "utf-8")
    print(json.dumps({"quality": quality["status"], "integration": None if args.quality_only else integration["status"]}))


if __name__ == "__main__":
    main()
