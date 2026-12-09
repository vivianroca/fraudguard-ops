#!/usr/bin/env python3
"""Idempotently materialize the existing unified v1.2 cuts in FraudGuard demo.

The script uses the established Ingesta/Auditor/Clasificador/Sintetizador agents,
Fraud DNA, Network and deterministic Resolution code. Each cut is first built in
an isolated SQLite staging DB. Its records and provenance are then copied to the
configured product DB in one transaction. Re-running skips an already imported
source/version/cut hash. No labels or provider calls are used.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import os
import shutil
import tempfile
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
from sqlalchemy import MetaData, inspect, insert, select
from sqlalchemy.engine import Engine

ROOT = Path(__file__).resolve().parents[1]
sys_path = str(ROOT / "src")
for import_path in (str(ROOT), sys_path):
    if import_path not in os.sys.path:
        os.sys.path.insert(0, import_path)

DISPLAY_NAMES = {27: "Unified Fraud v1.2 — Small (27 cases)",
                 95: "Unified Fraud v1.2 — Medium (95 cases)",
                 200: "Unified Fraud v1.2 — Large (200 cases)"}
CUTS = ((27, "09:00"), (95, "12:00"), (200, "16:00"))
AUTO_IDS = {"casos": {"id"}, "pasos_agente": {"id"},
            "llamadas_llm": {"id"}, "solicitudes_http_llm": {"id"}}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest_paths(root: Path, manifest: dict[str, Any]) -> dict[str, Path]:
    names = ["manifest.json", "events.csv", "fraud_dna_manifest.json",
             "cuts/cut_27.csv", "cuts/cut_95.csv", "cuts/cut_200.csv"]
    declared = manifest.get("file_sha256", {})
    for name in names[1:]:
        if name not in declared:
            raise ValueError(f"manifest_hash_missing:{name}")
    paths = {name: root / name for name in names}
    for name, path in paths.items():
        if not path.is_file():
            raise FileNotFoundError(f"dataset_artifact_missing:{name}")
        if name != "manifest.json" and sha256(path) != declared[name]:
            raise ValueError(f"dataset_hash_mismatch:{name}")
    return paths


def validate_lineage(manifest: dict[str, Any], dna_manifest: dict[str, Any]) -> None:
    required = {
        "source_id": "unified-fraud-20261207",
        "source_version": "unified-v1.2-600d",
        "identifier_namespace": "synthetic_fraud_dna",
        "pseudonymization_version": "synthetic_sha256_v1",
        "key_version": "synthetic-seed-v1-20261207",
    }
    for key, expected in required.items():
        if manifest.get(key) != expected or dna_manifest.get(key) != expected:
            raise ValueError(f"dataset_lineage_mismatch:{key}")
    if manifest.get("generated_seed") != 20261207 or manifest.get("ground_truth_separate") is not True:
        raise ValueError("dataset_manifest_contract_invalid")
    if dna_manifest.get("generated_seed") != 20261207 or dna_manifest.get("ground_truth_separate") is not True:
        raise ValueError("dna_manifest_contract_invalid")
    if manifest.get("evaluation_labels_file") is not None and "ground_truth" in str(
            dna_manifest.get("evaluation_labels_file", "")).lower():
        raise ValueError("reserved_labels_must_not_enter_agent_manifest")


def read_case_cut(root: Path, size: int, expected_as_of: str):
    path = root / f"cuts/cut_{size}.csv"
    frame = pd.read_csv(path, dtype={"id_alerta": str, "transaction_id": str,
                                     "cliente_id": str, "tarjeta_id": str,
                                     "dispositivo_id": str})
    if frame.empty or frame.cliente_id.nunique() != size:
        raise ValueError(f"cut_case_count_mismatch:{size}")
    timestamps = pd.to_datetime(frame.fecha_hora, utc=True, errors="coerce")
    if timestamps.isna().any():
        raise ValueError(f"cut_timestamp_invalid:{size}")
    as_of = timestamps.min().to_pydatetime().astimezone(timezone.utc)
    declared = datetime.fromisoformat(expected_as_of.replace("Z", "+00:00")).astimezone(timezone.utc)
    if as_of != declared:
        raise ValueError(f"cut_as_of_mismatch:{size}")
    return path, frame, as_of


def _rows(engine: Engine, table_name: str, where_column: str | None = None,
          where_value: Any = None) -> list[dict[str, Any]]:
    if table_name not in set(inspect(engine).get_table_names()):
        return []
    table = MetaData().tables.get(table_name)
    if table is None:
        table = __import__("sqlalchemy").Table(table_name, MetaData(), autoload_with=engine)
    statement = select(table)
    if where_column is not None:
        statement = statement.where(table.c[where_column] == where_value)
    with engine.connect() as connection:
        return [dict(row) for row in connection.execute(statement).mappings().all()]


def _bulk_import(connection, target, rows: list[dict[str, Any]], table_name: str) -> int:
    if not rows:
        return 0
    excluded = AUTO_IDS.get(table_name, set())
    values = [{key: value for key, value in row.items() if key not in excluded}
              for row in rows]
    for start in range(0, len(values), 1000):
        connection.execute(insert(target), values[start:start + 1000])
    return len(values)


def _import_immutable(connection, target, rows: list[dict[str, Any]], table_name: str) -> tuple[int, int]:
    """Replay immutable snapshots/events by primary key and reject content conflicts."""
    inserted = skipped = 0
    primary_keys = [column.name for column in target.primary_key.columns]
    if len(primary_keys) != 1:
        raise RuntimeError(f"immutable_table_primary_key_not_supported:{table_name}")
    key_name = primary_keys[0]
    ignored = {"stored_at", "created_at"}
    comparable_fields = set(rows[0]) - ignored if rows else set()
    for start in range(0, len(rows), 500):
        batch = rows[start:start + 500]
        ids = [row[key_name] for row in batch]
        present = {row[key_name]: dict(row) for row in connection.execute(
            select(target).where(target.c[key_name].in_(ids))).mappings().all()}
        missing = []
        for row in batch:
            old = present.get(row[key_name])
            if old is None:
                missing.append(row)
                continue
            if any(old.get(key) != row.get(key) for key in comparable_fields):
                raise RuntimeError(f"immutable_artifact_conflict:{table_name}")
            skipped += 1
        if missing:
            connection.execute(insert(target), missing)
            inserted += len(missing)
    return inserted, skipped


def stage_cut(root: Path, size: int, corte: str, manifest: dict[str, Any],
              active_engine: Engine) -> dict[str, Any]:
    from fraudguard import config, risk_model
    from fraudguard.audit import AuditLog
    from fraudguard.agents import AuditorAgent, ClasificadorAgent, IngestaAgent, SintetizadorAgent
    from fraudguard.fraud_dna_store import create_schema as create_dna_schema
    from fraudguard.fraud_network_store import create_schema as create_network_schema
    from fraudguard.resolution_store import create_schema as create_resolution_schema
    from fraudguard.resolution_agent import ResolutionAgent
    from fraudguard.schemas import IngestaInput, SintetizadorInput
    from scripts.validate_unified_synthetic_dataset import profiles_before

    if not config.RESOLUTION_ENABLED or config.RESOLUTION_SHADOW_MODE is not True:
        raise RuntimeError("demo_resolution_must_be_enabled_and_shadow_only")
    if config.RESOLUTION_MAX_CASES_PER_RUN < size:
        raise RuntimeError(f"resolution_case_limit_below_cut:{size}")

    cut_path, cut_frame, as_of = read_case_cut(root, size, manifest["cut_as_of"][str(size)])
    source_root = root.resolve()
    config.DNA_ENABLED = True
    config.NETWORK_ENABLED = True
    config.DNA_EVENTS_PATH = str(source_root / "events.csv")
    config.DNA_MANIFEST_PATH = str(source_root / "fraud_dna_manifest.json")
    config.DNA_INPUT_TIMEZONE = "UTC"
    # Hard-disable any provider path inside this one-shot importer process.
    config.OPENROUTER_API_KEY = ""

    score_map = pd.read_csv(source_root / "scores_transacciones.csv").set_index(
        "transaction_id")["score"]
    transaction_ids = cut_frame.transaction_id.astype(str)
    if transaction_ids.isin(score_map.index).all() is False:
        raise ValueError(f"cut_score_coverage_incomplete:{size}")
    original_score = risk_model.score_transacciones
    risk_model.score_transacciones = lambda ids: score_map.reindex(pd.Index(ids)).astype(float)

    temp = tempfile.mkdtemp(prefix=f"fraudguard-unified-{size}-")
    stage_path = Path(temp) / f"stage-{size}.sqlite"
    try:
        audit = AuditLog(stage_path)
        create_dna_schema(audit.engine)
        create_network_schema(audit.engine)
        create_resolution_schema(audit.engine)
        audit.start_run(cut_path.name, False, "—", origen="unified_synthetic_import")
        # Replace the generated row only within this isolated stage to make the same
        # Operational Run ID available for the atomic promotion transaction.
        from fraudguard.audit import ejecuciones
        with audit.engine.begin() as connection:
            staged = connection.execute(select(ejecuciones.c.run_id).where(
                ejecuciones.c.archivo == cut_path.name).order_by(ejecuciones.c.inicio.desc())).first()
            run_id = staged[0]
        list_data = json.loads((source_root / "listas.json").read_text(encoding="utf-8"))
        lists = {key: set(list_data[key]) for key in
                 ("clientes", "tarjetas", "dispositivos", "dominios_email_riesgo")}
        profiles = profiles_before(source_root, as_of)
        ingested = IngestaAgent(audit, run_id).run(IngestaInput(
            nombre_archivo=cut_path.name, corte_declarado=corte,
            contenido_csv=cut_path.read_bytes(), id_provenance="synthetic_sha256_v1"))
        audited = AuditorAgent(audit, run_id, perfiles=profiles, listas=lists,
            usar_modelo=True, fraud_dna_enabled=True).run(ingested)
        classified = ClasificadorAgent(audit, run_id, llm=None).run(audited)
        report = SintetizadorAgent(audit, run_id, llm=None).run(
            SintetizadorInput(auditoria=audited, clasificacion=classified))
        audit.guardar_casos(run_id, audited, classified)
        audit.end_run(run_id, estado="completado", latencia_s=0.0,
            id_alerta=report.id_alerta, corte=report.corte,
            n_casos=len(classified.dictamenes), dictamen_reporte=report.dictamen_reporte,
            informe=report)

        resolution_id = uuid.uuid4().hex
        resolution_result = asyncio.run(ResolutionAgent(engine=audit.engine, audit=audit).execute(
            operational_run_id=run_id, owner_ref="unified-dataset-bootstrap",
            resolution_run_id=resolution_id, policy_profile=config.RESOLUTION_POLICY_PROFILE,
            policy_overrides={}, planner_case_refs=set(), as_of_override=as_of))
        if resolution_result["run"].status != "COMPLETED":
            raise RuntimeError(f"deterministic_resolution_not_completed:{size}")

        case_rows = _rows(audit.engine, "casos", "run_id", run_id)
        aliases = {row["cliente_id"]: f"CASE-{index:04d}"
                   for index, row in enumerate(sorted(case_rows, key=lambda row: row["id"]), 1)}
        distribution = dict(Counter(item.action for item in resolution_result["recommendations"]))
        profile_rows = _rows(audit.engine, "fraud_dna_profiles", "source_id", manifest["source_id"])
        network_rows = _rows(audit.engine, "fraud_network_snapshots", "source_id", manifest["source_id"])
        profile_rows = [row for row in profile_rows if row["source_version"] == manifest["source_version"]]
        network_rows = [row for row in network_rows if row["source_version"] == manifest["source_version"]]
        from fraudguard.resolution_evidence import build_resolution_snapshot
        snapshot = build_resolution_snapshot(audit.engine, run_id, include_experimental_sources=True)
        dna_states = Counter(item.get("fraud_dna", {}).get("status", "MISSING")
                             for item in snapshot.availability_by_case.values())
        network_states = Counter(item.get("fraud_network", {}).get("status", "MISSING")
                                 for item in snapshot.availability_by_case.values())
        dna_coverage = dna_states.get("AVAILABLE", 0)
        network_coverage = network_states.get("AVAILABLE", 0)
        report_rows = _rows(audit.engine, "ejecuciones", "run_id", run_id)
        report_row = report_rows[0]
        return {
            "stage_path": str(stage_path), "engine": audit.engine,
            "run_id": run_id, "resolution_run_id": resolution_id,
            "case_count": len(case_rows), "as_of": as_of.isoformat(),
            "recommendation_distribution": distribution,
            "dna_coverage": dna_coverage, "network_coverage": network_coverage,
            "profile_count": len(profile_rows),
            "network_snapshot_count": len(network_rows),
            "network_snapshot_ids": [{"snapshot_id": row["snapshot_id"],
                "as_of": row["as_of"], "window_days": row["window_days"]}
                for row in sorted(network_rows, key=lambda item: item["window_days"])],
            "dna_state_counts": dict(dna_states), "network_state_counts": dict(network_states),
            "snapshot": snapshot, "case_aliases": aliases,
            "report_summary": {"estado": report_row["estado"], "n_casos": report_row["n_casos"]},
        }
    except BaseException:
        shutil.rmtree(temp, ignore_errors=True)
        raise


def rows_for_run(stage_engine: Engine, run_id: str, resolution_run_id: str,
                 source_id: str, source_version: str) -> dict[str, list[dict[str, Any]]]:
    selected = {
        "ejecuciones": ("run_id", run_id),
        "pasos_agente": ("run_id", run_id),
        "casos": ("run_id", run_id),
        "resolution_runs": ("resolution_run_id", resolution_run_id),
        "resolution_recommendations": ("resolution_run_id", resolution_run_id),
    }
    result = {name: _rows(stage_engine, name, *scope) for name, scope in selected.items()}
    for name in ("fraud_dna_events", "fraud_dna_profiles", "fraud_network_snapshots"):
        result[name] = _rows(stage_engine, name, "source_id", source_id)
        result[name] = [row for row in result[name] if row.get("source_version") == source_version]
    for name in ("llamadas_llm", "solicitudes_http_llm"):
        result[name] = _rows(stage_engine, name, "run_id", run_id)
    return result


def promote_cut(active_engine: Engine, staged: dict[str, Any], lineage: dict[str, Any],
                source_id: str, source_version: str, cut_hash: str) -> dict[str, int]:
    from fraudguard.audit import ejecuciones
    from fraudguard.unified_dataset import create_schema, unified_dataset_lineage
    from fraudguard.resolution_store import create_schema as create_resolution_schema
    from fraudguard.fraud_dna_store import create_schema as create_dna_schema
    from fraudguard.fraud_network_store import create_schema as create_network_schema

    create_schema(active_engine)
    create_dna_schema(active_engine)
    create_network_schema(active_engine)
    create_resolution_schema(active_engine)
    data = rows_for_run(staged["engine"], staged["run_id"], staged["resolution_run_id"],
                        source_id, source_version)
    table_names = list(data)
    metadata = MetaData()
    targets = {name: __import__("sqlalchemy").Table(name, metadata, autoload_with=active_engine)
               for name in table_names}
    targets["unified_dataset_lineage"] = unified_dataset_lineage

    with active_engine.begin() as connection:
        existing = connection.execute(select(unified_dataset_lineage).where(
            unified_dataset_lineage.c.source_id == source_id,
            unified_dataset_lineage.c.source_version == source_version,
            unified_dataset_lineage.c.cut_hash == cut_hash)).mappings().first()
        if existing:
            return {"status": "SKIPPED_ALREADY_IMPORTED", "operational_run_id": existing["operational_run_id"]}
        if connection.execute(select(ejecuciones.c.run_id).where(
                ejecuciones.c.run_id == staged["run_id"])).first():
            raise RuntimeError("generated_operational_run_id_conflict")
        inserted: dict[str, int] = {}
        order = ("ejecuciones", "casos", "pasos_agente", "llamadas_llm",
                 "solicitudes_http_llm", "fraud_dna_events", "fraud_dna_profiles",
                 "fraud_network_snapshots", "resolution_runs", "resolution_recommendations")
        for name in order:
            if name in {"fraud_dna_events", "fraud_dna_profiles", "fraud_network_snapshots"}:
                new_count, replay_count = _import_immutable(connection, targets[name], data[name], name)
                inserted[name] = new_count
                inserted[f"{name}_idempotent_replays"] = replay_count
            else:
                inserted[name] = _bulk_import(connection, targets[name], data[name], name)
        connection.execute(insert(targets["unified_dataset_lineage"]).values(**lineage))
    return {"status": "IMPORTED", "operational_run_id": staged["run_id"], **inserted}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path,
                        default=Path("/datos/synthetic/unified_fraud_v1_2"))
    parser.add_argument("--apply", action="store_true",
                        help="required: atomically promote prepared runs into configured FraudGuard DB")
    args = parser.parse_args()
    if not args.apply:
        raise SystemExit("Refusing to write without explicit --apply")

    from fraudguard import config
    from fraudguard.audit import AuditLog
    from fraudguard.unified_dataset import create_schema, get_lineage_by_cut

    root = args.dataset.resolve(strict=True)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    dna_manifest = json.loads((root / "fraud_dna_manifest.json").read_text(encoding="utf-8"))
    validate_lineage(manifest, dna_manifest)
    paths = manifest_paths(root, manifest)
    manifest_hash = sha256(paths["manifest.json"])
    dataset_hash = manifest_hash
    source_id, source_version = manifest["source_id"], manifest["source_version"]

    audit = AuditLog(config.DB_URL)
    create_schema(audit.engine)
    results = []
    for size, corte in CUTS:
        cut_path = paths[f"cuts/cut_{size}.csv"]
        cut_hash = sha256(cut_path)
        previous = get_lineage_by_cut(audit.engine, source_id, source_version, cut_hash)
        if previous:
            results.append({"status": "SKIPPED_ALREADY_IMPORTED",
                            "operational_run_id": previous["operational_run_id"],
                            "resolution_run_id": None, "case_count": previous["case_count"],
                            "cut_size": size})
            continue
        staged = stage_cut(root, size, corte, manifest, audit.engine)
        if staged["case_count"] != size:
            raise RuntimeError(f"staged_case_count_mismatch:{size}")
        lineage = {
            "operational_run_id": staged["run_id"], "source_id": source_id,
            "source_version": source_version, "dataset_namespace": manifest["identifier_namespace"],
            "key_version": manifest["key_version"],
            "pseudonymization_version": manifest["pseudonymization_version"],
            "dataset_hash": dataset_hash, "cut_hash": cut_hash,
            "original_filename": cut_path.name, "as_of": staged["as_of"],
            "case_count": size, "display_name": DISPLAY_NAMES[size],
            "manifest_hash": manifest_hash,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        }
        try:
            persisted = promote_cut(audit.engine, staged, lineage, source_id, source_version, cut_hash)
        finally:
            staged["engine"].dispose()
            shutil.rmtree(Path(staged["stage_path"]).parent, ignore_errors=True)
        results.append({**persisted, "resolution_run_id": staged["resolution_run_id"],
            "cut_size": size, "display_name": DISPLAY_NAMES[size], "original_filename": cut_path.name,
            "source_id": source_id, "source_version": source_version,
            "dataset_namespace": manifest["identifier_namespace"], "key_version": manifest["key_version"],
            "pseudonymization_version": manifest["pseudonymization_version"],
            "dataset_hash": dataset_hash, "cut_hash": cut_hash, "as_of": staged["as_of"],
            "case_count": size, "dna_coverage": staged["dna_coverage"],
            "network_coverage": staged["network_coverage"],
            "profile_count": staged["profile_count"],
            "network_snapshots": staged["network_snapshot_count"],
            "recommendation_distribution": staged["recommendation_distribution"],
            "network_snapshot_ids": staged["network_snapshot_ids"],
            "dna_state_counts": staged["dna_state_counts"],
            "network_state_counts": staged["network_state_counts"],
        })
    print(json.dumps({"dataset": "unified_fraud_v1_2", "source_id": source_id,
        "source_version": source_version, "manifest_hash": manifest_hash,
        "status": "COMPLETED" if all(item["status"] in {"IMPORTED", "SKIPPED_ALREADY_IMPORTED"}
                                       for item in results) else "PARTIAL",
        "cuts": results}, ensure_ascii=False, default=str, sort_keys=True))


if __name__ == "__main__":
    main()
