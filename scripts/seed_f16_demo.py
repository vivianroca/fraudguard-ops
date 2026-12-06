#!/usr/bin/env python3
"""Idempotently seed synthetic-only Fraud DNA and Fraud Network snapshots in the F16 demo DB."""
from __future__ import annotations

import os
import sys
import csv
import json
import runpy
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fraudguard.fraud_dna import FraudDnaEngine, load_source  # noqa: E402
from fraudguard.fraud_dna_store import create_schema as create_dna_schema, persist_shadow  # noqa: E402
from fraudguard.fraud_network import analyze_windows  # noqa: E402
from fraudguard.fraud_network_store import create_schema as create_network_schema, persist_snapshot  # noqa: E402
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest  # noqa: E402


def main() -> None:
    database = os.environ["FRAUDGUARD_DB_URL"]
    engine_dna = __import__("sqlalchemy").create_engine(database, future=True, pool_pre_ping=True)
    create_dna_schema(engine_dna)
    create_network_schema(engine_dna)

    generate_dna = runpy.run_path(str(ROOT / "scripts" / "generate_fraud_dna_data.py"))["generate"]
    history_rows, targets_rows, _, manifest_data = generate_dna(seed=20261205, days=120, entities=56)
    dna_dir = Path("/f16-fixtures/dna")
    dna_dir.mkdir(parents=True, exist_ok=True)
    if not (dna_dir / "events.csv").exists():
        with (dna_dir / "events.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=tuple(FraudDnaEvent.model_fields))
            writer.writeheader()
            writer.writerows(history_rows)
        (dna_dir / "manifest.json").write_text(json.dumps(manifest_data, ensure_ascii=False), "utf-8")
        with (dna_dir / "targets.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=tuple(FraudDnaEvent.model_fields))
            writer.writeheader()
            writer.writerows(targets_rows)
    history = [FraudDnaEvent.model_validate(row) for row in history_rows]
    targets = [FraudDnaEvent.model_validate(row) for row in targets_rows]
    manifest_fields = FraudDnaSourceManifest.model_fields
    manifest = FraudDnaSourceManifest.model_validate({key: value for key, value in manifest_data.items()
                                                       if key in manifest_fields})
    assessment = FraudDnaEngine().assess(history, manifest, targets)
    if assessment.status == "AVAILABLE":
        persist_shadow(engine_dna, history, targets, assessment.assessments)

    generate_network = runpy.run_path(str(ROOT / "scripts" / "generate_fraud_network_fixtures.py"))["generate"]
    rows, network_manifest_data, _ = generate_network()
    network_dir = Path("/f16-fixtures/network")
    network_dir.mkdir(parents=True, exist_ok=True)
    if not (network_dir / "events.csv").exists():
        with (network_dir / "events.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=tuple(FraudDnaEvent.model_fields))
            writer.writeheader()
            writer.writerows(rows)
        (network_dir / "manifest.json").write_text(json.dumps(network_manifest_data, ensure_ascii=False), "utf-8")
    network_events = [FraudDnaEvent.model_validate(row) for row in rows]
    network_manifest = FraudDnaSourceManifest.model_validate({key: value for key, value in network_manifest_data.items()
                                                               if key in manifest_fields})
    as_of = network_manifest.coverage_end_at
    network = analyze_windows(network_events, network_manifest, as_of, enabled=True)
    persisted = 0
    for window in network.windows:
        if window.snapshot is not None:
            persisted += int(persist_snapshot(engine_dna, window.snapshot))
    print(f"F16 synthetic fixtures ready: DNA={assessment.status}, network_snapshots={persisted}.")
    engine_dna.dispose()


if __name__ == "__main__":
    main()
