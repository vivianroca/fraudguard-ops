#!/usr/bin/env python3
"""Create independent known-structure Fraud Network fixtures; never overwrites output."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest  # noqa: E402

SEED = 1313
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
CUSTOMERS = tuple(f"c{i}" for i in range(1, 8))


def _id(kind: str, raw: str) -> str:
    return f"syn_{kind}_{hashlib.sha256(f'f13-{SEED}|{kind}|{raw}'.encode()).hexdigest()[:24]}"


def generate() -> tuple[list[dict], dict, dict]:
    source_id = "fraud-network-structural-fixture"
    version = "f13-known-structures-v1"
    end = START + timedelta(days=120)
    rows: list[dict] = []
    event_number = 0
    devices = {"c1": "family", "c2": "family", "c3": "family-bridge", "c4": "bridge-group",
               "c5": "bridge-group", "c6": "bridge-group", "c7": None}
    # c1/c2/c3 share one device; c3/c4 share another; c4/c5/c6 form another group.
    devices.update({"c3": "family"})
    second_devices = {"c1": None, "c2": None, "c3": None, "c4": None, "c5": None,
                      "c6": None, "c7": None}
    card_names = {"c1": "card-1", "c2": "shared-card", "c3": "shared-card", "c4": "card-4",
                  "c5": "card-5", "c6": "card-6", "c7": "isolated-card"}
    for day in range(120):
        for index, customer in enumerate(CUSTOMERS):
            moment = START + timedelta(days=day, hours=10 + index)
            entity = _id("ent", customer)
            card = _id("card", card_names[customer])
            device_name = second_devices[customer] or devices[customer]
            device = _id("device", device_name) if device_name else None
            # Alternate c3 between two devices, preserving two known overlapping groups.
            if customer == "c3" and day % 2:
                device = _id("device", "bridge")
            if customer == "c4" and day % 2:
                device = _id("device", "bridge")
            event_number += 1
            event = FraudDnaEvent(
                event_id=_id("evt", str(event_number)), entity_id=entity, event_time=moment,
                amount=float(20 + index * 10), product=("goods" if index % 2 else None),
                card_id=card, device_id=device, region_id=None,
                identifier_namespace="synthetic_fraud_dna", pseudonymization_version="synthetic_sha256_v1",
                key_version=f"fixture-seed-v{SEED}", source_id=source_id, source_version=version,
            )
            rows.append(event.model_dump(mode="json"))
    manifest_model = FraudDnaSourceManifest(
        source_id=source_id, source_version=version, provenance="synthetic_generator_v1",
        selection_policy="all_events", event_stream_complete=True,
        coverage_start_at=START, coverage_end_at=end, timezone="UTC",
        identifier_namespace="synthetic_fraud_dna", pseudonymization_version="synthetic_sha256_v1",
        key_version=f"fixture-seed-v{SEED}", generated_seed=SEED, declared_event_count=len(rows),
        declared_entity_count=len(CUSTOMERS), ground_truth_separate=True,
    )
    manifest = manifest_model.model_dump(mode="json")
    manifest.update({"coverage_days": 120, "observed_start_at": START.isoformat(),
                     "observed_end_at": (end - timedelta(hours=1)).isoformat(),
                     "generator_version": "f13.1", "events_file": "events.csv",
                     "labels_file": "labels.json"})
    # Ground-truth description is external to the event records and is never passed to the engine.
    labels = {"seed": SEED, "fixtures": [
        {"scenario": "legitimate_family_device", "customers": ["c1", "c2", "c3"], "expected": "shared_device"},
        {"scenario": "device_bridge", "customers": ["c3", "c4"], "expected": "bridge_node"},
        {"scenario": "second_group", "customers": ["c4", "c5", "c6"], "expected": "shared_device"},
        {"scenario": "shared_card", "customers": ["c2", "c3"], "expected": "shared_card"},
        {"scenario": "isolated_customer", "customers": ["c7"], "expected": "no_shared_device_or_card"},
        {"scenario": "legitimate_shared_device", "customers": ["c1", "c2", "c3"], "context": "household fixture; not fraud"},
    ]}
    return rows, manifest, labels


def write(output: Path) -> None:
    if output.exists() and any(output.iterdir()):
        raise FileExistsError(f"Refusing to overwrite non-empty output: {output}")
    rows, manifest, labels = generate()
    output.mkdir(parents=True, exist_ok=True)
    with (output / "events.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=tuple(FraudDnaEvent.model_fields))
        writer.writeheader(); writer.writerows(rows)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    (output / "labels.json").write_text(json.dumps(labels, indent=2) + "\n", "utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "data" / "fraud_network_fixtures")
    args = parser.parse_args()
    write(args.output)
    print(json.dumps({"output": str(args.output), "seed": SEED, "events": 840,
                      "entities": len(CUSTOMERS), "coverage_days": 120}))


if __name__ == "__main__":
    main()
