#!/usr/bin/env python3
"""Generate a deterministic, complete longitudinal synthetic event stream for Fraud DNA tests.

Outputs events.csv, targets.csv, labels.csv (separate), and manifest.json. Existing output directories
are never overwritten. This is a mathematical/technical fixture, not a fraud-performance dataset.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest  # noqa: E402

DEFAULT_SEED = 20261205
DEFAULT_START = datetime(2025, 1, 1, tzinfo=timezone.utc)
PRODUCTS = ("goods", "services", "cash", "digital", "fuel")
PATTERNS = ("normal", "recurrent", "gradual", "abrupt", "bursty", "sparse", "novelty")
EVENT_FIELDS = tuple(FraudDnaEvent.model_fields)
TARGET_FIELDS = EVENT_FIELDS


def _id(kind: str, seed: int, value: str) -> str:
    return f"syn_{kind}_{hashlib.sha256(f'{seed}|{kind}|{value}'.encode()).hexdigest()[:24]}"


def generate(seed: int = DEFAULT_SEED, days: int = 120, entities: int = 56,
             start: datetime = DEFAULT_START, *, legacy_v1: bool = False
             ) -> tuple[list[dict], list[dict], list[dict], dict]:
    if days < 120:
        raise ValueError("La fuente longitudinal sintética debe cubrir al menos 120 días")
    if days > 366 or entities < len(PATTERNS) * 2 or entities > 2000:
        raise ValueError("Use 120–366 días y 14–2000 entidades para estos fixtures")
    rng = np.random.default_rng(seed)
    source_id = f"synthetic-fraud-dna-{seed}"
    source_version = f"synthetic-v{'1' if legacy_v1 else '2'}-{seed}-{days}d"
    key_version = f"synthetic-seed-v1-{seed}"
    end = start + timedelta(days=days)
    patterns = [PATTERNS[i % len(PATTERNS)] for i in range(entities)]
    entity_ids = [_id("ent", seed, str(i)) for i in range(entities)]
    event_rows: list[dict] = []
    targets: list[dict] = []
    labels: list[dict] = []
    event_counter = 0
    entity_parameters: list[tuple[float, float, int]] = []

    def make_event(entity: int, moment: datetime, amount: float, product: str | None,
                   card: str | None = None, device: str | None = None, region: str | None = None,
                   *, target: bool = False) -> dict:
        nonlocal event_counter
        event_counter += 1
        pattern_tag = f"target-{event_counter}" if target else f"history-{event_counter}"
        row = FraudDnaEvent(
            event_id=_id("evt", seed, pattern_tag), entity_id=entity_ids[entity], event_time=moment,
            amount=max(0.01, round(float(amount), 2)), product=product,
            card_id=card if card is not None else _id("card", seed, f"{entity}-0"),
            device_id=device if device is not None else (_id("device", seed, str(entity))
                                                          if entity % 5 else None),
            region_id=region if region is not None else (f"region-{entity % 7}" if entity % 6 else None),
            identifier_namespace="synthetic_fraud_dna", pseudonymization_version="synthetic_sha256_v1",
            key_version=key_version, source_id=source_id, source_version=source_version,
        )
        return row.model_dump(mode="json")

    for idx, pattern in enumerate(patterns):
        base = float(rng.uniform(18, 240))
        recurrent_amount = float(rng.choice([25.0, 40.0, 75.0, 100.0]))
        base_rate = int(rng.integers(1, 4))
        entity_parameters.append((base, recurrent_amount, base_rate))
        active_probability = 0.2 if pattern == "sparse" else float(rng.uniform(0.68, 0.88))
        for day in range(days):
            active = (day in (0, days - 1)) or bool(rng.random() < active_probability)
            if not active:
                continue  # explicitly represented by zeros in the engine's calendarized frequency series
            count = base_rate
            if pattern == "bursty" and day % 17 == 0:
                count = 6
            day_start = start + timedelta(days=day)
            offsets = sorted(float(rng.uniform(0, 86300)) for _ in range(count))
            if pattern == "bursty" and day % 17 == 0:
                burst_start = float(rng.uniform(0, 80000))
                offsets = sorted([burst_start + j * 75 for j in range(count)])
            for j, offset in enumerate(offsets):
                moment = day_start + timedelta(seconds=offset)
                if pattern == "recurrent":
                    amount = recurrent_amount
                else:
                    amount = base * float(rng.lognormal(mean=0, sigma=0.12))
                product = (PRODUCTS[(idx + day // 14) % len(PRODUCTS)] if legacy_v1 or pattern != "normal"
                           else PRODUCTS[idx % len(PRODUCTS)])
                # Keep one category absent from this entity's entire history so its target
                # event represents genuine product novelty rather than a repeated category.
                if pattern == "novelty":
                    product = "goods"
                card = _id("card", seed, f"{idx}-0")
                device = _id("device", seed, str(idx)) if idx % 5 else None
                region = f"region-{idx % 7}" if idx % 6 else None
                if pattern == "gradual" and day >= int(days * 0.55):
                    amount *= 1 + 2.2 * ((day - days * 0.55) / (days * 0.45))
                elif pattern == "abrupt" and day >= int(days * 0.75):
                    amount *= 4.0
                if pattern == "novelty" and day >= days - 3:
                    card = _id("card", seed, f"{idx}-new")
                    device = _id("device", seed, f"{idx}-new")
                    region = f"region-new-{idx}"
                if (idx + day + j) % 23 == 0:
                    device = None
                if (idx + day + j) % 31 == 0:
                    region = None
                if (idx + day + j) % 41 == 0:
                    product = None
                event_rows.append(make_event(idx, moment, amount, product, card, device, region))

    # One synthetic assessment row per pattern; its expected behavior lives only in labels.csv.
    # The normal target is drawn from its own entity's history-generating distribution, and its
    # product mix remains stable. Other named patterns retain their deliberate deviations.
    target_time = end - timedelta(minutes=1)
    for idx, pattern in enumerate(PATTERNS):
        base, recurrent_amount, _ = entity_parameters[idx]
        if pattern == "normal":
            amount = float(rng.uniform(18, 240)) if legacy_v1 else base * float(rng.lognormal(mean=0, sigma=0.12))
            expected = "normal"
        elif pattern == "recurrent":
            amount, expected = (40.0 if legacy_v1 else recurrent_amount), "recurrent_amount"
        elif pattern == "gradual":
            amount, expected = 650.0, "gradual_amount_change"
        elif pattern == "abrupt":
            amount, expected = 1400.0, "abrupt_amount_change"
        elif pattern == "bursty":
            amount, expected = 95.0, "burst_history"
        elif pattern == "sparse":
            amount, expected = 50.0, "sparse_history"
        else:
            amount, expected = 80.0, "new_attributes"
        card = _id("card", seed, f"{idx}-target-new") if pattern == "novelty" else _id("card", seed, f"{idx}-0")
        device = _id("device", seed, f"{idx}-target-new") if pattern == "novelty" else (
            _id("device", seed, str(idx)) if idx % 5 else None)
        region = f"region-target-new-{idx}" if pattern == "novelty" else (
            f"region-{idx % 7}" if idx % 6 else None)
        target = make_event(idx, target_time, amount,
                            "digital" if pattern == "novelty" else PRODUCTS[idx % len(PRODUCTS)],
                            card, device, region, target=True)
        targets.append(target)
        labels.append({"event_id": target["event_id"], "expected_behavior": expected,
                       "synthetic_pattern": pattern})

    event_times = [datetime.fromisoformat(row["event_time"]) for row in event_rows]
    manifest_model = FraudDnaSourceManifest(
        source_id=source_id, source_version=source_version, provenance="synthetic_generator_v1",
        selection_policy="all_events", event_stream_complete=True,
        coverage_start_at=start, coverage_end_at=end, timezone="UTC",
        identifier_namespace="synthetic_fraud_dna", pseudonymization_version="synthetic_sha256_v1",
        key_version=key_version, generated_seed=seed, declared_event_count=len(event_rows),
        declared_entity_count=len({row["entity_id"] for row in event_rows}), ground_truth_separate=True,
    )
    manifest = manifest_model.model_dump(mode="json")
    manifest.update({"coverage_days": days, "observed_start_at": min(event_times).isoformat(),
                     "observed_end_at": max(event_times).isoformat(),
                     "generator_version": "1.0" if legacy_v1 else "2.0",
                     "labels_file": "labels.csv", "events_file": "events.csv",
                     "targets_file": "targets.csv"})
    return event_rows, targets, labels, manifest


def write_dataset(output: Path, seed: int = DEFAULT_SEED, days: int = 120, entities: int = 56,
                  start: datetime = DEFAULT_START) -> dict:
    if output.exists() and any(output.iterdir()):
        raise FileExistsError(f"Output is not empty; refusing to overwrite: {output}")
    output.mkdir(parents=True, exist_ok=True)
    events, targets, labels, manifest = generate(seed, days, entities, start)
    for name, rows, fields in (("events.csv", events, EVENT_FIELDS),
                               ("targets.csv", targets, TARGET_FIELDS),
                               ("labels.csv", labels, ("event_id", "expected_behavior", "synthetic_pattern"))):
        with (output / name).open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
    (output / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", "utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--days", type=int, default=120)
    parser.add_argument("--entities", type=int, default=56)
    parser.add_argument("--start", default=DEFAULT_START.isoformat(), help="ISO-8601 timestamp with UTC offset")
    parser.add_argument("--output", type=Path, default=ROOT / "data" / "fraud_dna_synthetic")
    args = parser.parse_args()
    start = datetime.fromisoformat(args.start)
    if start.tzinfo is None or start.utcoffset() != timedelta(0):
        parser.error("--start debe incluir zona UTC, por ejemplo 2025-01-01T00:00:00+00:00")
    manifest = write_dataset(args.output, args.seed, args.days, args.entities, start)
    print(json.dumps({"output": str(args.output), "events": manifest["declared_event_count"],
                      "entities": manifest["declared_entity_count"], "coverage_days": manifest["coverage_days"],
                      "seed": args.seed}, ensure_ascii=False))


if __name__ == "__main__":
    main()
