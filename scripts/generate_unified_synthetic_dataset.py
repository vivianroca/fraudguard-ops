#!/usr/bin/env python3
"""Create a reproducible, integrated synthetic FraudGuard dataset.

Truth labels are emitted only under evaluation_reserved/ and never enter operational inputs.
Existing output is never overwritten.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
PRODUCTS = ("goods", "services", "cash", "digital", "fuel")
SCENARIOS = (
    ("stable_legitimate", 30, "synthetic_legitimate"),
    ("legitimate_exception", 18, "synthetic_legitimate"),
    ("new_customer", 15, "synthetic_legitimate"),
    ("insufficient_history", 15, "synthetic_legitimate"),
    ("gradual_change", 18, "synthetic_legitimate"),
    ("abrupt_amount", 15, "synthetic_legitimate"),
    ("abrupt_frequency", 15, "synthetic_legitimate"),
    ("legitimate_shared_device", 18, "synthetic_legitimate"),
    ("suspicious_shared_device", 15, "synthetic_fraud"),
    ("individual_fraud", 18, "synthetic_fraud"),
    ("coordinated_fraud", 18, "synthetic_fraud"),
    ("habitual_fraud", 14, "synthetic_fraud"),
    ("contradictory_signals", 16, "synthetic_legitimate"),
    ("incomplete_information", 14, "synthetic_legitimate"),
    ("stale_profile", 11, "synthetic_legitimate"),
)
CSV_FIELDS = ["id_alerta", "corte", "transaction_id", "fecha_hora", "cliente_id", "monto",
              "tarjeta_id", "producto", "tipo_tarjeta", "red_tarjeta", "region", "distancia",
              "dominio_email", "tipo_dispositivo", "dispositivo_id"]


def pid(kind: str, seed: int, value: str) -> str:
    return f"syn_{kind}_{hashlib.sha256(f'{seed}|{kind}|{value}'.encode()).hexdigest()[:24]}"


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _utc(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def generate(output: Path, *, seed: int = 20261207, customers: int = 250, days: int = 600,
             start: datetime = datetime(2025, 4, 1, tzinfo=timezone.utc)) -> dict:
    if output.exists() and any(output.iterdir()):
        raise FileExistsError(f"Refusing to overwrite nonempty output directory: {output}")
    if customers != 250 or days < 400 or days > 600:
        raise ValueError("Use 250 customers and 400–600 history days for the initial scenario")
    output.mkdir(parents=True, exist_ok=True)
    (output / "cuts").mkdir()
    (output / "evaluation_reserved").mkdir()
    rng = np.random.default_rng(seed)
    py_rng = np.random.default_rng(seed ^ 0x5A17)
    source_id, source_version = f"unified-fraud-{seed}", f"unified-v1.2-{days}d"
    namespace, pseudonymization, key_version = "synthetic_fraud_dna", "synthetic_sha256_v1", f"synthetic-seed-v1-{seed}"
    end = start + timedelta(days=days)
    entities = [pid("ent", seed, f"customer-{i:04d}") for i in range(customers)]
    scenario_by_index: list[tuple[str, str]] = []
    for name, count, label in SCENARIOS:
        scenario_by_index.extend([(name, label)] * count)
    if len(scenario_by_index) != customers:
        raise AssertionError("Scenario allocation must equal customer count")
    cut_rng = np.random.default_rng(seed + 7301)
    cohort_indices = {size: cut_rng.choice(customers, size=size, replace=False).tolist() for size in (27, 95, 200)}

    entity_rows, label_rows = [], []
    history_rows: list[dict] = []
    operational_rows: dict[int, list[dict]] = {27: [], 95: [], 200: []}
    score_rows, blocklists = [], {"clientes": [], "tarjetas": [], "dispositivos": [], "dominios_email_riesgo": []}
    tx_id = 0
    shared_device_map: dict[str, list[int]] = {}
    shared_scenarios = {"legitimate_shared_device", "suspicious_shared_device", "coordinated_fraud"}
    shared_groups = {i // 5 for i, (scenario, _) in enumerate(scenario_by_index) if scenario in shared_scenarios}
    device_ids = [pid("device", seed, f"household-{i//5}") if i//5 in shared_groups else
                  (pid("device", seed, f"customer-{i}") if rng.random() < .18 else None)
                  for i in range(customers)]
    for i in range(customers):
        scenario, truth = scenario_by_index[i]
        entity = entities[i]
        age_days = (12 if scenario == "new_customer" else
                    int(rng.integers(100, 240)) if scenario == "insufficient_history" else days)
        base_amount = float(rng.lognormal(np.log(105), 0.7))
        rate = (float(rng.uniform(0.015, 0.035)) if scenario == "insufficient_history" else
                float(rng.uniform(0.08, 0.45)))
        card_count = 2 if rng.random() < .08 else 1
        card_ids = [pid("card", seed, f"{i}-{j}") for j in range(card_count)]
        device_id = device_ids[i]
        shared_device_map.setdefault(device_id, []).append(i)
        entity_rows.append({"entity_id": entity, "customer_ref": f"CUST-{i+1:04d}",
                            "first_seen_at": _utc(start + timedelta(days=days-age_days)),
                            "identifier_namespace": namespace, "pseudonymization_version": pseudonymization,
                            "source_id": source_id, "source_version": source_version})
        label_rows.append({"entity_id": entity, "synthetic_label": truth, "scenario": scenario,
                           "evaluation_only": "true"})

        # Observable history has overlap/noise; labels are not inputs to these mechanisms.
        fraud_signal = 0.0
        for day in range(days-age_days, days):
            if scenario == "stale_profile" and day >= days - 60:
                continue
            p = rate
            if scenario == "abrupt_frequency" and day >= days-20:
                p *= 4.0
            if scenario == "gradual_change":
                p *= 1 + 1.2 * max(0, day / max(days, 1) - 0.65)
            active = day == days-age_days or bool(rng.random() < min(0.9, p))
            if not active:
                continue
            n = int(rng.choice([1, 1, 1, 2]))
            if scenario == "abrupt_frequency" and day >= days-20:
                n = int(rng.integers(2, 5))
            for j in range(n):
                moment = start + timedelta(days=day, seconds=int(rng.integers(0, 86300)))
                amount_multiplier = 1.0
                if scenario == "gradual_change" and day > days * .6:
                    amount_multiplier += 1.3 * ((day-days*.6)/(days*.4))
                if scenario == "abrupt_amount" and day >= days-18:
                    amount_multiplier *= 2.2
                # Fraud scenarios create probabilistic observable signals, not deterministic label proxies.
                if scenario in {"individual_fraud", "coordinated_fraud"} and rng.random() < .48:
                    amount_multiplier *= float(rng.uniform(1.8, 4.0)); fraud_signal += 0.22
                if scenario == "habitual_fraud" and rng.random() < .18:
                    fraud_signal += .15
                if scenario == "contradictory_signals" and rng.random() < .20:
                    amount_multiplier *= float(rng.uniform(2.0, 3.4))
                amount = max(0.5, base_amount * amount_multiplier * float(rng.lognormal(0, 0.48)))
                product = str(rng.choice(PRODUCTS, p=[.40, .20, .12, .18, .10]))
                card = card_ids[int(rng.integers(0, len(card_ids)))]
                device = device_id if rng.random() > .035 else None
                region = f"region-{int(rng.integers(1, 13)):02d}" if rng.random() > .04 else None
                product_value = product
                event = {"event_id": pid("evt", seed, f"tx-{tx_id}"), "entity_id": entity,
                    "event_time": _utc(moment), "amount": round(amount, 2), "product": product_value,
                    "card_id": card, "device_id": device,
                    "region_id": region,
                    "identifier_namespace": namespace, "pseudonymization_version": pseudonymization,
                    "key_version": key_version, "source_id": source_id, "source_version": source_version}
                history_rows.append(event)
                tx_id += 1
        # Sparse/contradictory and incomplete fields are represented in operational data only where intended.
        entity_row = entity_rows[-1]
        entity_row["fraud_signal_synthetic_observable"] = None  # never used by an agent; removed below

    # remove the scratch field; entity manifest contains no scenario or label.
    for row in entity_rows:
        row.pop("fraud_signal_synthetic_observable", None)

    # Legitimately shared devices overlap among households; suspicious overlap is noisy, not conclusive.
    id_to_index = {entity: i for i, entity in enumerate(entities)}
    # Add cut transactions at three consecutive as-of dates. They are also part of the complete event stream,
    # so all downstream modules consume identical event identity and provenance.
    cut_dates = {27: end-timedelta(days=3), 95: end-timedelta(days=2), 200: end-timedelta(days=1)}
    truth_by_entity = {entities[i]: scenario_by_index[i][1] for i in range(customers)}
    scenario_by_entity = {entities[i]: scenario_by_index[i][0] for i in range(customers)}
    entity_first_seen = {r["entity_id"]: datetime.fromisoformat(r["first_seen_at"].replace("Z", "+00:00")) for r in entity_rows}
    history_by_entity: dict[str, list[dict]] = {e: [] for e in entities}
    for event in history_rows:
        history_by_entity[event["entity_id"]].append(event)

    reserved_labels = []
    for size, indices in cohort_indices.items():
        cut_time = cut_dates[size]
        cut_name = {27: "09:00", 95: "12:00", 200: "16:00"}[size]
        alert = f"SYN-UNIFIED-{size}"
        for idx in indices:
            entity = entities[idx]
            scenario = scenario_by_entity[entity]
            n_tx = int(rng.integers(1, 5))
            if scenario == "abrupt_frequency": n_tx = int(rng.integers(3, 7))
            rows_for_case = []
            hist = history_by_entity[entity]
            past_amounts = [float(e["amount"]) for e in hist[-30:]]
            typical = float(np.median(past_amounts)) if past_amounts else float(rng.uniform(20, 180))
            for j in range(n_tx):
                tx_id += 1
                moment = cut_time + timedelta(minutes=5*j + int(rng.integers(0, 4)))
                multiplier = 1.0
                if scenario in {"legitimate_exception", "abrupt_amount"} and j == 0:
                    multiplier = float(rng.uniform(2.5, 5.0))
                if scenario in {"individual_fraud", "coordinated_fraud"} and rng.random() < .5:
                    multiplier = float(rng.uniform(1.5, 4.5))
                if scenario == "habitual_fraud" and rng.random() < .2:
                    multiplier = float(rng.uniform(1.3, 2.3))
                amount = max(.5, typical * multiplier * float(rng.lognormal(0, .25)))
                product = str(rng.choice(PRODUCTS))
                card = pid("card", seed, f"{idx}-cut-{j}") if rng.random() < .035 else pid("card", seed, f"{idx}-0")
                device = device_ids[idx]
                if scenario in {"legitimate_exception", "abrupt_amount", "abrupt_frequency"} and rng.random() < .12:
                    device = pid("device", seed, f"new-device-{idx}-{j}")
                if scenario == "incomplete_information" and j == 0:
                    device = None
                region = int(rng.integers(1, 13)) if rng.random() > .1 else None
                event_id = pid("evt", seed, f"tx-{tx_id}")
                event = {"event_id": event_id, "entity_id": entity, "event_time": _utc(moment),
                    "amount": round(amount, 2), "product": product, "card_id": card, "device_id": device,
                    "region_id": None if region is None else f"region-{region:02d}",
                    "identifier_namespace": namespace,
                    "pseudonymization_version": pseudonymization, "key_version": key_version,
                    "source_id": source_id, "source_version": source_version}
                history_rows.append(event)
                raw_product = product
                cut_row = {"id_alerta": alert, "corte": cut_name, "transaction_id": tx_id,
                    "fecha_hora": moment.replace(tzinfo=None).isoformat(sep=" "), "cliente_id": entity,
                    "monto": round(amount, 2), "tarjeta_id": card, "producto": raw_product,
                    "tipo_tarjeta": str(rng.choice(["debit", "credit", "prepaid"])),
                    "red_tarjeta": str(rng.choice(["visa", "mastercard", "other"])),
                    "region": region, "distancia": round(float(rng.gamma(2, 7)), 2),
                    "dominio_email": f"mail-{idx % 19}.synthetic", "tipo_dispositivo": str(rng.choice(["mobile", "web", "pos"])),
                    "dispositivo_id": device}
                rows_for_case.append(cut_row)
                # Synthetic risk score depends only on observable signals + noise, never reserved truth.
                recent_count = sum(1 for e in hist if (moment-datetime.fromisoformat(e["event_time"].replace("Z", "+00:00"))).days <= 30)
                relative = amount / max(typical, 1.0)
                shared_signal = len(shared_device_map.get(device, [])) > 3 if device else False
                raw_score = .12 + .11*min(relative, 4) + .018*min(recent_count, 8) + (.12 if shared_signal else 0)
                score = float(np.clip(raw_score + rng.normal(0, .11), .01, .99))
                score_rows.append({"transaction_id": tx_id, "score": round(score, 6),
                                   "score_provenance": "synthetic_observable_features_with_noise_not_histgradientboosting"})
            operational_rows[size].extend(rows_for_case)
            reserved_labels.append({"cut_size": size, "transaction_ids": [r["transaction_id"] for r in rows_for_case],
                                    "entity_id": entity, "synthetic_label": truth_by_entity[entity],
                                    "scenario": scenario, "evaluation_only": "true"})

    # Source manifest coverage exactly contains the event stream; no post-as-of events are used by a target.
    history_rows.sort(key=lambda r: (r["event_time"], r["event_id"]))
    from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest
    validated = [FraudDnaEvent.model_validate(r) for r in history_rows]
    manifest_obj = FraudDnaSourceManifest(source_id=source_id, source_version=source_version,
        provenance="synthetic_generator_v1", selection_policy="all_events", event_stream_complete=True,
        coverage_start_at=start, coverage_end_at=end, timezone="UTC", identifier_namespace=namespace,
        pseudonymization_version=pseudonymization, key_version=key_version, generated_seed=seed,
        declared_event_count=len(validated), declared_entity_count=len({r.entity_id for r in validated}),
        ground_truth_separate=True, coverage_days=days, observed_start_at=min(e.event_time for e in validated),
        observed_end_at=max(e.event_time for e in validated), generator_version="unified-1.2",
        events_file="events.csv")
    manifest = manifest_obj.model_dump(mode="json")
    manifest.pop("labels_file", None)
    manifest.update({"generated_at_utc": datetime.now(timezone.utc).isoformat(), "seed": seed,
        "customer_count": customers, "history_days": days, "identifier_namespace": namespace,
        "pseudonymization_version": pseudonymization, "cut_sizes": [27, 95, 200],
        "cut_as_of": {str(k): _utc(v) for k, v in cut_dates.items()},
        "ground_truth_separate": True, "score_source": "synthetic observable features plus noise; not trained HistGradientBoosting",
        "evaluation_labels_file": "evaluation_reserved/ground_truth.csv",
        "human_decisions_are_not_ground_truth": True, "scenario_allocation": {name: count for name, count, _ in SCENARIOS},
        "cut_sampling": "fixed-size entity samples, independently seeded; not selected by label or outcome",
        "generator_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "contract_versions": {"fraud_dna_profile": "fraud-dna-profile-v1", "fraud_dna_features": "fraud-dna-features-v1",
            "fraud_network_graph": "fraud-network-v1", "resolution_policy": "resolution-policy-v3.1-freshness"}})
    write_csv(output / "events.csv", history_rows, list(type(validated[0]).model_fields))
    write_csv(output / "entities.csv", entity_rows, list(entity_rows[0]))
    write_csv(output / "scores_transacciones.csv", score_rows, ["transaction_id", "score", "score_provenance"])
    write_csv(output / "perfiles.csv", [], ["cliente_id", "media_historica", "std_historica", "n_historico"])
    blocklists["clientes"] = []
    # Blocklists are drawn from an independent RNG and are not derived from reserved labels.
    brng = np.random.default_rng(seed + 91001)
    for field, values in (("tarjetas", [e["card_id"] for e in history_rows if e["card_id"]]),
                          ("dispositivos", [e["device_id"] for e in history_rows if e["device_id"]])):
        unique = sorted(set(values))
        count = max(1, int(len(unique)*.002))
        blocklists[field] = brng.choice(unique, size=min(count, len(unique)), replace=False).tolist()
    blocklists["dominios_email_riesgo"] = []
    (output / "listas.json").write_text(json.dumps(blocklists, indent=2) + "\n", "utf-8")
    for size, rows in operational_rows.items():
        write_csv(output / "cuts" / f"cut_{size}.csv", rows, CSV_FIELDS)
    write_csv(output / "evaluation_reserved" / "ground_truth.csv", reserved_labels,
              ["cut_size", "transaction_ids", "entity_id", "synthetic_label", "scenario", "evaluation_only"])
    dna_manifest_path = output / "fraud_dna_manifest.json"
    dna_manifest_path.write_text(manifest_obj.model_dump_json(indent=2, exclude={"labels_file"}) + "\n", "utf-8")
    manifest["fraud_dna_manifest_file"] = "fraud_dna_manifest.json"
    readme = """# Unified synthetic FraudGuard dataset v1.2

All records are synthetic. `events.csv`, `entities.csv`, `cuts/`, score inputs, and blocklists are agent-facing inputs. `evaluation_reserved/ground_truth.csv` is evaluator-only and must be opened only after recommendations have been finalized. No score is an output from trained HistGradientBoosting.

Generation (from the repository root; use a new output directory because overwrite is refused):

```sh
docker run --rm --network none -e PYTHONPATH=/workspace/src -v "$PWD:/workspace" -w /workspace fraudguard-f16-demo/api:1.0.0 python scripts/generate_unified_synthetic_dataset.py --output data/synthetic/unified_fraud_v1_2_repro --seed 20261207 --days 600
```

Offline integrated validation:

```sh
docker run --rm --network none -e PYTHONPATH=/workspace/src -e FRAUDGUARD_LLM=off -e OPENROUTER_API_KEY= -v "$PWD:/workspace" -w /workspace fraudguard-f16-demo/api:1.0.0 python scripts/validate_unified_synthetic_dataset.py --dataset data/synthetic/unified_fraud_v1_2
```

The full manifest records source lineage, seed, temporal coverage, cohort sizes, contract versions and SHA-256 hashes. The stricter `fraud_dna_manifest.json` is the manifest passed to the existing DNA and Network validators. Existing demo data and databases are not used.
"""
    (output / "README.md").write_text(readme, "utf-8")
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", "utf-8")
    # Hash all produced files after writing; exclude manifest to avoid recursive hashing.
    manifest["file_sha256"] = {str(p.relative_to(output)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(output.rglob("*")) if p.is_file() and p.name != "manifest.json"}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", "utf-8")
    return manifest


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, default=ROOT / "data/synthetic/unified_fraud_v1_2")
    ap.add_argument("--seed", type=int, default=20261207)
    ap.add_argument("--customers", type=int, default=250)
    ap.add_argument("--days", type=int, default=600)
    ap.add_argument("--start", default="2025-04-01T00:00:00+00:00")
    args = ap.parse_args()
    start = datetime.fromisoformat(args.start)
    if start.tzinfo is None or start.utcoffset() != timedelta(0):
        ap.error("--start must be timezone-aware UTC")
    result = generate(args.output, seed=args.seed, customers=args.customers, days=args.days, start=start)
    print(json.dumps({"output": str(args.output), "events": result["declared_event_count"],
                      "customers": result["customer_count"], "seed": result["seed"],
                      "source_id": result["source_id"], "source_version": result["source_version"]}))


if __name__ == "__main__":
    main()
