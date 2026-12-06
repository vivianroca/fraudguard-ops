#!/usr/bin/env python3
"""Run deterministic synthetic Fraud DNA scenarios and emit JSON/CSV evidence."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))
from fraudguard.fraud_dna import FraudDnaConfig, FraudDnaEngine, data_quality_gate  # noqa: E402
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest  # noqa: E402
from scripts.generate_fraud_dna_data import DEFAULT_SEED, generate  # noqa: E402


def run(seed: int, days: int) -> tuple[dict, list[dict], dict]:
    event_rows, target_rows, labels, manifest_raw = generate(seed=seed, days=days, entities=28)
    events = [FraudDnaEvent.model_validate(row) for row in event_rows]
    targets = [FraudDnaEvent.model_validate(row) for row in target_rows]
    manifest = FraudDnaSourceManifest.model_validate(manifest_raw)
    engine = FraudDnaEngine(FraudDnaConfig(min_observations=15, min_history_days=30,
                                           stale_after_days=30, window_min_observations=3,
                                           min_source_coverage_days=120))
    gate = data_quality_gate(events, manifest, minimum_coverage_days=120)
    by_pattern = {label["synthetic_pattern"]: target for label, target in zip(labels, targets)}

    def result(scenario_id: str, expected: str, assessment, detail: str, passed: bool) -> dict:
        return {"scenario_id": scenario_id, "expected": expected,
                "observed": detail, "profile_state": assessment.profile_state.state,
                "window_results": {str(w.window_days): {
                    "evaluated": w.evaluated, "reason": w.reason,
                    "amount_robust_z": w.amount.robust_z,
                    "amount_observed": w.amount.observed,
                    "amount_median": w.amount.median,
                    "amount_mad": w.amount.mad,
                    "amount_q1": w.amount.q1,
                    "amount_q3": w.amount.q3,
                    "amount_iqr": w.amount.iqr,
                    "amount_scale_method": w.amount.scale_method,
                    "frequency_robust_z": w.daily_frequency.robust_z,
                    "frequency_observed": w.daily_frequency.observed,
                    "frequency_observed_unit": w.frequency_observed_unit,
                    "frequency_elapsed_fraction": w.frequency_elapsed_fraction,
                    "calendar_daily_frequency_median": w.calendar_daily_frequency.median,
                    "n_events": w.n_events,
                    "active_days": w.active_days,
                    "frequency_change_ratio": w.frequency_change_ratio,
                    "amount_change_ratio": w.amount_change_ratio,
                    "product_mix_total_variation": w.product_mix_total_variation,
                } for w in assessment.windows},
                "novelty": assessment.novelty.model_dump(mode="json"),
                "status": "PASS" if passed else "FAIL"}

    rows: list[dict] = []
    expected_results = {
        "normal": ("perfil de referencia disponible", "perfil activo y métricas evaluadas"),
        "abrupt": ("desviación monetaria visible", "monto comparado con historial previo"),
        "bursty": ("frecuencia/ráfaga visible", "frecuencia e intervalos individuales calculados"),
        "gradual": ("cambio entre ventanas calculable", "cambio reciente frente a período anterior"),
        "novelty": ("atributos nuevos identificados", "novedad con historial previo suficiente"),
    }
    for pattern, (expected, observed) in expected_results.items():
        assessment = engine.assess_event(events, by_pattern[pattern], manifest)
        window_7 = assessment.windows[0]
        checks = {
            "normal": assessment.profile_state.state == "ACTIVE" and all(w.evaluated for w in assessment.windows),
            "abrupt": window_7.amount.evaluated and window_7.amount.robust_z is not None
                      and window_7.amount.robust_z > 2,
            "bursty": window_7.daily_frequency.observed is not None and window_7.interarrival_minutes.n >= 2,
            "gradual": assessment.windows[1].amount_change_ratio is not None,
            "novelty": assessment.novelty.evaluable and all((assessment.novelty.card_new,
                      assessment.novelty.device_new, assessment.novelty.region_new,
                      assessment.novelty.product_new)),
        }
        rows.append(result(f"DNA-{pattern.upper()}", expected, assessment, observed, checks[pattern]))

    fresh = by_pattern["normal"].model_copy(update={
        "event_id": "syn_evt_" + "f" * 24, "entity_id": "syn_ent_" + "e" * 24})
    assessment = engine.assess_event(events, fresh, manifest)
    rows.append(result("DNA-NEW", "NEW, sin inferir riesgo", assessment,
                       "estado NEW; novedad no evaluable por falta de historial",
                       assessment.profile_state.state == "NEW" and not assessment.novelty.evaluable))

    entity = "syn_ent_" + "d" * 24
    first = events[0].model_copy(update={"entity_id": entity,
                                         "event_time": manifest.coverage_start_at + timedelta(days=5)})
    second = first.model_copy(update={"event_id": "syn_evt_" + "a" * 24,
                                      "event_time": manifest.coverage_end_at - timedelta(days=1)})
    target = by_pattern["normal"].model_copy(update={"event_id": "syn_evt_" + "b" * 24,
                                                      "entity_id": entity})
    assessment = engine.assess_event([first, second], target, manifest)
    rows.append(result("DNA-INSUFFICIENT", "INSUFFICIENT, no equivalente a fraude", assessment,
                       "estado INSUFFICIENT por mínimo técnico de observaciones",
                       assessment.profile_state.state == "INSUFFICIENT"))

    missing_target = by_pattern["novelty"].model_copy(update={"card_id": None, "device_id": None,
                                                              "region_id": None, "product": None})
    assessment = engine.assess_event(events, missing_target, manifest)
    rows.append(result("DNA-MISSING", "faltantes no se interpretan como novedad", assessment,
                       "atributos ausentes producen novedad null",
                       assessment.novelty.evaluable and assessment.novelty.card_new is None
                       and assessment.novelty.device_new is None and assessment.novelty.region_new is None))

    altered = events[0].model_copy(update={"event_id": "syn_evt_" + "c" * 24,
                                           "entity_id": by_pattern["normal"].entity_id,
                                           "event_time": by_pattern["normal"].event_time + timedelta(days=1),
                                           "amount": 999999.0})
    base = engine.assess_event(events, by_pattern["normal"], manifest)
    with_future = engine.assess_event([*events, altered], by_pattern["normal"], manifest)
    leakage_ok = base.model_dump() == with_future.model_dump()
    rows.append({"scenario_id": "DNA-NO-LEAKAGE", "expected": "eventos futuros no cambian snapshot",
                 "observed": "snapshot invariante" if leakage_ok else "snapshot cambió",
                 "status": "PASS" if leakage_ok else "FAIL"})

    incomplete = manifest.model_copy(update={"event_stream_complete": False})
    incomplete_gate = data_quality_gate(events, incomplete, 120)
    rows.append({"scenario_id": "DNA-DQ-INCOMPLETE", "expected": "rechazar fuente incompleta",
                 "observed": ";".join(incomplete_gate.reasons),
                 "status": "PASS" if not incomplete_gate.eligible else "FAIL"})

    output = {
        "phase": "F12-B", "seed": seed, "generator_version": manifest.generator_version,
        "data_type": "synthetic_only", "predictive_performance_claim": False,
        "source_manifest": manifest.model_dump(mode="json"),
        "quality_gate": {"eligible": gate.eligible, "reasons": list(gate.reasons),
                         "events_seen": gate.events_seen, "entities_seen": gate.entities_seen,
                         "coverage_days": gate.coverage_days, "missing_values": gate.missing_values},
        "technical_parameters": {"min_observations": 15, "min_history_days": 30,
                                  "stale_after_days": 30, "window_min_observations": 3,
                                  "min_source_coverage_days": 120,
                                  "note": "validation override; production defaults are 20/30/30/5/120"},
        "scenario_results": rows,
        "summary": {"pass": sum(r["status"] == "PASS" for r in rows),
                    "observation": sum(r["status"] == "OBSERVATION" for r in rows),
                    "fail": sum(r["status"] == "FAIL" for r in rows)},
    }
    features = []
    for row in rows:
        if "window_results" not in row:
            continue
        for days_, detail in row["window_results"].items():
            features.append({"scenario_id": row["scenario_id"], "window_days": days_,
                             "expected": row["expected"], "profile_state": row["profile_state"],
                             "evaluated": detail["evaluated"], "reason": detail["reason"],
                             "n_events": detail["n_events"], "active_days": detail["active_days"],
                             "amount_robust_z": detail["amount_robust_z"],
                             "amount_observed": detail["amount_observed"],
                             "amount_median": detail["amount_median"],
                             "amount_mad": detail["amount_mad"],
                             "amount_q1": detail["amount_q1"],
                             "amount_q3": detail["amount_q3"],
                             "amount_iqr": detail["amount_iqr"],
                             "amount_scale_method": detail["amount_scale_method"],
                             "frequency_robust_z": detail["frequency_robust_z"],
                             "frequency_observed": detail["frequency_observed"],
                             "frequency_observed_unit": detail["frequency_observed_unit"],
                             "frequency_elapsed_fraction": detail["frequency_elapsed_fraction"],
                             "calendar_daily_frequency_median": detail["calendar_daily_frequency_median"],
                             "frequency_change_ratio": detail["frequency_change_ratio"],
                             "amount_change_ratio": detail["amount_change_ratio"],
                             "product_mix_total_variation": detail["product_mix_total_variation"]})
    return output, features, manifest.model_dump(mode="json")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--days", type=int, default=200)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "informes")
    args = parser.parse_args()
    output, features, manifest = run(args.seed, args.days)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "fraud_dna_validation.json").write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (args.output_dir / "fraud_dna_synthetic_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with (args.output_dir / "fraud_dna_feature_results.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(features[0]))
        writer.writeheader()
        writer.writerows(features)
    print(json.dumps(output["summary"], ensure_ascii=False))


if __name__ == "__main__":
    main()
