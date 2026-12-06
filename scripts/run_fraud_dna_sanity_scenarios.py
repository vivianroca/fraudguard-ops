#!/usr/bin/env python3
"""Run preregistered quantitative Fraud DNA sanity fixtures (synthetic, deterministic)."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))
from fraudguard.fraud_dna import FraudDnaConfig, FraudDnaEngine, _distribution, _product_mix_tv  # noqa: E402
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest  # noqa: E402
from scripts.generate_fraud_dna_data import DEFAULT_SEED, generate  # noqa: E402


def _history(template, entity_id: str, start, daily_spec, hour=6):
    rows, counter = [], 0
    for day_offset, (count, amount, product) in enumerate(daily_spec):
        day = (start + timedelta(days=day_offset)).replace(hour=0, minute=0, second=0, microsecond=0)
        for index in range(count):
            rows.append(template.model_copy(update={
                "event_id": f"syn_evt_{counter:024x}", "entity_id": entity_id,
                "event_time": day + timedelta(hours=hour + index), "amount": amount, "product": product,
            }))
            counter += 1
    return rows


def _result(name, expected, observed, passed):
    return {"scenario": name, "expected": expected, "observed": observed,
            "status": "PASS" if bool(passed) else "FAIL"}


def run(seed: int = DEFAULT_SEED, days: int = 200) -> dict:
    event_rows, target_rows, _, manifest_raw = generate(seed=seed, days=days, entities=28)
    events = [FraudDnaEvent.model_validate(row) for row in event_rows]
    targets = [FraudDnaEvent.model_validate(row) for row in target_rows]
    manifest = FraudDnaSourceManifest.model_validate(manifest_raw)
    engine = FraudDnaEngine(FraudDnaConfig(min_observations=5, min_history_days=1,
                                           stale_after_days=30, window_min_observations=3,
                                           min_source_coverage_days=120))
    cases = []
    values = [10.0, 20.0, 30.0]
    median = _distribution(values, 20.0, 3, None)
    cases.append(_result("MATH-MEDIAN", {"robust_z": 0, "median": 20, "mad": 10, "q1": 15, "q3": 25,
                                         "iqr": 10},
                         {"robust_z": median.robust_z, "median": median.median, "mad": median.mad,
                          "q1": median.q1, "q3": median.q3, "iqr": median.iqr},
                         median.robust_z == 0 and median.median == 20 and median.mad == 10
                         and median.q1 == 15 and median.q3 == 25 and median.iqr == 10))
    deviation = _distribution(values, 40.0, 3, None)
    cases.append(_result("MATH-KNOWN-DEVIATION", {"robust_z": 1.349},
                         {"robust_z": deviation.robust_z}, np.isclose(deviation.robust_z, 1.349)))
    mad_zero = _distribution([1, 1, 1, 2, 3], 3, 3, None)
    cases.append(_result("MATH-MAD-ZERO-IQR-POSITIVE", {"mad": 0, "iqr": 1, "scale": "iqr",
                                                        "robust_z": 2.698},
                         {"mad": mad_zero.mad, "iqr": mad_zero.iqr, "scale": mad_zero.scale_method,
                          "robust_z": mad_zero.robust_z}, mad_zero.mad == 0 and mad_zero.iqr == 1
                         and mad_zero.scale_method == "iqr" and np.isclose(mad_zero.robust_z, 2.698)))
    constant = _distribution([12] * 8, 400, 5, None)
    cases.append(_result("MATH-ZERO-MAD-IQR", {"evaluated": False, "reason": "zero_mad_and_iqr"},
                         {"evaluated": constant.evaluated, "reason": constant.reason},
                         not constant.evaluated and constant.reason == "zero_mad_and_iqr"))
    same_a = [SimpleNamespace(product="goods"), SimpleNamespace(product="cash")]
    same_b = [SimpleNamespace(product="goods"), SimpleNamespace(product="cash")]
    disjoint = [SimpleNamespace(product="digital")] * 2
    same_tv, disjoint_tv = _product_mix_tv(same_a, same_b), _product_mix_tv(same_a, disjoint)
    cases.append(_result("MIX-IDENTICAL", {"total_variation": 0}, {"total_variation": same_tv}, same_tv == 0))
    cases.append(_result("MIX-DISJOINT", {"total_variation": 1}, {"total_variation": disjoint_tv},
                         disjoint_tv == 1))

    as_of = manifest.coverage_end_at - timedelta(days=1) + timedelta(hours=12)
    entity = "syn_ent_" + "8" * 24
    template = targets[0]
    target = template.model_copy(update={"event_id": "syn_evt_" + "9" * 24, "entity_id": entity,
                                        "event_time": as_of, "amount": 10, "product": "goods"})
    start = as_of - timedelta(days=60)
    stable_events = _history(target, entity, start, [(1, 10.0, "goods")] * 60, hour=18)
    stable = engine.assess_event(stable_events, target, manifest).windows[1]
    cases.append(_result("PERIOD-STABLE", {"frequency_change_ratio": 0, "amount_change_ratio": 0,
                                            "product_mix_total_variation": 0},
                         {"frequency_change_ratio": stable.frequency_change_ratio,
                          "amount_change_ratio": stable.amount_change_ratio,
                          "product_mix_total_variation": stable.product_mix_total_variation},
                         stable.frequency_change_ratio == 0 and stable.amount_change_ratio == 0
                         and stable.product_mix_total_variation == 0))
    shifted_events = _history(target, entity, start,
        [(1, 10.0, "goods")] * 30 + [(2, 20.0, "digital")] * 30, hour=18)
    shifted = engine.assess_event(shifted_events, target, manifest).windows[1]
    cases.append(_result("PERIOD-DOUBLED-FREQUENCY-AMOUNT", {"frequency_change_ratio": 1,
                                                              "amount_change_ratio": 1,
                                                              "product_mix_total_variation": 1},
                         {"frequency_change_ratio": shifted.frequency_change_ratio,
                          "amount_change_ratio": shifted.amount_change_ratio,
                          "product_mix_total_variation": shifted.product_mix_total_variation},
                         shifted.frequency_change_ratio == 1 and shifted.amount_change_ratio == 1
                         and shifted.product_mix_total_variation == 1))
    partial_target = target.model_copy(update={"event_time": as_of})
    partial_events = _history(partial_target, entity, as_of - timedelta(days=30),
                              [(1, 10.0, "goods")] * 30, hour=6)
    partial = engine.assess_event(partial_events, partial_target, manifest).windows[0]
    cases.append(_result("FREQUENCY-PARTIAL-DAY", {"elapsed_fraction": 0.5, "unit": "events_in_calendar_day_prefix",
                                                    "observed": 1, "same_time_median": 1},
                         {"elapsed_fraction": partial.frequency_elapsed_fraction,
                          "unit": partial.frequency_observed_unit, "observed": partial.daily_frequency.observed,
                          "same_time_median": partial.daily_frequency.median},
                         np.isclose(partial.frequency_elapsed_fraction, 0.5)
                         and partial.daily_frequency.observed == 1 and partial.daily_frequency.median == 1))

    burst_target = target.model_copy(update={"event_time": as_of.replace(hour=23)})
    burst_events = [burst_target.model_copy(update={"event_id": f"syn_evt_{i:024x}",
                       "event_time": burst_target.event_time - timedelta(minutes=30 - i * 10)}) for i in range(3)]
    burst = FraudDnaEngine(FraudDnaConfig(min_observations=2, min_history_days=1,
                                          window_min_observations=2)).assess_event(
                                              burst_events, burst_target, manifest).windows[0]
    cases.append(_result("BURST-KNOWN-INTERVALS", {"interval_median_minutes": 10, "n_historical_intervals": 2},
                         {"interval_median_minutes": burst.interarrival_minutes.median,
                          "n_historical_intervals": burst.interarrival_minutes.n},
                         burst.interarrival_minutes.median == 10 and burst.interarrival_minutes.n == 2))
    short_manifest = manifest.model_copy(update={
        "coverage_end_at": manifest.coverage_start_at + timedelta(days=120)})
    short = engine.assess_event(events, targets[0], short_manifest).windows[-1]
    cases.append(_result("WINDOW-180-COVERAGE", {"evaluated": False,
                                                  "reason": "source_coverage_insufficient"},
                         {"evaluated": short.evaluated, "reason": short.reason},
                         not short.evaluated and short.reason == "source_coverage_insufficient"))
    normal_target = targets[0]
    future = events[0].model_copy(update={"event_id": "syn_evt_" + "c" * 24,
        "entity_id": normal_target.entity_id, "event_time": normal_target.event_time + timedelta(days=1),
        "amount": 999999.0})
    original = engine.assess_event(events, normal_target, manifest)
    with_future = engine.assess_event([*events, future], normal_target, manifest)
    leakage = original.model_dump() == with_future.model_dump()
    cases.append(_result("LEAKAGE-FUTURE-EVENT", {"snapshot_unchanged": True},
                         {"snapshot_unchanged": leakage}, leakage))

    return {"phase": "F12-C", "seed": seed, "generator_version": manifest.generator_version,
            "source_version": manifest.source_version, "source_type": "synthetic_only",
            "predictive_claim": False, "preregistered_scenarios": cases,
            "summary": {"passed": sum(row["status"] == "PASS" for row in cases),
                        "failed": sum(row["status"] == "FAIL" for row in cases)}}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--days", type=int, default=200)
    parser.add_argument("--output", type=Path, default=ROOT / "informes" / "fraud_dna_validation_f12c.json")
    args = parser.parse_args()
    output = run(args.seed, args.days)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(output["summary"]))


if __name__ == "__main__":
    main()
