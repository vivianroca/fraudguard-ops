#!/usr/bin/env python3
"""Independently reconstruct the original F12-B DNA-NORMAL statistics."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import timedelta
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))
from fraudguard.fraud_dna import FraudDnaConfig, FraudDnaEngine, _product_mix_tv  # noqa: E402
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest  # noqa: E402
from scripts.generate_fraud_dna_data import generate  # noqa: E402


def analyze(seed: int = 20261205, days: int = 200) -> dict:
    event_rows, target_rows, labels, raw_manifest = generate(
        seed=seed, days=days, entities=28, legacy_v1=True)
    events = [FraudDnaEvent.model_validate(row) for row in event_rows]
    manifest = FraudDnaSourceManifest.model_validate(raw_manifest)
    index = next(i for i, label in enumerate(labels) if label["synthetic_pattern"] == "normal")
    target = FraudDnaEvent.model_validate(target_rows[index])
    history = sorted((e for e in events if e.entity_id == target.entity_id and e.event_time < target.event_time),
                     key=lambda e: (e.event_time, e.event_id))
    engine = FraudDnaEngine(FraudDnaConfig(min_observations=15, min_history_days=30,
                                           stale_after_days=30, window_min_observations=3,
                                           min_source_coverage_days=120))
    assessed = engine.assess_event(events, target, manifest)
    windows = []
    for window_days, profile in zip((7, 30, 90, 180), assessed.windows):
        start, end = target.event_time - timedelta(days=window_days), target.event_time
        rows = [e for e in history if start <= e.event_time < end]
        amounts = np.asarray([e.amount for e in rows], dtype=float)
        median = float(np.median(amounts))
        deviations = np.abs(amounts - median)
        mad = float(np.median(deviations))
        q1, q3 = (float(value) for value in np.quantile(amounts, [0.25, 0.75], method="linear"))
        iqr = q3 - q1
        if mad > 0:
            independent_z, scale = 0.6745 * (target.amount - median) / mad, "mad"
        elif iqr > 0:
            independent_z, scale = (target.amount - median) / (iqr / 1.349), "iqr"
        else:
            independent_z, scale = None, "none"

        previous_start, previous_end = start - timedelta(days=window_days), start
        previous_rows = [e for e in history if previous_start <= e.event_time < previous_end]
        recent_counts, previous_counts = Counter(e.product for e in rows if e.product is not None), \
            Counter(e.product for e in previous_rows if e.product is not None)
        categories = ("goods", "services", "cash", "digital", "fuel", "other")
        recent_total, previous_total = sum(recent_counts.values()), sum(previous_counts.values())
        recent_dist = {category: (recent_counts[category] / recent_total if recent_total else None)
                       for category in categories}
        previous_dist = {category: (previous_counts[category] / previous_total if previous_total else None)
                         for category in categories}
        previous_covered = previous_start >= manifest.coverage_start_at
        independent_tv = (sum(abs(recent_dist[c] - previous_dist[c]) for c in categories) / 2
                          if previous_covered and recent_total and previous_total else None)
        independent_tv_direct = _product_mix_tv(rows, previous_rows) if previous_covered else None
        daily = Counter(e.event_time.date().isoformat() for e in rows)
        period = {
            "start_inclusive": start.isoformat(), "end_exclusive": end.isoformat(),
            "duration_days": window_days, "previous_start_inclusive": previous_start.isoformat(),
            "previous_end_exclusive": previous_end.isoformat(),
            "previous_duration_days": window_days,
            "previous_window_covered": previous_covered,
            "non_overlapping": previous_end <= start,
        }
        windows.append({
            "window_days": window_days, "target_amount": target.amount,
            "n_observations": int(len(amounts)), "historical_amounts_sorted": sorted(map(float, amounts)),
            "median": median, "mad": mad, "q1": q1, "q3": q3, "iqr": iqr,
            "scale_selected_independent": scale, "robust_z_independent": independent_z,
            "robust_z_from_engine": profile.amount.robust_z,
            "independent_matches_engine": bool((independent_z is None and profile.amount.robust_z is None)
                or np.isclose(independent_z, profile.amount.robust_z, rtol=1e-12, atol=1e-12)),
            "daily_event_counts_calendar_days_with_events": dict(sorted(daily.items())),
            "n_active_calendar_days": len(daily), "historical_product_counts_recent": dict(recent_counts),
            "historical_product_distribution_recent": recent_dist,
            "historical_product_counts_previous": dict(previous_counts),
            "historical_product_distribution_previous": previous_dist,
            "product_mix_tv_independent": independent_tv,
            "product_mix_tv_engine": profile.product_mix_total_variation,
            "product_mix_tv_helper": independent_tv_direct,
            "product_mix_matches_engine": bool(
                (independent_tv is None and profile.product_mix_total_variation is None)
                or np.isclose(independent_tv, profile.product_mix_total_variation, rtol=1e-12, atol=1e-12)),
            "periods": period,
            "frequency_recent_events_per_day": profile.recent_frequency_per_day,
            "frequency_previous_events_per_day": profile.prior_frequency_per_day,
            "frequency_change_ratio": profile.frequency_change_ratio,
        })
    return {"phase": "F12-C", "reconstruction": "original F12-B generator v1.0, preserved as legacy_v1",
            "seed": seed, "generator_version": manifest.generator_version,
            "coverage_days": raw_manifest["coverage_days"], "target_pattern": "normal",
            "target_amount": target.amount, "target_time": target.event_time.isoformat(),
            "entity_history_event_count": len(history), "windows": windows,
            "all_independent_checks_match": all(w["independent_matches_engine"] and w["product_mix_matches_engine"]
                                                for w in windows)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261205)
    parser.add_argument("--days", type=int, default=200)
    parser.add_argument("--output", type=Path, default=ROOT / "informes" / "fraud_dna_f12c_root_cause.json")
    args = parser.parse_args()
    result = analyze(args.seed, args.days)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"all_independent_checks_match": result["all_independent_checks_match"],
                      "windows": len(result["windows"]), "target_amount": result["target_amount"]}))


if __name__ == "__main__":
    main()
