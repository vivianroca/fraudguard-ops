#!/usr/bin/env python3
"""Reproducible offline timing of the full-snapshot deterministic Resolution policy simulation."""
from __future__ import annotations

import json
import statistics
import time

from sqlalchemy import create_engine, insert
from sqlalchemy.pool import StaticPool

from fraudguard import config
from fraudguard.audit import casos, ejecuciones, meta
from fraudguard.resolution_evidence import build_resolution_snapshot
from fraudguard.resolution_policy import simulate_resolution_policy


def _seed(engine, n: int, run_id: str) -> None:
    with engine.begin() as conn:
        conn.execute(insert(ejecuciones).values(run_id=run_id, archivo="synthetic-j2-fix.csv",
            inicio="2026-12-06T12:00:00+00:00", estado="completado", n_casos=n))
        rows = []
        for i in range(n):
            rules = ["R05"] if i % 5 == 0 else []
            rows.append({"run_id": run_id, "cliente_id": f"synthetic-fix-client-{i:04d}",
                "id_alerta": f"synthetic-fix-alert-{i:04d}",
                "categoria": (config.CAT_FRAUDE, config.CAT_SEGUIMIENTO, config.CAT_FP)[i % 3],
                "prioridad": ("Alta", "Media", "Baja")[i % 3],
                "score_modelo": round((i % 20) / 100, 3),
                "score_reglas": round((i % 17) / 100, 3), "escalado_humano": i % 2 == 0,
                "n_tx": i % 8, "monto_total": float(i * 7),
                "reglas_activadas": json.dumps(rules),
                "hallazgos": json.dumps([{"regla_id": rule, "nombre": f"Synthetic {rule}",
                    "dura": False, "peso": 0.1, "evidencia": "fixture only"} for rule in rules])})
        conn.execute(insert(casos), rows)


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, int(0.95 * len(ordered) + 0.999999) - 1)]


def main(repetitions: int = 20) -> dict:
    config.RESOLUTION_MAX_CASES_PER_RUN = 200
    out = {"repetitions": repetitions, "clock": "time.perf_counter_ns",
        "includes": ["complete DB snapshot build", "deterministic statistics", "three profile simulations"],
        "llm_simulation": {"included": False, "latency_ms": None}, "populations": []}
    for n in (27, 90, 200):
        run_id = f"{n:012x}"
        engine = create_engine("sqlite://", future=True, connect_args={"check_same_thread": False},
                               poolclass=StaticPool)
        meta.create_all(engine)
        _seed(engine, n, run_id)
        samples = []
        last = None
        for _ in range(repetitions):
            started = time.perf_counter_ns()
            snapshot = build_resolution_snapshot(engine, run_id)
            last = simulate_resolution_policy(snapshot, actor_ref="synthetic-benchmark")
            samples.append((time.perf_counter_ns() - started) / 1_000_000)
        assert last is not None and last["case_count"] == n
        out["populations"].append({"cases": n, "observations": len(samples),
            "median_ms": round(statistics.median(samples), 3), "p95_ms_nearest_rank": round(_p95(samples), 3),
            "coverage_count": last["case_count"], "profiles": {name: profile["counts"]
                for name, profile in last["profiles"].items()}, "llm_requests": 0})
        engine.dispose()
    return out


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True, separators=(",", ":")))
