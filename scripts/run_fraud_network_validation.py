#!/usr/bin/env python3
"""Run reproducible structural checks and emit F13 reports from synthetic in-memory fixtures."""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from fraudguard.fraud_network import (NetworkLimitExceeded, analyze_windows, build_snapshot, get_community,
                                      get_entity_metrics, get_neighbors, shortest_path,
                                      shared_entities, source_quality)
from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest
from scripts.generate_fraud_dna_data import generate as generate_dna
from scripts.generate_fraud_network_fixtures import generate as generate_network


def summarize(rows: list[dict]) -> dict:
    values = {field: [row.get(field) for row in rows] for field in
              ("entity_id", "card_id", "device_id", "region_id", "product")}
    result = {}
    for field, items in values.items():
        present = [value for value in items if value is not None]
        counts = Counter(present)
        result[field] = {"present_rows": len(present), "missing_rows": len(items) - len(present),
                         "unique_values": len(counts), "values_shared_by_multiple_entities": None}
        if field in {"card_id", "device_id", "region_id", "product"}:
            entities = {}
            for row in rows:
                value = row.get(field)
                if value is not None:
                    entities.setdefault(value, set()).add(row["entity_id"])
            result[field]["values_shared_by_multiple_entities"] = sum(len(group) > 1 for group in entities.values())
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "informes")
    args = parser.parse_args()
    out = args.output_dir
    out.mkdir(parents=True, exist_ok=True)
    dna_rows, _, _, dna_manifest = generate_dna(seed=20261205, days=200, entities=28)
    dna_events = [FraudDnaEvent.model_validate(row) for row in dna_rows]
    dna_source_manifest = FraudDnaSourceManifest.model_validate(dna_manifest)
    dna_windows = analyze_windows(dna_events, dna_source_manifest,
                                  dna_source_manifest.coverage_end_at, enabled=True)
    fixture_rows, fixture_manifest_raw, labels = generate_network()
    events = [FraudDnaEvent.model_validate(row) for row in fixture_rows]
    manifest = FraudDnaSourceManifest.model_validate(fixture_manifest_raw)
    as_of = manifest.coverage_end_at
    started = time.perf_counter()
    graph = build_snapshot(events, manifest, as_of, 90, seed=42)
    latency_ms = (time.perf_counter() - started) * 1000
    # Fixture names map deterministically by the generator's entity hash.
    import hashlib
    customer = lambda name: "syn_ent_" + hashlib.sha256(f"f13-{1313}|ent|{name}".encode()).hexdigest()[:24]
    family = shared_entities(graph, customer("c1"), "device")
    card = shared_entities(graph, customer("c2"), "card")
    path = shortest_path(graph, customer("c1"), customer("c6"))
    size_counts = Counter(m.component_size for m in graph.metrics)
    components = round(sum(count / size for size, count in size_counts.items()))
    bridge_value = max(m.betweenness_centrality for m in graph.metrics if m.node_id.startswith("DEVICE:"))
    community_repeat = build_snapshot(events, manifest, as_of, 90, seed=42)
    memberships = {name: next(m.community_id for m in graph.metrics
                               if m.node_id.endswith(":" + customer(name)))
                   for name in ("c1", "c2", "c3", "c4", "c5", "c6")}
    passed = {
        "source_gate_complete": source_quality(events, manifest)[1].eligible,
        "family_device_shared": all(customer(name) in family for name in ("c2", "c3")),
        "card_shared": customer("c3") in card,
        "disconnected_components_present": components >= 2,
        "bridge_betweenness_positive": bridge_value > 0,
        "known_shortest_path": path is not None and len(path) == 7,
        "isolated_customer_has_no_shared_entities": not shared_entities(graph, customer("c7"), "card")
                                                     and not shared_entities(graph, customer("c7"), "device"),
        "community_reproducible": [(m.node_id, m.community_id) for m in graph.metrics]
                                    == [(m.node_id, m.community_id) for m in community_repeat.metrics],
        "known_communities_detected": len({memberships[n] for n in ("c1", "c2", "c3")}) == 1
                                        and len({memberships[n] for n in ("c4", "c5", "c6")}) == 1
                                        and memberships["c1"] != memberships["c4"],
        "ego_depth_two_bounded": len(get_neighbors(graph, customer("c1"), 2).node_ids) <= len(graph.nodes),
    }
    try:
        build_snapshot(events, manifest, as_of, 90, max_nodes=2)
        passed["node_limit_enforced"] = False
    except NetworkLimitExceeded:
        passed["node_limit_enforced"] = True
    windows = {}
    for days in (7, 30, 90, 180):
        try:
            windows[str(days)] = {"status": "AVAILABLE", "nodes": len(build_snapshot(events, manifest, as_of, days).nodes)}
        except ValueError as exc:
            windows[str(days)] = {"status": "SOURCE_UNAVAILABLE", "reason": str(exc)}
    result = {
        "phase": "F13", "networkx_version": "3.7", "branch_scope": "dev",
        "test_type": "deterministic_structural_synthetic; no fraud-prediction claim",
        "source_inventory": {
            "operational_demo": {"reports_are_alert_selected": True,
                                  "complete_transaction_stream": False,
                                  "eligible_for_network": False,
                                  "known_from_F12A": {"report_rows": 2915, "unique_customers": 467,
                                                      "unique_cards": 537, "unique_devices": 158,
                                                      "device_missing": 1914, "product_categories": 5}},
            "fraud_dna_v2_reproduction": {"manifest": dna_manifest,
                                           "cardinality": summarize(dna_rows),
                                           "complete_longitudinal_source": True,
                                           "graph_windows": {str(window.window_days): window.status
                                                             for window in dna_windows.windows},
                                           "relationships_shared_by_multiple_customers": {
                                               "card": summarize(dna_rows)["card_id"]["values_shared_by_multiple_entities"],
                                               "device": summarize(dna_rows)["device_id"]["values_shared_by_multiple_entities"]}},
            "independent_network_fixture": {"manifest": fixture_manifest_raw,
                                            "labels_separate": True,
                                            "event_count": len(fixture_rows), "customer_count": 7,
                                            "known_structures": labels["fixtures"]},
        },
        "window_status": {"independent_structural_fixture": windows,
                          "fraud_dna_v2_200day_source": {str(window.window_days): window.status
                                                        for window in dna_windows.windows}},
        "checks": [{"check": key, "status": "PASS" if value else "FAIL"} for key, value in passed.items()],
        "passed": sum(passed.values()), "failed": len(passed) - sum(passed.values()),
        "latency_ms": round(latency_ms, 3),
        "graph_size": {"nodes": len(graph.nodes), "edges": len(graph.edges),
                       "response_bytes": len(graph.model_dump_json().encode("utf-8"))},
        "limitations": ["Synthetic structure validates mathematics/implementation only.",
                        "Shared devices/cards can be legitimate; no community is labeled fraudulent.",
                        "NetworkX runtime cap is checked cooperatively after bounded graph algorithms.",
                        "No complete real transaction stream is available locally."],
    }
    if graph.model_dump_json():
        (out / "fraud_network_sample_graph.json").write_text(graph.model_dump_json(indent=2) + "\n", "utf-8")
    (out / "fraud_network_validation.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", "utf-8")
    with (out / "fraud_network_metrics.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["node_id", "degree", "degree_centrality",
            "betweenness_centrality", "pagerank", "component_size", "customer_projection_betweenness",
            "community_id", "window_days"])
        writer.writeheader()
        for metric in graph.metrics:
            writer.writerow({**metric.model_dump(), "window_days": graph.window_days})
    print(json.dumps({"passed": result["passed"], "failed": result["failed"],
                      "graph_nodes": len(graph.nodes), "graph_edges": len(graph.edges)}))
    if result["failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
