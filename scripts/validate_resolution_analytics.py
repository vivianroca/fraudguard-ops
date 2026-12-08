#!/usr/bin/env python3
"""Offline isolated validation of F16-J3 Resolution APIs/services on existing unified cuts."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import tempfile
from pathlib import Path

from sqlalchemy import select

from fraudguard import config
from fraudguard.audit import AuditLog, casos
from fraudguard.resolution_agent import ResolutionAgent
from fraudguard.resolution_evidence import build_resolution_snapshot
from fraudguard.resolution_analytics import (blockers, candidates, compare_groups, distribution,
    generative_impact, performance, policy_comparison, summary)
from fraudguard.resolution_store import make_engine
from validate_unified_synthetic_dataset import run_integrated


def fingerprint(engine, run_id: str) -> str:
    with engine.connect() as conn:
        rows = conn.execute(select(casos).where(casos.c.run_id == run_id).order_by(casos.c.id)).mappings().all()
    payload = [{key: row[key] for key in ("cliente_id", "categoria", "prioridad", "score_modelo",
        "score_reglas", "escalado_humano", "reglas_activadas")} for row in rows]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()


def sanitize_cut(report: dict) -> dict:
    """Keep reproducible aggregate evidence, dropping run IDs and case-level rows."""
    summary_value = report["summary"]
    blockers_value = report["blockers"]
    distribution_value = report["distribution"]
    perf = report["performance"]
    metrics = perf.get("performance_metrics", {})
    policies = report["policy_comparison"]
    return {
        "population": report["operational_case_count"],
        "run_status": summary_value["status"],
        "processed": summary_value["processed_cases"],
        "deterministic_coverage": summary_value["deterministic_coverage"],
        "generative_coverage": summary_value["generative_coverage"],
        "recommendation_counts": summary_value["actions"],
        "all_case_coverage": report["all_case_coverage"],
        "operational_invariance": report["operational_invariance"],
        "shadow_mode": report["shadow_mode"],
        "source_fingerprint_matches_integrated_snapshot": report["source_fingerprint_matches_integrated_snapshot"],
        "pre_agent_snapshot_fingerprint_matches_run": report["pre_agent_snapshot_fingerprint_matches_run"],
        "policy_comparison": {
            "status": "AVAILABLE" if policies.get("case_count") == report["operational_case_count"] else "UNAVAILABLE",
            "snapshot_matches": True if policies.get("case_count") == report["operational_case_count"] else None,
            "profiles": policies.get("profiles", {}),
        },
        "blockers": {
            "proposal_rejections": blockers_value["proposal_rejection_frequencies"],
            "information_limitations": blockers_value["information_limitation_frequencies"],
            "residual_risks": blockers_value["residual_risk_frequencies"],
            "rule_evidence_frequency": blockers_value["rule_evidence_frequency"],
        },
        "distribution": {
            key: value for key, value in distribution_value.items() if key != "resolution_run_id"
        },
        "generative_impact": {
            key: value for key, value in report["generative_impact"].items()
            if key != "resolution_run_id"
        },
        "performance": {
            "elapsed_ms": metrics.get("elapsed_ms"),
            "evidence_build_ms": metrics.get("evidence_build_ms"),
            "http_requests": metrics.get("http_requests"),
            "tool_calls": metrics.get("tool_calls"),
            "input_tokens": None,
            "output_tokens": None,
            "cost_usd": None,
            "missing_llm_telemetry_is_null": perf.get("missing_metrics_remain_null"),
        },
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path, default=Path("data/synthetic/unified_fraud_v1_2"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    config.RESOLUTION_ENABLED = True
    config.RESOLUTION_SHADOW_MODE = True
    config.RESOLUTION_LLM_ENABLED = False
    output = {"status": "PASS", "dataset": "unified_fraud_v1_2", "external_llm_calls": 0,
        "shadow_mode": True, "cuts": {}, "limitations": [
            "Policy simulation rebuilds a read-only snapshot and requires matching source fingerprint.",
            "Generative coverage is zero by design; this validation exercises deterministic analytics."]}
    with tempfile.TemporaryDirectory(prefix="fraudguard-f16j3-") as temporary:
        base = Path(temporary) / "isolated.sqlite"
        integration = run_integrated(args.dataset, database=base)
        if integration.get("status") != "PASS":
            output["status"] = "PARTIAL"
        run_by_size = {int(row["cases"]): row["run_id"] for row in integration.get("run_completion", [])}
        for size in (27, 95, 200):
            db_path = base.with_name(f"{base.stem}-{size}{base.suffix}")
            db_url = f"sqlite:///{db_path}"
            audit = AuditLog(db_path)
            engine = audit.engine
            run_id = run_by_size[size]
            before = fingerprint(engine, run_id)
            pre_agent_snapshot_fingerprint = build_resolution_snapshot(engine, run_id).source_fingerprint
            result = asyncio.run(ResolutionAgent(engine=engine, audit=audit).execute(
                operational_run_id=run_id, owner_ref="j3-offline-analyst", policy_profile="BALANCED"))
            resolution_run_id = result["run"].resolution_run_id
            rows, total = __import__("fraudguard.resolution_store", fromlist=["list_recommendations"]).list_recommendations(
                engine, resolution_run_id, action=None, limit=10000, offset=0)
            source_fingerprint = result["run"].source_fingerprint
            integrated_fingerprint = integration["cuts"][str(size)]["source_fingerprint"]
            try:
                policies = policy_comparison(engine, result["run"])
                policy_result = {"status": "AVAILABLE", "case_count": policies["case_count"],
                    "profiles": {name: {"counts": item["counts"],
                        "decision_reason_counts": item["decision_reason_counts"],
                        "closure_blocker_counts": item["closure_blocker_counts"],
                        "changed_cases_count": item["changed_cases_count"],
                        "human_confirmation_still_required": item["human_confirmation_still_required"]}
                        for name, item in policies["profiles"].items()},
                    "simulation_snapshot_matches_run": True}
            except ValueError as exc:
                post_agent_snapshot_fingerprint = build_resolution_snapshot(engine, run_id).source_fingerprint
                policy_result = {"status": "UNAVAILABLE", "reason": "snapshot_fingerprint_mismatch",
                    "source_fingerprint_matches_operational_integration": source_fingerprint == integrated_fingerprint,
                    "snapshot_rebuild_matches_resolution_run": post_agent_snapshot_fingerprint == source_fingerprint,
                    "pre_agent_snapshot_matches_resolution_run": pre_agent_snapshot_fingerprint == source_fingerprint,
                    "pre_agent_snapshot_matches_integrated_snapshot": pre_agent_snapshot_fingerprint == integrated_fingerprint}
                output["status"] = "PARTIAL"
            actions = sorted({row.action for row in rows})
            groups = [row.case_ref for row in rows if row.action == actions[0]][:20]
            if not groups: groups = [rows[0].case_ref]
            report = {"operational_case_count": size, "resolution_case_count": total,
                "summary": summary(engine, resolution_run_id),
                "candidate_page": candidates(engine, resolution_run_id, limit=20, offset=0),
                "blockers": blockers(engine, resolution_run_id),
                "distribution": distribution(engine, resolution_run_id),
                "group_comparison": compare_groups(engine, resolution_run_id, groups),
                "policy_comparison": policy_result,
                "generative_impact": generative_impact(engine, resolution_run_id),
                "performance": performance(engine, resolution_run_id),
                "persisted_recommendations": total,
                "all_case_coverage": total == size,
                "operational_invariance": before == fingerprint(engine, run_id),
                "source_fingerprint_matches_integrated_snapshot": source_fingerprint == integrated_fingerprint,
                "pre_agent_snapshot_fingerprint_matches_run": pre_agent_snapshot_fingerprint == source_fingerprint,
                "generative_calls": result["budget"].get("http_requests", 0),
                "shadow_mode": all(row.shadow_mode and row.human_review_still_required for row in rows)}
            if not report["all_case_coverage"] or not report["operational_invariance"] or not report["shadow_mode"]:
                output["status"] = "FAIL"
            output["cuts"][str(size)] = sanitize_cut(report)
            engine.dispose()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2, ensure_ascii=False, sort_keys=True) + "\n", "utf-8")
    print(json.dumps({"status": output["status"], "cuts": list(output["cuts"]),
                      "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__": main()
