#!/usr/bin/env python3
"""Manually start one Fraud Resolution Shadow Mode run; never schedules or changes cases."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re

from fraudguard import config
from fraudguard.audit import AuditLog
from fraudguard.resolution_agent import ResolutionAgent
from fraudguard.resolution_store import make_engine, schema_available


def main() -> None:
    parser = argparse.ArgumentParser(description="Start a manually approved shadow-only Resolution run")
    parser.add_argument("operational_run_id", help="Completed operational run ID")
    parser.add_argument("--resolution-run-id", help="Optional 32-character ID for resumption")
    parser.add_argument("--operator-ref", required=True,
                        help="Authenticated operator reference supplied by the invoking control plane")
    parser.add_argument("--confirm-shadow-run", action="store_true",
                        help="Required explicit confirmation; no operational writes are possible")
    args = parser.parse_args()
    if not args.confirm_shadow_run:
        parser.error("--confirm-shadow-run is required")
    if not config.RESOLUTION_ENABLED or config.RESOLUTION_SHADOW_MODE is not True:
        parser.error("Resolution must be enabled and Shadow Mode must remain mandatory")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", args.operator_ref):
        parser.error("operator reference format is invalid")
    if not re.fullmatch(r"[a-f0-9]{12,32}", args.operational_run_id):
        parser.error("operational run ID format is invalid")
    if args.resolution_run_id and not re.fullmatch(r"[a-f0-9]{32}", args.resolution_run_id):
        parser.error("resolution run ID format is invalid")
    engine = make_engine(config.DB_URL)
    if not schema_available(engine):
        parser.error("Resolution schema is not present; apply the approved additive migration separately")
    audit = AuditLog(config.DB_URL)
    result = asyncio.run(ResolutionAgent(engine=engine, audit=audit).execute(
        operational_run_id=args.operational_run_id, owner_ref=args.operator_ref,
        resolution_run_id=args.resolution_run_id))
    print(json.dumps({"resolution_run_id": result["run"].resolution_run_id,
        "status": result["run"].status, "eligible_cases": result["run"].eligible_cases,
        "recommendations": result["run"].recommendation_count,
        "abstentions": result["run"].abstention_count,
        "errors": result["run"].error_count, "shadow_mode": result["run"].shadow_mode,
        "planner_status": result.get("planner_status"), "budget": result.get("budget")},
        ensure_ascii=False, separators=(",", ":")))


if __name__ == "__main__":
    main()
