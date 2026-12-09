#!/usr/bin/env python3
"""Append corrected deterministic Resolution runs using each imported cut's declared as-of."""
from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime

from sqlalchemy import select

from fraudguard import config
from fraudguard.audit import AuditLog
from fraudguard.resolution_agent import ResolutionAgent
from fraudguard.resolution_store import get_run
from fraudguard.unified_dataset import unified_dataset_lineage


def main() -> None:
    if not config.RESOLUTION_ENABLED or config.RESOLUTION_SHADOW_MODE is not True:
        raise RuntimeError("demo_resolution_must_be_enabled_and_shadow_only")
    if config.OPENROUTER_API_KEY:
        # Provider credentials may be configured for Investigator in the demo; this process
        # still removes them before the deterministic Resolution executor is constructed.
        config.OPENROUTER_API_KEY = ""
    audit = AuditLog(config.DB_URL)
    with audit.engine.connect() as connection:
        lineages = connection.execute(select(unified_dataset_lineage).where(
            unified_dataset_lineage.c.source_id == "unified-fraud-20261207",
            unified_dataset_lineage.c.source_version == "unified-v1.2-600d").order_by(
                unified_dataset_lineage.c.case_count)).mappings().all()
    if len(lineages) != 3:
        raise RuntimeError("expected_three_unified_demo_lineage_records")
    results = []
    for row in lineages:
        resolution_id = uuid.uuid5(uuid.NAMESPACE_URL,
            f"fraudguard:{row['source_id']}:{row['source_version']}:{row['cut_hash']}:asof-v1").hex
        existing = get_run(audit.engine, resolution_id)
        if existing is not None and existing.status == "COMPLETED":
            results.append({"status": "SKIPPED_ALREADY_VALIDATED",
                "operational_run_id": row["operational_run_id"],
                "resolution_run_id": resolution_id, "case_count": row["case_count"],
                "as_of": row["as_of"]})
            continue
        result = asyncio.run(ResolutionAgent(engine=audit.engine, audit=audit).execute(
            operational_run_id=row["operational_run_id"],
            owner_ref="unified-dataset-bootstrap", resolution_run_id=resolution_id,
            policy_profile=config.RESOLUTION_POLICY_PROFILE, policy_overrides={},
            planner_case_refs=set(), as_of_override=datetime.fromisoformat(
                row["as_of"].replace("Z", "+00:00"))))
        results.append({"status": result["run"].status,
            "operational_run_id": row["operational_run_id"],
            "resolution_run_id": resolution_id, "case_count": row["case_count"],
            "recommendation_count": result["run"].recommendation_count,
            "shadow_mode": result["run"].shadow_mode, "as_of": row["as_of"],
            "source_fingerprint": result["run"].source_fingerprint})
    audit.engine.dispose()
    print(json.dumps({"status": "COMPLETED" if all(
        row["status"] in {"COMPLETED", "SKIPPED_ALREADY_VALIDATED"} for row in results)
        else "PARTIAL", "runs": results}, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
