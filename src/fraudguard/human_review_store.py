"""Append-only human feedback on experimental Resolution recommendations.

This store is intentionally separate from operational analyst decisions and never writes to
``decisiones_analista`` or operational cases.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import (Column, ForeignKey, MetaData, String, Table, Text, UniqueConstraint,
                        func, insert, select)
from sqlalchemy.exc import IntegrityError

METADATA = MetaData()
human_review_requests = Table(
    "resolution_human_review_requests", METADATA,
    Column("request_id", String(36), primary_key=True),
    Column("resolution_run_id", String(32), nullable=False, index=True),
    Column("actor", String(80), nullable=False),
    Column("payload_sha256", String(64), nullable=False),
    Column("created_at", String(40), nullable=False),
)
resolution_human_reviews = Table(
    "resolution_human_reviews", METADATA,
    Column("review_id", String(32), primary_key=True),
    Column("request_id", String(36), ForeignKey("resolution_human_review_requests.request_id"),
           nullable=False, index=True),
    Column("resolution_run_id", String(32), nullable=False, index=True),
    Column("operational_run_id", String(32), nullable=False, index=True),
    Column("recommendation_id", String(32), nullable=False, index=True),
    Column("case_ref", String(9), nullable=False),
    Column("original_action", String(32), nullable=False),
    Column("decision", String(16), nullable=False),
    Column("modified_action", String(32)),
    Column("reason", String(500)),
    Column("actor", String(80), nullable=False),
    Column("policy_version", String(64), nullable=False),
    Column("config_version", String(64), nullable=False),
    Column("evidence_refs_json", Text, nullable=False),
    Column("created_at", String(40), nullable=False),
    UniqueConstraint("resolution_run_id", "recommendation_id",
                     name="uq_resolution_human_review_per_recommendation"),
)


class ReviewConflict(RuntimeError):
    """A review was already recorded or an idempotency key was reused."""


def create_schema(engine) -> None:
    """Add the isolated review ledger without altering operational tables."""
    METADATA.create_all(engine, checkfirst=True)


def schema_available(engine) -> bool:
    from sqlalchemy import inspect
    names = set(inspect(engine).get_table_names())
    return {"resolution_human_review_requests", "resolution_human_reviews"} <= names


def record_batch(engine, *, request_id: str, actor: str, run: dict,
                 recommendations: list[dict], items: list[dict]) -> list[dict]:
    try:
        return _record_batch(engine, request_id=request_id, actor=actor, run=run,
                             recommendations=recommendations, items=items)
    except IntegrityError as exc:
        # A concurrent request may win the unique recommendation/request constraint.
        # The failed transaction is rolled back by engine.begin before this response.
        raise ReviewConflict("recommendation_already_reviewed") from exc


def _record_batch(engine, *, request_id: str, actor: str, run: dict,
                  recommendations: list[dict], items: list[dict]) -> list[dict]:
    """Validate and append a complete batch in one transaction; identical retries are idempotent."""
    if not schema_available(engine):
        raise RuntimeError("human_review_schema_unavailable")
    if len(recommendations) != len(items) or not items:
        raise ValueError("review_batch_mismatch")
    rec_by_case = {rec["case_ref"]: rec for rec in recommendations}
    if len(rec_by_case) != len(recommendations):
        raise ValueError("duplicate_recommendation_case")
    if set(rec_by_case) != {item["case_ref"] for item in items}:
        raise ValueError("review_batch_scope_mismatch")
    normalized = []
    for item in items:
        rec = rec_by_case[item["case_ref"]]
        decision = item["decision"]
        modified = item.get("modified_action")
        reason = item.get("reason")
        if decision == "MODIFY" and (not modified or modified == rec["action"]):
            raise ValueError("modify_requires_different_action")
        if decision != "MODIFY" and modified is not None:
            raise ValueError("modified_action_only_for_modify")
        normalized.append({
            "recommendation_id": rec["recommendation_id"], "case_ref": rec["case_ref"],
            "original_action": rec["action"], "decision": decision,
            "modified_action": modified, "reason": reason,
            "evidence_refs": sorted({
                ref for key in ("rationale", "deterministic_rationale")
                for ref in ((rec.get(key) or {}).get("evidence_refs") or [])
            } | {ref for statement in rec.get("facts", []) + rec.get("inferences", [])
                 for ref in statement.get("evidence_refs", [])}
              | {evidence.get("evidence_ref") for evidence in
                 rec.get("favorable_evidence", []) + rec.get("contradictory_evidence", [])
                 if evidence.get("evidence_ref")})
        })
    digest = hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=False).encode()).hexdigest()
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    with engine.begin() as conn:
        previous = conn.execute(select(human_review_requests).where(
            human_review_requests.c.request_id == request_id)).mappings().first()
        if previous:
            if (previous["payload_sha256"] != digest or previous["actor"] != actor
                    or previous["resolution_run_id"] != run["resolution_run_id"]):
                raise ReviewConflict("idempotency_key_reused")
            rows = conn.execute(select(resolution_human_reviews).where(
                resolution_human_reviews.c.request_id == request_id).order_by(
                    resolution_human_reviews.c.case_ref)).mappings().all()
            return [dict(row) for row in rows]
        existing = conn.execute(select(resolution_human_reviews.c.recommendation_id).where(
            resolution_human_reviews.c.resolution_run_id == run["resolution_run_id"],
            resolution_human_reviews.c.recommendation_id.in_(
                [item["recommendation_id"] for item in normalized]))).all()
        if existing:
            raise ReviewConflict("recommendation_already_reviewed")
        conn.execute(insert(human_review_requests).values(
            request_id=request_id, resolution_run_id=run["resolution_run_id"], actor=actor,
            payload_sha256=digest, created_at=now))
        values = []
        for item in normalized:
            values.append({
                "review_id": __import__("uuid").uuid4().hex,
                "request_id": request_id,
                "resolution_run_id": run["resolution_run_id"],
                "operational_run_id": run["operational_run_id"],
                "recommendation_id": item["recommendation_id"], "case_ref": item["case_ref"],
                "original_action": item["original_action"], "decision": item["decision"],
                "modified_action": item["modified_action"], "reason": item["reason"],
                "actor": actor, "policy_version": run["policy_version"],
                "config_version": run["config_version"],
                "evidence_refs_json": json.dumps(item["evidence_refs"], separators=(",", ":")),
                "created_at": now,
            })
        conn.execute(insert(resolution_human_reviews), values)
        return [dict(row) for row in conn.execute(select(resolution_human_reviews).where(
            resolution_human_reviews.c.request_id == request_id).order_by(
                resolution_human_reviews.c.case_ref)).mappings().all()]


def list_reviews(engine, resolution_run_id: str, *, limit: int = 50, offset: int = 0) -> dict:
    if not schema_available(engine):
        raise RuntimeError("human_review_schema_unavailable")
    with engine.connect() as conn:
        total = conn.execute(select(func.count()).select_from(resolution_human_reviews).where(
            resolution_human_reviews.c.resolution_run_id == resolution_run_id)).scalar_one()
        rows = conn.execute(select(resolution_human_reviews).where(
            resolution_human_reviews.c.resolution_run_id == resolution_run_id).order_by(
                resolution_human_reviews.c.created_at.desc(), resolution_human_reviews.c.case_ref)
            .limit(limit).offset(offset)).mappings().all()
    items = []
    for row in rows:
        item = dict(row)
        item["evidence_refs"] = json.loads(item.pop("evidence_refs_json"))
        item["human_review_status"] = {"ACCEPT": "ACCEPTED", "MODIFY": "MODIFIED",
                                       "REJECT": "REJECTED"}[item["decision"]]
        items.append(item)
    return {"items": items, "limit": limit, "offset": offset, "total": total}


def review_statuses(engine, resolution_run_id: str) -> dict[str, dict]:
    """Return the immutable review record attached to each reviewed case in this run."""
    if not schema_available(engine):
        raise RuntimeError("human_review_schema_unavailable")
    with engine.connect() as conn:
        rows = conn.execute(select(resolution_human_reviews).where(
            resolution_human_reviews.c.resolution_run_id == resolution_run_id)).mappings().all()
    return {row["case_ref"]: {
        "review_id": row["review_id"], "request_id": row["request_id"],
        "resolution_run_id": row["resolution_run_id"], "operational_run_id": row["operational_run_id"],
        "recommendation_id": row["recommendation_id"], "case_ref": row["case_ref"],
        "original_action": row["original_action"], "evidence_refs": json.loads(row["evidence_refs_json"]),
        "decision": row["decision"],
        "review_status": {"ACCEPT": "ACCEPTED", "MODIFY": "MODIFIED", "REJECT": "REJECTED"}[row["decision"]],
        "modified_action": row["modified_action"], "reason": row["reason"],
        "actor": row["actor"], "created_at": row["created_at"],
    } for row in rows}


def review_summary(engine, resolution_run_id: str, *, total_recommendations: int) -> dict:
    """Aggregate human review exclusively from persisted ledger rows."""
    if not schema_available(engine):
        raise RuntimeError("human_review_schema_unavailable")
    with engine.connect() as conn:
        rows = conn.execute(select(resolution_human_reviews.c.decision, func.count()).where(
            resolution_human_reviews.c.resolution_run_id == resolution_run_id).group_by(
                resolution_human_reviews.c.decision)).all()
    counts = {decision: int(count) for decision, count in rows}
    reviewed = sum(counts.values())
    total = max(0, int(total_recommendations))
    return {
        "resolution_run_id": resolution_run_id,
        "total_recommendations": total,
        "reviewed": reviewed,
        "pending": max(0, total - reviewed),
        "accepted": counts.get("ACCEPT", 0),
        "modified": counts.get("MODIFY", 0),
        "rejected": counts.get("REJECT", 0),
        "coverage_percent": round(100 * reviewed / total, 1) if total else 0.0,
    }
