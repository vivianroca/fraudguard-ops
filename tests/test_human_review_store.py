from __future__ import annotations

import json

import pytest
from sqlalchemy import create_engine, func, insert, select

from fraudguard.human_review_store import (ReviewConflict, create_schema, human_review_requests,
    record_batch, resolution_human_reviews, review_statuses, review_summary, list_reviews)


def run():
    return {"resolution_run_id": "a" * 32, "operational_run_id": "b" * 12,
            "policy_version": "policy-v1", "config_version": "config-v1", "shadow_mode": True,
            "status": "COMPLETED"}


def recommendation(case_ref, action="CONTINUE_INVESTIGATION"):
    return {"recommendation_id": ("c" if case_ref.endswith("1") else "d") * 32,
            "case_ref": case_ref, "action": action,
            "rationale": {"evidence_refs": ["RES-EV-CASE-0001-RULE-01"]},
            "deterministic_rationale": None, "facts": [], "inferences": [],
            "favorable_evidence": [{"evidence_ref": "RES-EV-CASE-0001-RULE-01"}],
            "contradictory_evidence": []}


def item(case_ref, decision="ACCEPT", modified_action=None, reason=None):
    return {"case_ref": case_ref, "decision": decision,
            "modified_action": modified_action, "reason": reason}


@pytest.fixture
def engine():
    value = create_engine("sqlite://", future=True)
    create_schema(value)
    yield value
    value.dispose()


def test_batch_is_atomic_append_only_and_idempotent(engine):
    recs = [recommendation("CASE-0001"), recommendation("CASE-0002")]
    items = [item("CASE-0001"), item("CASE-0002", "REJECT", reason="Evidence not sufficient")]
    first = record_batch(engine, request_id="1" * 8 + "-" + "1" * 4 + "-" + "1" * 4 + "-" + "1" * 4 + "-" + "1" * 12,
                         actor="analyst-a", run=run(), recommendations=recs, items=items)
    assert len(first) == 2
    replay = record_batch(engine, request_id=first[0]["request_id"], actor="analyst-a",
                          run=run(), recommendations=recs, items=items)
    assert [row["review_id"] for row in replay] == [row["review_id"] for row in first]
    statuses = review_statuses(engine, run()["resolution_run_id"])
    assert statuses["CASE-0001"]["review_status"] == "ACCEPTED"
    assert statuses["CASE-0002"]["review_status"] == "REJECTED"
    aggregate = review_summary(engine, run()["resolution_run_id"], total_recommendations=3)
    assert aggregate == {"resolution_run_id": run()["resolution_run_id"],
        "total_recommendations": 3, "reviewed": 2, "pending": 1,
        "accepted": 1, "modified": 0, "rejected": 1, "coverage_percent": 66.7}
    history = list_reviews(engine, run()["resolution_run_id"])
    assert history["total"] == 2 and history["items"][0]["human_review_status"] in {"ACCEPTED", "REJECTED"}
    with pytest.raises(ReviewConflict, match="already_reviewed"):
        record_batch(engine, request_id="2" * 8 + "-" + "2" * 4 + "-" + "2" * 4 + "-" + "2" * 4 + "-" + "2" * 12,
                     actor="analyst-a", run=run(), recommendations=[recs[0]], items=[item("CASE-0001")])
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(resolution_human_reviews)).scalar_one() == 2
        assert conn.execute(select(func.count()).select_from(human_review_requests)).scalar_one() == 1


def test_invalid_batch_creates_no_partial_rows(engine):
    with pytest.raises(ValueError, match="modify_requires"):
        record_batch(engine, request_id="3" * 8 + "-" + "3" * 4 + "-" + "3" * 4 + "-" + "3" * 4 + "-" + "3" * 12,
                     actor="analyst-a", run=run(), recommendations=[recommendation("CASE-0001")],
                     items=[item("CASE-0001", "MODIFY", "CONTINUE_INVESTIGATION", "same action")])
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(resolution_human_reviews)).scalar_one() == 0
        assert conn.execute(select(func.count()).select_from(human_review_requests)).scalar_one() == 0


def test_comments_are_optional_and_valid_modified_action_is_still_required(engine):
    rec = [recommendation("CASE-0001")]
    rejected = record_batch(engine, request_id="4" * 8 + "-" + "4" * 4 + "-" + "4" * 4 + "-" + "4" * 4 + "-" + "4" * 12,
                            actor="analyst-a", run=run(), recommendations=rec,
                            items=[item("CASE-0001", "REJECT")])
    assert rejected[0]["reason"] is None
    rec2 = [recommendation("CASE-0002")]
    rows = record_batch(engine, request_id="5" * 8 + "-" + "5" * 4 + "-" + "5" * 4 + "-" + "5" * 4 + "-" + "5" * 12,
                        actor="analyst-a", run=run(), recommendations=rec2,
                        items=[item("CASE-0002", "MODIFY", "ABSTAIN", "Human feedback only")])
    assert rows[0]["modified_action"] == "ABSTAIN"
    assert rows[0]["original_action"] == "CONTINUE_INVESTIGATION"
    assert rows[0]["reason"] == "Human feedback only"
    assert json.loads(rows[0]["evidence_refs_json"]) == ["RES-EV-CASE-0001-RULE-01"]


@pytest.mark.parametrize("count", [1, 2, 10, 25, 50])
def test_synthetic_review_batches_persist_exact_scope_atomically(engine, count):
    import uuid

    scope = run() | {"resolution_run_id": uuid.uuid4().hex,
                     "operational_run_id": uuid.uuid4().hex[:12]}
    selected_refs = [f"CASE-{index:04d}" for index in range(1, count + 1)]
    recommendations = []
    for index, case_ref in enumerate(selected_refs, 1):
        rec = recommendation(case_ref)
        rec["recommendation_id"] = f"{index:032x}"
        recommendations.append(rec)

    rows = record_batch(engine, request_id=str(uuid.uuid4()), actor="synthetic-analyst",
                        run=scope, recommendations=recommendations,
                        items=[item(case_ref, "ACCEPT") for case_ref in selected_refs])

    history = list_reviews(engine, scope["resolution_run_id"], limit=50)
    assert len(rows) == history["total"] == count
    assert {row["case_ref"] for row in history["items"]} == set(selected_refs)
    assert {row["actor"] for row in history["items"]} == {"synthetic-analyst"}
    assert all(row["original_action"] == "CONTINUE_INVESTIGATION" for row in rows)


def test_idempotency_key_cannot_be_reused_for_other_payload_or_actor(engine):
    request_id = "6" * 8 + "-" + "6" * 4 + "-" + "6" * 4 + "-" + "6" * 4 + "-" + "6" * 12
    recs = [recommendation("CASE-0001")]
    record_batch(engine, request_id=request_id, actor="analyst-a", run=run(), recommendations=recs,
                 items=[item("CASE-0001")])
    with pytest.raises(ReviewConflict, match="idempotency_key_reused"):
        record_batch(engine, request_id=request_id, actor="analyst-b", run=run(), recommendations=recs,
                     items=[item("CASE-0001")])
