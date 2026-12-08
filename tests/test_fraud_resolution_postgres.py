"""Optional isolated PostgreSQL integration checks for the Resolution store.

Run with FRAUDGUARD_RESOLUTION_TEST_DATABASE_URL pointing at a disposable test database.
The normal suite skips this module's tests when no explicit URL is supplied.
"""
from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, insert, select
from sqlalchemy.exc import IntegrityError

from fraudguard.resolution_store import (ResolutionConflict, create_schema, persist_recommendation,
    persist_run, resolution_recommendations, resolution_runs, schema_available, get_run, update_run)
from fraudguard.resolution_policy import build_policy_snapshot, POLICY_VERSION
from fraudguard.schemas import ResolutionEvidence, ResolutionRecommendation, ResolutionRun

URL = os.getenv("FRAUDGUARD_RESOLUTION_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="isolated PostgreSQL URL not configured")
RUN_ID = "a" * 32
OP_RUN_ID = "b" * 12
TRACE_ID = "c" * 32
EVIDENCE_REF = "RES-EV-CASE0001-SUMMARY"


@pytest.fixture
def pg_engine():
    engine = create_engine(URL, pool_pre_ping=True, future=True)
    create_schema(engine)
    # This unique test run ID is generated per pytest invocation in CI/local isolated DB.
    with engine.begin() as conn:
        conn.execute(__import__("sqlalchemy").text(
            "DELETE FROM resolution_recommendations WHERE resolution_run_id=:rid"), {"rid": RUN_ID})
        conn.execute(__import__("sqlalchemy").text(
            "DELETE FROM resolution_runs WHERE resolution_run_id=:rid"), {"rid": RUN_ID})
    yield engine
    engine.dispose()


def _run():
    return ResolutionRun.model_validate({
        "resolution_run_id": RUN_ID, "operational_run_id": OP_RUN_ID, "owner_ref": "synthetic-analyst",
        "status": "RUNNING", "started_at": datetime.now(timezone.utc), "finished_at": None,
        "eligible_cases": 2, "processed_cases": 0, "recommendation_count": 0,
        "abstention_count": 0, "error_count": 0, "component_version": "resolution-j2-test",
        "policy_version": POLICY_VERSION, "policy_snapshot": build_policy_snapshot(
            actor_ref="synthetic-analyst", created_at=datetime.now(timezone.utc)),
        "config_version": "resolution-config-v1",
        "trace_id": TRACE_ID, "performance_metrics": {}, "shadow_mode": True,
    })


def _evidence(case_ref="CASE-0001"):
    return ResolutionEvidence.model_validate({
        "evidence_ref": EVIDENCE_REF, "source": "operational_case", "summary": "Synthetic case summary",
        "operational_run_id": OP_RUN_ID, "case_ref": case_ref, "observed_at": None, "window": None,
        "metrics": {"model_score": 0.5}, "limitations": [], "provenance": "isolated_test_fixture",
        "component_version": "resolution-j2-test",
    })


def _recommendation(recommendation_id="d" * 32, case_ref="CASE-0001"):
    return ResolutionRecommendation.model_validate({
        "recommendation_id": recommendation_id, "resolution_run_id": RUN_ID,
        "operational_run_id": OP_RUN_ID, "case_ref": case_ref,
        "operational_category": "Requiere Seguimiento Menor", "action": "CONTINUE_INVESTIGATION",
        "rationale": {"text": "A synthetic signal needs additional review.", "evidence_refs": [EVIDENCE_REF]},
        "facts": [{"text": "A synthetic signal is present.", "evidence_refs": [EVIDENCE_REF]}],
        "inferences": [], "favorable_evidence": [_evidence(case_ref).model_dump(mode="json")],
        "contradictory_evidence": [],
        "residual_risk_signals": [], "information_limitations": [],
        "available_sources": ["operational_case"], "unavailable_sources": [], "abstention_reason": None,
        "component_version": "resolution-j2-test", "policy_version": POLICY_VERSION,
        "created_at": datetime.now(timezone.utc), "trace_id": TRACE_ID, "shadow_mode": True,
    })


def test_postgres_schema_idempotency_persistence_fk_and_rollback(pg_engine):
    before = set(__import__("sqlalchemy").inspect(pg_engine).get_table_names())
    create_schema(pg_engine)
    create_schema(pg_engine)
    after = set(__import__("sqlalchemy").inspect(pg_engine).get_table_names())
    assert schema_available(pg_engine)
    assert {"resolution_runs", "resolution_recommendations"} <= after
    assert after == before

    run = _run()
    assert persist_run(pg_engine, run)
    assert not persist_run(pg_engine, run)
    loaded = get_run(pg_engine, RUN_ID)
    assert loaded is not None and loaded.policy_snapshot == run.policy_snapshot
    with pytest.raises(ResolutionConflict, match="policy snapshot is immutable"):
        update_run(pg_engine, run.model_copy(update={"policy_snapshot": build_policy_snapshot(
            actor_ref="synthetic-analyst", profile="STRICT", created_at=run.started_at)}))
    with pytest.raises(IntegrityError):
        with pg_engine.begin() as conn:
            conn.execute(insert(resolution_recommendations).values(
                recommendation_id="e" * 32, resolution_run_id="f" * 32,
                operational_run_id=OP_RUN_ID, case_ref="CASE-0001", action="ABSTAIN",
                created_at=datetime.now(timezone.utc).isoformat(), trace_id=TRACE_ID,
                shadow_mode=True, payload_json="{}"))
    assert pg_engine.connect().execute(select(resolution_runs.c.resolution_run_id).where(
        resolution_runs.c.resolution_run_id == "f" * 32)).first() is None

    evidence = {EVIDENCE_REF: _evidence()}
    rec = _recommendation()
    assert persist_recommendation(pg_engine, rec, evidence, {"CASE-0001", "CASE-0002"})
    assert not persist_recommendation(pg_engine, rec, evidence, {"CASE-0001", "CASE-0002"})
    with pytest.raises(ResolutionConflict):
        persist_recommendation(pg_engine, _recommendation("e" * 32), evidence,
                               {"CASE-0001", "CASE-0002"})
    assert pg_engine.connect().execute(select(resolution_recommendations.c.recommendation_id).where(
        resolution_recommendations.c.resolution_run_id == RUN_ID)).all().__len__() == 1


def test_postgres_concurrent_duplicate_case_is_serialized(pg_engine):
    persist_run(pg_engine, _run())
    evidence = {EVIDENCE_REF: _evidence()}
    barrier = threading.Barrier(2)

    def write(recommendation_id):
        barrier.wait(timeout=5)
        try:
            return persist_recommendation(pg_engine, _recommendation(recommendation_id), evidence,
                                          {"CASE-0001", "CASE-0002"})
        except ResolutionConflict:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        result = list(pool.map(write, ["d" * 32, "e" * 32]))
    assert sorted(result) == [False, True]
    assert pg_engine.connect().execute(select(resolution_recommendations.c.recommendation_id).where(
        resolution_recommendations.c.resolution_run_id == RUN_ID)).all().__len__() == 1


def test_postgres_global_resolution_advisory_lock_enforces_concurrency_one(pg_engine):
    from fraudguard.resolution_agent import _database_resolution_lock
    with _database_resolution_lock(pg_engine):
        with pytest.raises(RuntimeError, match="resolution_concurrency_limit"):
            with _database_resolution_lock(pg_engine):
                pytest.fail("a second worker acquired the global resolution lease")
