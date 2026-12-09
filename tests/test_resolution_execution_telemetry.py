from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sqlalchemy import create_engine, insert, select

from fraudguard import resolution_analytics
from fraudguard.governance import governance_summary
from fraudguard.resolution_store import (create_schema, persist_execution_event,
    resolution_execution_events, resolution_runs)


def test_resolution_event_store_is_append_only_and_excludes_unapproved_payload_fields():
    engine = create_engine("sqlite://")
    try:
        create_schema(engine)
        event = {"event": "planner_failed", "timestamp": "2026-12-08T12:00:00+00:00",
            "resolution_run_id": "a" * 32, "operational_run_id": "b" * 12,
            "batch_id": "a" * 12 + "-b01", "stage": "planner", "iteration": 2,
            "case_count": 3, "error_type": "ValidationError",
            "original_exception_type": "ValidationError",
            "reason_code": "resolution_planner_tool_schema_invalid",
            "technical_reason": "resolution_planner_tool_schema_invalid",
            "finish_reason": "tool_calls", "parsing_status": "FAILED",
            "schema_validation_status": "FAILED", "contract_error_locations": [
                {"loc": ["tool_calls", 0, "arguments"], "type": "dict_type"}],
            "model": "provider/model", "provider": "openrouter",
            "limits": {"max_input_bytes": 131072, "max_output_tokens": 4000},
            "resources": {"http_requests": 1, "prompt_tokens": 10, "completion_tokens": 5},
            "prompt": "must not persist", "raw_response": "must not persist",
            "credential": "must not persist", "arguments": {"raw": "must not persist"}}
        assert persist_execution_event(engine, event) is True
        rows = engine.connect().execute(select(resolution_execution_events)).mappings().all()
        assert len(rows) == 1
        payload = json.loads(rows[0]["payload_json"])
        assert payload["original_exception_type"] == "ValidationError"
        assert payload["contract_error_locations"][0]["type"] == "dict_type"
        assert payload["limits"]["max_output_tokens"] == 4000
        assert not {"prompt", "raw_response", "credential", "arguments"} & payload.keys()
        assert persist_execution_event(engine, {**event, "event": "unapproved_event"}) is False
        assert engine.connect().execute(select(resolution_execution_events)).scalar_one_or_none() is not None
    finally:
        engine.dispose()


def test_mcp_request_event_persists_only_bounded_selected_evidence_scope():
    engine = create_engine("sqlite://")
    try:
        create_schema(engine)
        event = {"event": "mcp_tool_requested", "timestamp": "2026-12-08T12:00:00+00:00",
            "resolution_run_id": "a" * 32, "operational_run_id": "b" * 12,
            "tool": "get_selected_case_evidence", "tool_call_id": "call-01",
            "case_refs": ["CASE-0001", "CASE-0002", "not-authorized"],
            "arguments": {"case_refs": ["CASE-0001", "CASE-0002", "CASE-0999"],
                "source": "fraud_dna", "offset": 0, "limit": 4,
                "private_field": "must not persist"},
            "prompt": "must not persist"}
        assert persist_execution_event(engine, event)
        row = engine.connect().execute(select(resolution_execution_events)).mappings().one()
        payload = json.loads(row["payload_json"])
        assert payload["arguments"] == {"case_refs": ["CASE-0001", "CASE-0002"],
            "source": "fraud_dna", "offset": 0, "limit": 4}
        assert payload["case_refs"] == ["CASE-0001", "CASE-0002"]
        assert "prompt" not in payload
    finally:
        engine.dispose()


def test_planner_selection_event_persists_exact_eligibility_and_selection_aliases():
    engine = create_engine("sqlite://")
    try:
        create_schema(engine)
        aliases = [f"CASE-{index:04d}" for index in range(1, 201)]
        event = {"event": "planner_cases_selected", "resolution_run_id": "a" * 32,
            "operational_run_id": "b" * 12, "eligible_case_refs": aliases,
            "selected_case_refs": aliases[:30], "selection_criteria": {"private": "omitted"}}
        assert persist_execution_event(engine, event)
        row = engine.connect().execute(select(resolution_execution_events)).mappings().one()
        payload = json.loads(row["payload_json"])
        assert payload["eligible_case_refs"] == aliases
        assert payload["selected_case_refs"] == aliases[:30]
        assert "selection_criteria" not in payload
    finally:
        engine.dispose()


def test_resolution_performance_maps_legacy_and_current_metric_names(monkeypatch):
    run = SimpleNamespace(resolution_run_id="a" * 32, status="PARTIAL", trace_id="b" * 32,
        performance_metrics={"http_requests": 3, "tool_calls": 2, "prompt_tokens": 58022,
            "completion_tokens": 9536, "actual_cost_usd": 0.00341166, "elapsed_ms": 75385})
    monkeypatch.setattr(resolution_analytics, "_validated_run", lambda *_: run)
    result = resolution_analytics.performance(object(), "a" * 32)
    assert result["input_tokens"] == 58022
    assert result["output_tokens"] == 9536
    assert result["cost_usd"] == 0.00341166
    assert result["latency_ms"] == 75385


def test_governance_reports_resolution_separately_from_investigator_turns():
    engine = create_engine("sqlite://")
    from fraudguard.investigator_store import INVESTIGATOR_METADATA, investigations
    INVESTIGATOR_METADATA.create_all(engine)
    create_schema(engine)
    try:
        metrics = {"http_requests": 3, "logical_calls": 3, "tool_calls": 3,
            "prompt_tokens": 58022, "completion_tokens": 9536, "reasoning_tokens": 9162,
            "planner_cases_selected": 12, "planner_cases_completed": 0,
            "recommendation_origin_count_generative_enriched": 0,
            "recommendation_origin_count_generative_action_changed": 0,
            "recommendation_origin_count_generative_rejected": 0,
            "recommendation_origin_count_generative_unavailable": 12,
            "actual_cost_usd": 0.00341166, "cost_complete": 1,
            "elapsed_ms": 75385}
        with engine.begin() as conn:
            conn.execute(insert(investigations).values(
                investigation_id="c" * 32, analyst_ref="synthetic", case_scope_ref="scope",
                case_alias="CASE-0001", status="COMPLETED", result_status="ANSWERED",
                response_mode="llm", started_at="2026-12-08T12:00:00+00:00",
                finished_at="2026-12-08T12:00:01+00:00", latency_ms=100,
                llm_model="m", effective_model="m", provider="p", logical_calls=1,
                http_requests=1, tool_calls=1, input_tokens=10, output_tokens=8,
                reasoning_tokens=2, cost_usd=0.001, cost_reported_sum_usd=0.001,
                cost_complete=True))
            conn.execute(insert(resolution_runs).values(resolution_run_id="a" * 32,
                operational_run_id="b" * 12, owner_ref="synthetic", status="PARTIAL",
                started_at="2026-12-08T12:00:00+00:00", finished_at="2026-12-08T12:01:00+00:00",
                eligible_cases=27, processed_cases=27, recommendation_count=27, abstention_count=0,
                error_count=0, component_version="test", policy_version="test", config_version="test",
                trace_id="d" * 32, performance_metrics_json=json.dumps(metrics), shadow_mode=True,
                payload_json="{}"))
        assert persist_execution_event(engine, {"event": "planner_failed",
            "timestamp": "2026-12-08T12:00:30+00:00", "resolution_run_id": "a" * 32,
            "operational_run_id": "b" * 12, "batch_id": "a" * 12 + "-b01",
            "stage": "planner", "iteration": 2, "case_count": 12,
            "error_type": "ResolutionPlannerContractError",
            "original_exception_type": "ValidationError",
            "reason_code": "resolution_planner_tool_schema_invalid",
            "finish_reason": "tool_calls", "schema_validation_status": "FAILED",
            "trace_id": "d" * 32})
        result = governance_summary(engine, period="all", model="m", status="ANSWERED")
        resolution = result["resolution"]
        assert result["performance"]["investigations"] == 1
        assert resolution["run_count"] == 1 and resolution["run_status"] == {"PARTIAL": 1}
        assert resolution["selected_cases"] == 12 and resolution["completed_cases"] == 0
        assert resolution["ai_unavailable"] == 12
        assert resolution["http_requests"] == 3 and resolution["input_tokens"] == 58022
        assert resolution["confirmed_cost_usd"] == 0.00341166
        assert resolution["filters_applied"]["investigator_model"] is False
        assert resolution["recent_failures"][0]["original_exception_type"] == "ValidationError"
        assert resolution["recent_failures"][0]["case_count"] == 12
    finally:
        engine.dispose()


def test_resolution_governance_separates_confirmed_pending_unknown_and_protected_budget():
    from sqlalchemy import Column, Integer, MetaData, String, Table, Text, insert
    from fraudguard.governance import _resolution_governance
    engine = create_engine("sqlite://")
    meta = MetaData()
    runs = Table("resolution_runs", meta, Column("status", String), Column("started_at", String),
        Column("eligible_cases", Integer), Column("processed_cases", Integer),
        Column("recommendation_count", Integer), Column("performance_metrics_json", Text),
        Column("config_version", String))
    meta.create_all(engine)
    metrics = {"confirmed_cost_usd": 0.00099624, "pending_reservations_usd": 0.0,
        "unknown_cost_exposure_usd": 0.001, "protected_synthesis_reserve_usd": 0.0220608,
        "available_budget_usd": 0.02594296, "cost_complete": 0}
    with engine.begin() as conn:
        conn.execute(insert(runs).values(status="PARTIAL", started_at="2026-12-08T12:00:00+00:00",
            eligible_cases=3, processed_cases=2, recommendation_count=2,
            performance_metrics_json=json.dumps(metrics), config_version="legacy"))
        result = _resolution_governance(conn, {"resolution_runs": runs}, None)
    accounting = result["budget_accounting"]
    assert accounting["confirmed_cost_usd"] == pytest.approx(0.00099624)
    assert accounting["pending_reservations_usd"] == 0
    assert accounting["unknown_cost_exposure_usd"] == pytest.approx(0.001)
    assert accounting["protected_synthesis_reserve_usd"] == pytest.approx(0.0220608)
    assert accounting["available_budget_usd"] == pytest.approx(0.02594296)
    engine.dispose()
