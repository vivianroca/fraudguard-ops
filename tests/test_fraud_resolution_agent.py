from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import insert, select
from sqlalchemy.pool import StaticPool
from sqlalchemy import create_engine

from fraudguard import config
from fraudguard.audit import casos, decisiones_analista, ejecuciones, meta
from fraudguard.resolution_agent import (_safe_provider_error_code, ResolutionAgent, ResolutionBudget, ResolutionPlannerOutput,
    ResolutionProposal, ResolutionToolCall, _split_resolution_batches)
from fraudguard.resolution_evidence import build_resolution_snapshot
from fraudguard.resolution_policy import (POLICY_VERSION, assess_case, build_policy_snapshot,
    make_recommendation, simulate_resolution_policy)
from fraudguard.resolution_store import (ResolutionConflict, create_schema, get_run,
    list_recommendations, persist_recommendation, persist_run, reconcile_stale_running_run,
    update_run)
from fraudguard.schemas import ResolutionEvidence, ResolutionRun

UTC = timezone.utc


@pytest.fixture
def engine():
    value = create_engine("sqlite://", future=True, connect_args={"check_same_thread": False},
                          poolclass=StaticPool)
    meta.create_all(value)
    create_schema(value)
    yield value
    value.dispose()


def seed_run(engine, count: int, run_id: str = "a" * 12):
    with engine.begin() as conn:
        conn.execute(insert(ejecuciones).values(run_id=run_id, archivo="synthetic_resolution.csv",
            inicio="2026-12-06T12:00:00+00:00", estado="completado", n_casos=count))
        rows = []
        for index in range(count):
            category = (config.CAT_FRAUDE, config.CAT_SEGUIMIENTO, config.CAT_FP)[index % 3]
            rule_ids = ["R05", "R06"] if index % 7 == 0 else (["R05"] if index % 2 else [])
            rows.append({"run_id": run_id, "cliente_id": f"synthetic-customer-{index:04d}",
                "id_alerta": f"synthetic-alert-{index:04d}", "categoria": category,
                "prioridad": ("Alta", "Media", "Baja")[index % 3],
                "score_modelo": round((index % 100) / 100, 4),
                "score_reglas": round(((index + 17) % 100) / 100, 4),
                "escalado_humano": index % 2 == 0, "n_tx": index % 8,
                "monto_total": float(index * 3), "reglas_activadas": json.dumps(rule_ids),
                "hallazgos": json.dumps([{"regla_id": rule, "nombre": f"Synthetic {rule}",
                    "dura": False, "peso": 0.2, "evidencia": "synthetic only"} for rule in rule_ids])})
        conn.execute(insert(casos), rows)
        # Deliberately synthetic operational analyst evidence for invariance assertions.
        conn.execute(insert(decisiones_analista), [{"run_id": run_id,
            "id_alerta": f"synthetic-alert-{index:04d}", "decision_analista": "pending",
            "comentario": "synthetic audit fixture"} for index in range(min(count, 3))])
    return run_id


class SelectEvidencePlanner:
    """Deterministic LLM substitute; MCP still runs over the real stdio protocol."""
    def __init__(self):
        self.turns = 0
        self.mcp_result_seen = False

    async def plan(self, *, question, batch, evidence, tools, history, budget):
        self.turns += 1
        assert {item["name"] for item in tools} >= {"get_selected_case_evidence", "get_data_availability"}
        if self.turns == 1:
            from langchain_core.messages import AIMessage
            call = {"id": "call-resolution-1", "name": "get_selected_case_evidence",
                    "args": {"case_refs": [batch[0]["case_ref"]]}, "type": "tool_call"}
            return ResolutionPlannerOutput(tool_calls=[ResolutionToolCall(id="call-resolution-1",
                name="get_selected_case_evidence", arguments=call["args"])],
                assistant_message=AIMessage(content="", tool_calls=[call]))
        assert history and getattr(history[-1], "tool_call_id", None) == "call-resolution-1"
        self.mcp_result_seen = '"status":"AVAILABLE"' in history[-1].content.replace(" ", "")
        case_ref = batch[0]["case_ref"]
        refs = [item["evidence_ref"] for item in evidence[case_ref]
                if item.get("source") == "operational_rules" and item.get("metrics", {}).get("rule_id")]
        if not refs:
            refs = [item["evidence_ref"] for item in evidence[case_ref]]
        proposals = [ResolutionProposal(case_ref=case_ref, action="CONTINUE_INVESTIGATION",
            evidence_refs=refs[:1], reason_code="signals_need_review",
            rationale_codes=["rule_signal_requires_context"])]
        if len(batch) > 1:
            proposals.append(ResolutionProposal(case_ref=batch[1]["case_ref"],
                action="CONTINUE_INVESTIGATION", evidence_refs=refs[:1],
                reason_code="cross_case_reference_attempt"))
        return ResolutionPlannerOutput(proposals=proposals)


@pytest.mark.parametrize("population", [27, 90, 200])
def test_full_population_deterministic_resolution_is_shadow_and_invariant(engine, monkeypatch, population):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_MAX_CASES_PER_RUN", 200)
    run_id = seed_run(engine, population, f"{population:012x}")
    before = engine.connect().execute(select(casos).where(casos.c.run_id == run_id)).mappings().all()
    before_ops = [(row["categoria"], row["prioridad"], row["score_modelo"], row["score_reglas"],
                   row["escalado_humano"], row["reglas_activadas"]) for row in before]
    human_before = engine.connect().execute(select(decisiones_analista).where(
        decisiones_analista.c.run_id == run_id)).mappings().all()
    result = asyncio.run(ResolutionAgent(engine=engine).execute(
        operational_run_id=run_id, owner_ref="synthetic-analyst"))
    assert result["run"].status == "COMPLETED"
    assert result["run"].shadow_mode is True
    assert len(result["recommendations"]) == population
    assert result["budget"]["http_requests"] == 0
    assert result["budget"]["actual_cost_usd"] == 0.0
    assert all(item.operational_run_id == run_id for item in result["recommendations"])
    after = engine.connect().execute(select(casos).where(casos.c.run_id == run_id)).mappings().all()
    after_ops = [(row["categoria"], row["prioridad"], row["score_modelo"], row["score_reglas"],
                  row["escalado_humano"], row["reglas_activadas"]) for row in after]
    human_after = engine.connect().execute(select(decisiones_analista).where(
        decisiones_analista.c.run_id == run_id)).mappings().all()
    assert before_ops == after_ops
    assert [tuple(row.values()) for row in human_before] == [tuple(row.values()) for row in human_after]
    assert result["population_analysis"]["case_count"] == population


def test_selective_planner_uses_real_mcp_stdio_and_keeps_evidence_case_scoped(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    run_id = seed_run(engine, 2)
    planner = SelectEvidencePlanner()
    events = []
    result = asyncio.run(ResolutionAgent(engine=engine, planner=planner, event_sink=events.append).execute(
        operational_run_id=run_id, owner_ref="synthetic-analyst"))
    assert planner.turns == 2 and planner.mcp_result_seen
    assert result["budget"]["tool_calls"] == 1
    assert result["budget"]["http_requests"] == 0
    # The proposal is valid and aligned with BALANCED; it should not be counted as a violation.
    assert result["budget"]["guardrail_events"] == 0
    assert any(event.get("event") == "planner_response" and
               isinstance(event.get("latency_ms"), float) for event in events)
    assert result["run"].recommendation_count == 2, (result["run"].status,
        result["run"].error_count, result["persistence_errors"], result["run"].performance_metrics,
        [event for event in events if event["event"] == "recommendation_persistence_failed"])
    recommendation = next(item for item in result["recommendations"] if item.case_ref == "CASE-0001")
    # BALANCED does not equate inherited priority + HITL + noncritical rules to a critical rule.
    assert recommendation.action == "CONTINUE_INVESTIGATION"
    assert all(item.case_ref == "CASE-0001" for item in recommendation.favorable_evidence)


def test_empty_fraud_dna_evidence_is_scoped_and_terminal_stop_does_not_complete_case(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    run_id = seed_run(engine, 1)
    case_ref = build_resolution_snapshot(engine, run_id).case_refs[0]

    class DNAAvailabilityPlanner:
        def __init__(self): self.turns = 0
        async def plan(self, *, batch, **_kwargs):
            self.turns += 1
            if self.turns == 1:
                call = ResolutionToolCall(id="dna-evidence-1", name="get_selected_case_evidence",
                    arguments={"case_refs": [case_ref], "source": "fraud_dna"})
                return ResolutionPlannerOutput(tool_calls=[call])
            return ResolutionPlannerOutput()

    events = []
    result = asyncio.run(ResolutionAgent(engine=engine, planner=DNAAvailabilityPlanner(),
        event_sink=events.append).execute(operational_run_id=run_id,
            owner_ref="synthetic-analyst", planner_case_refs={case_ref}))
    request = next(item for item in events if item["event"] == "mcp_tool_requested")
    response = next(item for item in events if item["event"] == "mcp_tool_result")
    assert request["arguments"] == {"case_refs": [case_ref], "source": "fraud_dna"}
    assert response["tool_status"] == "EMPTY"
    # A valid no-tool terminal response is not itself proof that a selected case was investigated.
    assert result["run"].performance_metrics["planner_cases_completed"] == 0


def test_three_cases_count_completed_only_after_synthesis_validation(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_MAX_CASES_PER_RUN", 27)
    monkeypatch.setattr(config, "RESOLUTION_MAX_CASES_PER_LLM_BATCH", 3)
    run_id = seed_run(engine, 27, "d" * 12)
    snapshot = build_resolution_snapshot(engine, run_id)
    policy = build_policy_snapshot(actor_ref="synthetic-analyst")
    candidates = [row for row in snapshot.case_records if _needs_review_for_test(
        row, snapshot, policy)]
    assert len(candidates) >= 3
    selected = {row["case_ref"] for row in candidates[:3]}

    class ThreeCasePlanner:
        async def plan(self, **_kwargs):
            return ResolutionPlannerOutput()
        async def synthesize(self, *, batch, **_kwargs):
            proposals = [ResolutionProposal(case_ref=row["case_ref"],
                action="CONTINUE_INVESTIGATION", evidence_refs=[],
                reason_code="signals_need_review", rationale_codes=["rule_signal_requires_context"])
                for row in batch]
            return ResolutionPlannerOutput(proposals=proposals)

    events = []
    result = asyncio.run(ResolutionAgent(engine=engine, planner=ThreeCasePlanner(),
        event_sink=events.append).execute(
        operational_run_id=run_id, owner_ref="synthetic-analyst", planner_case_refs=selected))
    metrics = result["run"].performance_metrics
    assert metrics["planner_cases_selected"] == 3
    assert metrics["planner_cases_started"] == 3
    assert metrics["planner_cases_completed"] == 3
    validations = {item["case_ref"]: item["status"] for item in events
        if item["event"] == "proposal_validation" and item.get("case_ref") in selected}
    assert validations.keys() == selected
    assert set(validations.values()) == {"REJECTED"}


@pytest.mark.parametrize("population", [27, 95, 200])
def test_multi_batch_partition_preserves_exact_population(population):
    refs = [{"case_ref": f"CASE-{index+1:04d}"} for index in range(population)]
    batches = _split_resolution_batches(refs, 6)
    flattened = [item["case_ref"] for batch in batches for item in batch]
    assert [len(batch) for batch in batches] == [6] * (population // 6) + (
        [population % 6] if population % 6 else [])
    assert flattened == [item["case_ref"] for item in refs]
    assert len(set(flattened)) == population


def test_one_global_budget_protects_synthesis_for_each_started_batch():
    budget = ResolutionBudget.create()
    budget.max_logical = 6
    budget.max_iterations = 6
    for batch_index in range(3):
        budget.begin_batch()
        budget.reserve_invocation({"batch": batch_index, "stage": "planner"})
        budget.reserve_invocation({"batch": batch_index, "stage": "synthesis"}, final_synthesis=True)
    assert budget.logical_calls == 6
    assert budget.iterations == 6
    assert budget.final_synthesis_used is True
    with pytest.raises(RuntimeError, match="resolution_planning_budget_exhausted|resolution_final_synthesis_reserved"):
        budget.begin_batch()
        budget.reserve_invocation({"batch": 4, "stage": "planner"})


def test_selected_cases_process_in_separate_batches_and_persist_incrementally(engine, monkeypatch):
    from fraudguard import runtime_configuration
    from fraudguard.configuration_store import environment_defaults, validate_payload

    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_MAX_CASES_PER_RUN", 27)
    run_id = seed_run(engine, 27, "e" * 12)
    snapshot = build_resolution_snapshot(engine, run_id)
    policy = build_policy_snapshot(actor_ref="synthetic-analyst")
    eligible = [row for row in snapshot.case_records if _needs_review_for_test(row, snapshot, policy)]
    assert len(eligible) >= 3
    payload = environment_defaults()
    payload["resolution"].update({"generative_selection_mode": "LIMITED",
        "max_selected_cases": 2, "max_cases_per_batch": 1})
    payload = validate_payload(payload)

    class BatchPlanner:
        def __init__(self): self.sizes = []; self.persisted_before_plan = []
        async def plan(self, *, batch, budget, **_kwargs):
            self.sizes.append(len(batch))
            self.persisted_before_plan.append(len(list_recommendations(engine, active_id,
                action=None, limit=200, offset=0)[0]))
            budget.reserve_invocation({"synthetic": True})
            return ResolutionPlannerOutput()
        async def synthesize(self, *, batch, evidence, **_kwargs):
            return ResolutionPlannerOutput(proposals=[ResolutionProposal(
                case_ref=row["case_ref"], action="CONTINUE_INVESTIGATION",
                evidence_refs=[item.evidence_ref for item in snapshot.evidence_by_case[row["case_ref"]][:1]],
                reason_code="signals_need_review", rationale_codes=["rule_signal_requires_context"])
                for row in batch])

    active_id = "f" * 32
    from fraudguard.resolution_evidence import COMPONENT_VERSION
    persist_run(engine, ResolutionRun(
        resolution_run_id=active_id, operational_run_id=run_id, owner_ref="synthetic-analyst",
        status="CREATED", started_at=datetime.now(timezone.utc), eligible_cases=len(snapshot.case_records),
        processed_cases=0, recommendation_count=0, abstention_count=0, error_count=0,
        component_version=COMPONENT_VERSION, policy_version=policy.policy_version,
        config_version="a" * 32, trace_id="a" * 32,
        source_fingerprint=snapshot.source_fingerprint, policy_snapshot=policy,
        configuration_snapshot=payload, performance_metrics={}, shadow_mode=True))
    planner = BatchPlanner()
    with runtime_configuration.use(payload, "a" * 32):
        result = asyncio.run(ResolutionAgent(engine=engine, planner=planner).execute(
            operational_run_id=run_id, owner_ref="synthetic-analyst",
            resolution_run_id=active_id))
    metrics = result["run"].performance_metrics
    assert planner.sizes == [1, 1]
    assert planner.persisted_before_plan[0] == 0
    assert planner.persisted_before_plan[1] >= 1
    assert metrics["planner_cases_selected"] == 2
    assert metrics["planner_cases_completed"] == 2
    assert metrics["intentionally_unselected_cases"] == len(eligible)-2
    assert result["run"].status == "COMPLETED"
    stored_run = get_run(engine, active_id)
    assert stored_run is not None
    assert stored_run.status == "COMPLETED"
    assert stored_run.processed_cases + stored_run.error_count <= stored_run.eligible_cases
    persisted, _ = list_recommendations(engine, active_id, action=None, limit=200, offset=0)
    assert len(persisted) == 27
    assert len({item.case_ref for item in persisted}) == 27


def test_failed_middle_batch_keeps_prior_results_and_deterministic_fallback(engine, monkeypatch):
    from fraudguard import runtime_configuration
    from fraudguard.configuration_store import environment_defaults, validate_payload

    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_MAX_CASES_PER_RUN", 27)
    run_id = seed_run(engine, 27, "9" * 12)
    snapshot = build_resolution_snapshot(engine, run_id)
    policy = build_policy_snapshot(actor_ref="synthetic-analyst")
    eligible = [row for row in snapshot.case_records if _needs_review_for_test(row, snapshot, policy)]
    selected = {row["case_ref"] for row in eligible[:3]}
    assert len(selected) == 3
    payload = environment_defaults()
    payload["resolution"].update({"generative_selection_mode": "LIMITED",
        "max_selected_cases": 3, "max_cases_per_batch": 1})
    payload = validate_payload(payload)

    class FailSecondBatch:
        def __init__(self): self.calls = 0
        async def plan(self, *, budget, **_kwargs):
            self.calls += 1
            budget.reserve_invocation({"synthetic": True})
            if self.calls == 2:
                raise RuntimeError("synthetic_intermediate_batch_failure")
            return ResolutionPlannerOutput()
        async def synthesize(self, *, batch, **_kwargs):
            return ResolutionPlannerOutput(proposals=[ResolutionProposal(
                case_ref=batch[0]["case_ref"], action="CONTINUE_INVESTIGATION", evidence_refs=[],
                reason_code="signals_need_review", rationale_codes=["rule_signal_requires_context"])])

    resolution_id = "8" * 32
    planner = FailSecondBatch()
    with runtime_configuration.use(payload, "b" * 32):
        result = asyncio.run(ResolutionAgent(engine=engine, planner=planner).execute(
            operational_run_id=run_id, owner_ref="synthetic-analyst",
            planner_case_refs=selected, resolution_run_id=resolution_id))
    metrics = result["run"].performance_metrics
    assert result["run"].status == "PARTIAL"
    assert metrics["planner_cases_selected"] == 3
    assert metrics["planner_cases_completed"] == 2
    assert metrics["planner_cases_not_fully_investigated"] == 1
    assert planner.calls == 3
    selected_recommendations = [item for item in result["recommendations"] if item.case_ref in selected]
    assert len(selected_recommendations) == 3
    assert len({item.case_ref for item in selected_recommendations}) == 3
    assert any(item.recommendation_origin == "GENERATIVE_UNAVAILABLE"
        for item in selected_recommendations)


def test_global_call_limit_stops_new_batches_and_keeps_completed_results(engine, monkeypatch):
    from fraudguard import runtime_configuration
    from fraudguard.configuration_store import environment_defaults, validate_payload

    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_MAX_CASES_PER_RUN", 27)
    run_id = seed_run(engine, 27, "7" * 12)
    snapshot = build_resolution_snapshot(engine, run_id)
    policy = build_policy_snapshot(actor_ref="synthetic-analyst")
    eligible = [row for row in snapshot.case_records if _needs_review_for_test(row, snapshot, policy)]
    selected = {row["case_ref"] for row in eligible[:3]}
    assert len(selected) == 3
    payload = environment_defaults()
    payload["resolution"].update({"generative_selection_mode": "LIMITED",
        "max_selected_cases": 3, "max_cases_per_batch": 1,
        "max_logical_calls": 4, "max_iterations": 4})
    payload = validate_payload(payload)

    class BudgetBoundPlanner:
        def __init__(self): self.plan_calls = 0
        async def plan(self, *, budget, **_kwargs):
            self.plan_calls += 1
            return ResolutionPlannerOutput()
        async def synthesize(self, *, budget, batch, evidence, **_kwargs):
            budget.reserve_invocation({"synthetic": "synthesis"}, final_synthesis=True)
            case_ref = batch[0]["case_ref"]
            evidence_refs = [item["evidence_ref"] for item in evidence[case_ref]
                if item.get("source") == "operational_rules"]
            if not evidence_refs:
                evidence_refs = [item["evidence_ref"] for item in evidence[case_ref]]
            return ResolutionPlannerOutput(proposals=[ResolutionProposal(
                case_ref=case_ref, action="CONTINUE_INVESTIGATION", evidence_refs=evidence_refs[:1],
                reason_code="signals_need_review", rationale_codes=["rule_signal_requires_context"])])

    planner = BudgetBoundPlanner()
    with runtime_configuration.use(payload, "c" * 32):
        result = asyncio.run(ResolutionAgent(engine=engine, planner=planner).execute(
            operational_run_id=run_id, owner_ref="synthetic-analyst",
            planner_case_refs=selected, resolution_run_id="6" * 32))
    metrics = result["run"].performance_metrics
    assert result["run"].status == "PARTIAL"
    assert planner.plan_calls == 2
    assert metrics["logical_calls"] == 4
    assert metrics["planner_cases_selected"] == 3
    assert metrics["planner_cases_completed"] == 2
    assert metrics["planner_cases_not_fully_investigated"] == 1


def _needs_review_for_test(row, snapshot, policy):
    from fraudguard.resolution_policy import assess_case
    assessment = assess_case(row, snapshot.evidence_by_case[row["case_ref"]],
        snapshot.availability_by_case[row["case_ref"]], policy)
    from fraudguard.resolution_agent import _needs_selective_review
    return _needs_selective_review(row, assessment, snapshot.evidence_by_case[row["case_ref"]],
        snapshot.availability_by_case[row["case_ref"]])


def test_contract_reformulation_is_single_shot_and_does_not_repeat_mcp(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    monkeypatch.setattr(config, "RESOLUTION_MAX_CASES_PER_RUN", 27)
    run_id = seed_run(engine, 27, "c" * 12)
    snapshot = build_resolution_snapshot(engine, run_id, include_experimental_sources=False)
    result = simulate_resolution_policy(snapshot, profiles=("BALANCED",), actor_ref="test")
    decision_map = result["profiles"]["BALANCED"]["decisions"]
    target = next(ref for ref, action in decision_map.items()
        if action == "CONTINUE_INVESTIGATION"
        and any(row.source == "operational_rules" and row.metrics.get("rule_id")
                for row in snapshot.evidence_by_case[ref]))

    class ReformulatingPlanner:
        def __init__(self): self.synthesis_calls = []
        async def plan(self, **_kwargs):
            return ResolutionPlannerOutput()
        async def synthesize(self, *, batch, evidence, budget, correction=False,
                             validation_feedback=None, **_kwargs):
            self.synthesis_calls.append({"correction": correction,
                "feedback": validation_feedback})
            budget.reserve_invocation({"stage": "synthetic_synthesis",
                "correction": correction}, final_synthesis=True,
                final_synthesis_correction=correction)
            case_ref = batch[0]["case_ref"]
            rule_refs = [item["evidence_ref"] for item in evidence[case_ref]
                if item["source"] == "operational_rules" and item.get("metrics", {}).get("rule_id")]
            reason = "signals_need_review"
            rationale = ["rule_signal_requires_context"]
            if not correction:
                rationale.append("information_gap_requires_review")
            proposal = ResolutionProposal(case_ref=case_ref,
                action="CONTINUE_INVESTIGATION", evidence_refs=rule_refs,
                reason_code=reason, rationale_codes=rationale)
            return ResolutionPlannerOutput(proposals=[proposal])

    planner = ReformulatingPlanner()
    events = []
    resolved = asyncio.run(ResolutionAgent(engine=engine, planner=planner,
        event_sink=events.append).execute(operational_run_id=run_id,
            owner_ref="synthetic-analyst", planner_case_refs={target}))
    assert len(planner.synthesis_calls) == 2
    assert planner.synthesis_calls[0]["correction"] is False
    assert planner.synthesis_calls[1]["correction"] is True
    assert planner.synthesis_calls[1]["feedback"]["applicable_rationale_codes"] == [
        "rule_signal_requires_context"]
    assert resolved["budget"]["final_synthesis_correction_used"] is True
    assert resolved["budget"]["tool_calls"] == 0
    assert resolved["budget"]["logical_calls"] == 3
    assert sum(event["event"] == "proposal_reformulation_requested" for event in events) == 1
    assert sum(event["event"] == "proposal_reformulation_completed" for event in events) == 1
    assert any(row.case_ref == target and row.recommendation_origin == "GENERATIVE_ENRICHED"
               for row in resolved["recommendations"])


def test_planner_provider_failure_preserves_deterministic_shadow_fallback(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    run_id = seed_run(engine, 2)
    before = engine.connect().execute(select(casos).where(casos.c.run_id == run_id)).mappings().all()

    class ProviderFailurePlanner:
        async def plan(self, **_kwargs):
            raise RuntimeError("synthetic_provider_unavailable")

    events = []
    result = asyncio.run(ResolutionAgent(engine=engine, planner=ProviderFailurePlanner(),
        event_sink=events.append).execute(operational_run_id=run_id, owner_ref="synthetic-analyst"))
    assert result["run"].status == "PARTIAL"
    assert len(result["recommendations"]) == 2
    assert any(item.recommendation_origin == "GENERATIVE_UNAVAILABLE" for item in result["recommendations"])
    assert all(item.recommendation_origin in {"GENERATIVE_UNAVAILABLE", "DETERMINISTIC_ONLY"}
               for item in result["recommendations"])
    assert result["budget"]["http_requests"] == 0
    failure = next(item for item in events if item["event"] == "planner_failed")
    assert failure["error_type"] == "RuntimeError"
    assert failure["original_exception_type"] == "RuntimeError"
    assert failure["technical_reason"] == "runtimeerror"
    assert failure["stage"] == "planner" and failure["iteration"] == 1
    assert failure["batch_id"] and failure["case_count"] == 1
    assert "synthetic_provider_unavailable" not in str(failure)
    after = engine.connect().execute(select(casos).where(casos.c.run_id == run_id)).mappings().all()
    assert [(row["categoria"], row["prioridad"], row["score_modelo"], row["escalado_humano"])
            for row in before] == [(row["categoria"], row["prioridad"], row["score_modelo"],
                                    row["escalado_humano"]) for row in after]


def test_transport_preflight_event_does_not_shadow_effective_provider(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    run_id = seed_run(engine, 1)

    class PreflightPlanner:
        async def plan(self, *, budget, **_kwargs):
            budget.http.emit_event("http_request_preflight", model="synthetic-model",
                provider={"require_parameters": True, "allow_fallbacks": False})
            return ResolutionPlannerOutput()

    events = []
    target = build_resolution_snapshot(engine, run_id).case_refs[0]
    asyncio.run(ResolutionAgent(engine=engine, planner=PreflightPlanner(),
        event_sink=events.append).execute(operational_run_id=run_id,
            owner_ref="synthetic-analyst", planner_case_refs={target}))
    transport = next(event for event in events if event.get("event") == "http_transport"
                     and event.get("transport_event") == "http_request_preflight")
    assert transport["provider"] == "openrouter"
    assert transport["model"] == config.RESOLUTION_MODEL
    assert "provider_preferences" not in transport


def test_provider_error_telemetry_keeps_only_structured_code():
    class ProviderError(Exception):
        body = {"error": {"code": "invalid_tool_call", "message": "sensitive prompt content"}}

    assert _safe_provider_error_code(ProviderError()) == "invalid_tool_call"

    class UnsafeProviderError(Exception):
        body = {"error": {"code": "invalid tool: raw details"}}

    assert _safe_provider_error_code(UnsafeProviderError()) is None


def test_mcp_analytics_cover_full_run_while_case_evidence_stays_batch_scoped(engine):
    from fraudguard.resolution_agent import _resolution_mcp_session
    run_id = seed_run(engine, 27)
    snapshot = build_resolution_snapshot(engine, run_id)
    batch = [snapshot.case_records[0]]

    async def query():
        async with _resolution_mcp_session(snapshot, batch) as (session, _tools):
            patterns = await session.call_tool("get_common_rule_patterns", {"group": {}, "top_k": 20})
            denied = await session.call_tool("get_selected_case_evidence", {"case_refs": ["CASE-0002"]})
            return patterns.structuredContent, denied.structuredContent

    patterns, denied = asyncio.run(query())
    assert patterns["population_count"] == 27
    assert denied["status"] == "OUT_OF_SCOPE"


def _evidence(ref, source, case_ref="CASE-0001", metrics=None, observed_at=None):
    if source == "fraud_dna":
        metrics = {"amount_distribution_n": 30, "amount_scale_method": "mad",
            "frequency_distribution_n": 30, "frequency_scale_method": "mad",
            "frequency_observed_unit": "events_in_calendar_day_prefix",
            "frequency_elapsed_fraction": 0.5, "comparison_period_days": 30, **(metrics or {})}
    return ResolutionEvidence(evidence_ref=ref, source=source, summary="Synthetic controlled evidence.",
        operational_run_id="a" * 12, case_ref=case_ref, observed_at=observed_at, window=None,
        metrics=metrics or {}, limitations=[], provenance="synthetic_test_fixture",
        component_version="resolution-evidence-v1")


def test_versioned_policy_exercises_all_four_actions_and_rejects_score_only_closure():
    base = [_evidence("RES-EV-CASE-0001-SUMMARY", "operational_case"),
        _evidence("RES-EV-CASE-0001-SCORES", "risk_model", metrics={"model_score": 0.1, "rule_score": 0.1}),
        _evidence("RES-EV-CASE-0001-RULESET", "operational_rules", metrics={"active_rule_count": 0}),
        _evidence("RES-EV-CASE-0001-HITL", "human_review", metrics={"human_review_required": False})]
    availability = {name: {"status": "AVAILABLE"} for name in (
        "operational_case", "operational_rules", "risk_model", "human_review")}
    clear_case = {"case_ref": "CASE-0001", "category": config.CAT_SEGUIMIENTO, "priority": "Baja",
                  "model_score": 0.1, "rule_score": 0.1, "human_review": False, "rules": [],
                  "as_of": datetime(2026, 12, 6, tzinfo=UTC)}
    assert assess_case(clear_case, tuple(base), availability).action == "ABSTAIN"
    assert make_recommendation(resolution_run_id="b"*32, operational_run_id="a"*12,
        case=clear_case, evidence=tuple(base), availability=availability, trace_id="c"*32).action == "ABSTAIN"
    mitigation = _evidence("RES-EV-CASE-0001-MITIGATION", "independent_case_mitigation",
                           metrics={"verified": True})
    dna = _evidence("RES-EV-CASE-0001-DNA-01", "fraud_dna", metrics={"profile_state": "ACTIVE",
        "observations": 100, "amount_evaluated": True, "frequency_evaluated": True,
        "amount_robust_z": 0.1, "frequency_robust_z": 0.1,
        "amount_change_ratio": 0.05, "frequency_change_ratio": 0.1},
        observed_at=datetime(2026, 12, 5, tzinfo=UTC))
    dna_availability = {**availability, "fraud_dna": {"status": "AVAILABLE"}}
    policy = build_policy_snapshot(actor_ref="synthetic-analyst", profile="BALANCED")
    closure_case = {**clear_case, "category": config.CAT_SEGUIMIENTO, "human_review": True}
    review_true = _evidence("RES-EV-CASE-0001-HITL", "human_review", metrics={"human_review_required": True})
    closure_evidence = (*base[:3], review_true, mitigation, dna)
    closure = make_recommendation(resolution_run_id="b"*32, operational_run_id="a"*12,
        case=closure_case, evidence=closure_evidence, availability=dna_availability,
        trace_id="c"*32, policy=policy)
    assert closure.action == "CLOSURE_CANDIDATE" and closure.policy_version == POLICY_VERSION
    assert closure.shadow_mode and "human review" in closure.residual_risk_signals[0].text
    fraud_case = {**clear_case, "category": config.CAT_FRAUDE, "priority": "Alta",
                  "model_score": 0.9, "rule_score": 0.8, "human_review": True,
                  "rules": [{"rule_id": "R05"}]}
    rule = _evidence("RES-EV-CASE-0001-RULE-01", "operational_rules", metrics={"rule_id": "R05"})
    assert assess_case(fraud_case, tuple([*base, rule]), availability, policy).action == "PRIORITY_ESCALATION"
    conflict_case = {**clear_case, "priority": "Media", "model_score": 0.9, "rule_score": 0.2,
                     "human_review": False, "rules": []}
    # A verified primary high-score signal escalates; the score disagreement remains auditable.
    assert assess_case(conflict_case, tuple(base), availability, policy).action == "PRIORITY_ESCALATION"
    assert POLICY_VERSION.startswith("resolution-policy-")


def test_policy_profiles_hash_validation_simulation_and_hard_gates():
    from pydantic import ValidationError
    snapshots = [build_policy_snapshot(actor_ref="synthetic", profile=name) for name in
                 ("STRICT", "BALANCED", "FLEXIBLE")]
    assert len({item.config_hash for item in snapshots}) == 3
    with pytest.raises(ValueError, match="override_unknown"):
        build_policy_snapshot(actor_ref="synthetic", profile="CUSTOM", overrides={"shadow_mode": False})
    with pytest.raises(ValidationError):
        build_policy_snapshot(actor_ref="synthetic", profile="CUSTOM", overrides={"model_score_ceiling": 0.9})
    with pytest.raises(ValidationError):
        type(snapshots[0]).model_validate({**snapshots[0].model_dump(), "config_hash": "0"*64})

    # Any materially contradictory evidence and any critical rule block closure in every profile.
    case = {"case_ref": "CASE-0001", "category": config.CAT_SEGUIMIENTO, "priority": "Media",
        "model_score": 0.1, "rule_score": 0.1, "human_review": True,
        "as_of": datetime(2026, 12, 6, tzinfo=UTC)}
    base = (_evidence("RES-EV-CASE-0001-SUMMARY", "operational_case"),
        _evidence("RES-EV-CASE-0001-SCORES", "risk_model", metrics={"model_score": 0.1,"rule_score": 0.1}),
        _evidence("RES-EV-CASE-0001-RULESET", "operational_rules", metrics={"active_rule_count": 0}),
        _evidence("RES-EV-CASE-0001-HITL", "human_review", metrics={"human_review_required": True}))
    missing = {"operational_rules": {"status": "AVAILABLE"}}
    critical = _evidence("RES-EV-CASE-0001-RULE-01", "operational_rules", metrics={"rule_id":"R01","critical_rule":True})
    false_dna = _evidence("RES-EV-CASE-0001-DNA-01", "fraud_dna", metrics={"profile_state":"ACTIVE",
        "observations":100,"amount_evaluated":True,"frequency_evaluated":True,"amount_robust_z":0.1,
        "frequency_robust_z":0.1,
        "amount_change_ratio":0.05,"frequency_change_ratio":0.1},
        observed_at=datetime(2026, 12, 5, tzinfo=UTC))
    mitigation = _evidence("RES-EV-CASE-0001-MITIGATION", "independent_case_mitigation",metrics={"verified":True})
    for policy in snapshots:
        result = assess_case(case, (*base, false_dna, mitigation, critical), missing, policy)
        assert result.action != "CLOSURE_CANDIDATE"


def test_policy_rejects_dna_snapshot_at_or_after_case_as_of():
    from fraudguard.resolution_policy import _stable_dna
    item = _evidence("RES-EV-CASE-0001-DNA-01", "fraud_dna", metrics={"profile_state":"ACTIVE",
        "observations":100,"amount_evaluated":True,"frequency_evaluated":True,"amount_robust_z":0.1,
        "frequency_robust_z":0.1,
        "amount_change_ratio":0.05,"frequency_change_ratio":0.1},
        observed_at=datetime(2026, 12, 6, tzinfo=UTC))
    as_of = datetime(2026, 12, 6, tzinfo=UTC)
    assert not _stable_dna(item, 20, as_of)
    assert not _stable_dna(item, 20, None)
    future = _evidence("RES-EV-CASE-0001-DNA-02", "fraud_dna", metrics=item.metrics,
        observed_at=datetime(2026, 12, 7, tzinfo=UTC))
    assert not _stable_dna(future, 20, as_of)


def test_policy_rejects_stale_dna_for_every_profile_and_snapshots_freshness_bound():
    from pydantic import ValidationError
    from fraudguard.resolution_policy import POLICY_PROFILES, _stable_dna
    as_of = datetime(2026, 12, 1, tzinfo=UTC)
    metrics = {"profile_state": "ACTIVE", "observations": 100, "amount_evaluated": True,
        "frequency_evaluated": True, "amount_robust_z": 0.1, "frequency_robust_z": 0.1,
        "amount_change_ratio": 0.05,
        "frequency_change_ratio": 0.1}
    fresh = _evidence("RES-EV-CASE-0001-DNA-FRESH", "fraud_dna", metrics=metrics,
        observed_at=as_of - timedelta(days=30))
    stale = _evidence("RES-EV-CASE-0001-DNA-STALE", "fraud_dna", metrics=metrics,
        observed_at=as_of - timedelta(days=31))
    for profile in ("STRICT", "BALANCED", "FLEXIBLE"):
        policy = build_policy_snapshot(actor_ref="synthetic-analyst", profile=profile)
        assert policy.thresholds.behavioral_snapshot_max_age_days == 30
        assert _stable_dna(fresh, policy.thresholds.minimum_history_observations, as_of,
                           policy.thresholds.behavioral_snapshot_max_age_days)
        assert not _stable_dna(stale, policy.thresholds.minimum_history_observations, as_of,
                               policy.thresholds.behavioral_snapshot_max_age_days)
        assert POLICY_PROFILES[profile]["thresholds"]["behavioral_snapshot_max_age_days"] == 30
    with pytest.raises(ValidationError):
        build_policy_snapshot(actor_ref="synthetic-analyst", profile="CUSTOM",
                              overrides={"behavioral_snapshot_max_age_days": 181})


def test_policy_simulation_profiles_change_candidate_without_changing_hitl():
    from fraudguard.resolution_evidence import ResolutionSnapshot
    base_snapshot = ResolutionSnapshot(operational_run_id="a"*12,
        run_started_at=datetime(2026, 12, 6, tzinfo=UTC), case_records=(), evidence_by_case={},
        availability_by_case={}, population_analysis={"case_count": 1}, elapsed_ms=0,
        rows_read=1, source_fingerprint="1"*64)
    case = {"case_ref":"CASE-0001", "as_of":"2026-12-06T00:00:00+00:00",
        "category":config.CAT_SEGUIMIENTO, "priority":"Baja", "model_score":0.1,
        "rule_score":0.1, "human_review":True, "rules":[]}
    evidence = (
        _evidence("RES-EV-CASE-0001-SUMMARY", "operational_case"),
        _evidence("RES-EV-CASE-0001-SCORES", "risk_model", metrics={"model_score":0.1,"rule_score":0.1}),
        _evidence("RES-EV-CASE-0001-RULESET", "operational_rules", metrics={"active_rule_count":0}),
        _evidence("RES-EV-CASE-0001-HITL", "human_review", metrics={"human_review_required":True}),
        _evidence("RES-EV-CASE-0001-DNA-01", "fraud_dna", metrics={"profile_state":"ACTIVE",
            "observations":100,"amount_evaluated":True,"frequency_evaluated":True,"amount_robust_z":0.1,
            "frequency_robust_z":0.1,
            "amount_change_ratio":0.05,"frequency_change_ratio":0.1},
            observed_at=datetime(2026,12,5,tzinfo=UTC)),
        _evidence("RES-EV-CASE-0001-MITIGATION", "independent_case_mitigation",metrics={"verified":True}))
    snap = replace(base_snapshot, case_records=(case,), evidence_by_case={"CASE-0001":evidence},
        availability_by_case={"CASE-0001":{name:{"status":"AVAILABLE"} for name in
        ("operational_case","risk_model","operational_rules","human_review","fraud_dna")}})
    dna_only = tuple(item for item in evidence if item.source != "independent_case_mitigation")
    dna_only_snapshot = replace(snap, evidence_by_case={"CASE-0001": dna_only})
    result = simulate_resolution_policy(dna_only_snapshot, actor_ref="synthetic-analyst")
    assert result["profiles"]["STRICT"]["counts"]["CLOSURE_CANDIDATE"] == 0
    assert result["profiles"]["BALANCED"]["counts"]["CLOSURE_CANDIDATE"] == 1
    assert result["profiles"]["FLEXIBLE"]["counts"]["CLOSURE_CANDIDATE"] == 1
    assert all(profile["human_confirmation_still_required"] == 1 for profile in result["profiles"].values())


def test_high_priority_hitl_gate_is_profile_configurable_but_critical_rule_is_hard():
    from fraudguard.resolution_policy import POLICY_PROFILES
    case = {"case_ref": "CASE-0001", "category": config.CAT_SEGUIMIENTO, "priority": "Alta",
        "model_score": 0.05, "rule_score": 0.05, "human_review": True, "rules": [{"rule_id": "R05"}],
        "as_of": datetime(2026, 12, 6, tzinfo=UTC)}
    base = (_evidence("RES-EV-CASE-0001-SUMMARY", "operational_case"),
        _evidence("RES-EV-CASE-0001-SCORES", "risk_model", metrics={"model_score": 0.05, "rule_score": 0.05}),
        _evidence("RES-EV-CASE-0001-HITL", "human_review", metrics={"human_review_required": True}),
        _evidence("RES-EV-CASE-0001-RULE-01", "operational_rules", metrics={"rule_id": "R05",
            "critical_rule": False}))
    available = {"operational_case": {"status": "AVAILABLE"}, "risk_model": {"status": "AVAILABLE"},
        "human_review": {"status": "AVAILABLE"}, "operational_rules": {"status": "AVAILABLE"}}
    assert POLICY_PROFILES["STRICT"]["conditions"]["require_escalation_for_high_priority_hitl"] is True
    assert POLICY_PROFILES["BALANCED"]["conditions"]["require_escalation_for_high_priority_hitl"] is False
    assert POLICY_PROFILES["FLEXIBLE"]["conditions"]["require_escalation_for_high_priority_hitl"] is False
    assert assess_case(case, base, available, build_policy_snapshot(actor_ref="test", profile="STRICT")).reason_code \
        == "inherited_operational_priority_gate"
    assert assess_case(case, base, available, build_policy_snapshot(actor_ref="test", profile="BALANCED")).reason_code \
        == "material_contradiction"
    critical = (*base[:-1], _evidence("RES-EV-CASE-0001-RULE-01", "operational_rules",
        metrics={"rule_id": "R03", "critical_rule": True}))
    for profile in ("STRICT", "BALANCED", "FLEXIBLE"):
        assessment = assess_case(case, critical, available, build_policy_snapshot(actor_ref="test", profile=profile))
        assert assessment.action == "PRIORITY_ESCALATION"
        assert assessment.reason_code == "verified_critical_rule"


def test_dna_stability_diagnostic_distinguishes_unstable_from_not_evaluable():
    from fraudguard.resolution_policy import diagnose_dna_stability
    as_of = datetime(2026, 12, 6, tzinfo=UTC)
    base = {"profile_state": "ACTIVE", "observations": 100, "amount_evaluated": True,
        "frequency_evaluated": True, "amount_robust_z": 0.1, "frequency_robust_z": 0.2,
        "amount_scale_method": "mad", "frequency_scale_method": "iqr",
        "amount_distribution_n": 40, "frequency_distribution_n": 40, "comparison_period_days": 30,
        "amount_change_ratio": 0.05, "frequency_change_ratio": 0.1,
        "frequency_observed_unit": "events_in_calendar_day_prefix", "frequency_elapsed_fraction": 0.5}
    item = _evidence("RES-EV-CASE-0001-DNA-01", "fraud_dna", metrics=base,
        observed_at=as_of - timedelta(days=1))
    assert diagnose_dna_stability(item, 50, as_of, 30)["status"] == "STABLE"
    assert diagnose_dna_stability(item.model_copy(update={"metrics": {**base, "frequency_robust_z": None}}),
        50, as_of, 30)["status"] == "NOT_EVALUABLE"
    assert diagnose_dna_stability(item.model_copy(update={"metrics": {**base, "amount_robust_z": 2.1}}),
        50, as_of, 30)["status"] == "UNSTABLE"
    frequency_outlier = diagnose_dna_stability(
        item.model_copy(update={"metrics": {**base, "frequency_robust_z": 2.1}}), 50, as_of, 30)
    assert frequency_outlier["status"] == "UNSTABLE"
    assert "frequency_robust_z_outside_experimental_band" in frequency_outlier["reason_codes"]
    no_scale = diagnose_dna_stability(item.model_copy(update={"metrics": {
        **base, "amount_scale_method": "none"}}), 50, as_of, 30)
    assert no_scale["status"] == "NOT_EVALUABLE"
    assert "amount_robust_scale_unavailable" in no_scale["reason_codes"]


def test_fresh_but_unstable_dna_does_not_satisfy_behavioral_stability_gate():
    as_of = datetime(2026, 12, 6, tzinfo=UTC)
    case = {"case_ref": "CASE-0001", "category": config.CAT_SEGUIMIENTO, "priority": "Media",
        "model_score": 0.1, "rule_score": 0.1, "human_review": True, "rules": [], "as_of": as_of}
    evidence = (
        _evidence("RES-EV-CASE-0001-SUMMARY", "operational_case"),
        _evidence("RES-EV-CASE-0001-SCORES", "risk_model", metrics={"model_score": 0.1, "rule_score": 0.1}),
        _evidence("RES-EV-CASE-0001-RULESET", "operational_rules", metrics={"active_rule_count": 0}),
        _evidence("RES-EV-CASE-0001-HITL", "human_review", metrics={"human_review_required": True}),
        _evidence("RES-EV-CASE-0001-MITIGATION", "independent_case_mitigation", metrics={"verified": True}),
        _evidence("RES-EV-CASE-0001-DNA-01", "fraud_dna", metrics={"profile_state": "ACTIVE",
            "observations": 100, "amount_evaluated": True, "frequency_evaluated": True,
            "amount_robust_z": 0.1, "frequency_robust_z": 0.1,
            "amount_change_ratio": 0.05, "frequency_change_ratio": 0.1,
            "frequency_observed_unit": "events_in_calendar_day_prefix", "frequency_elapsed_fraction": 0.5,
            "amount_distribution_n": 30, "frequency_distribution_n": 30,
            "amount_scale_method": "none", "frequency_scale_method": "none",
            "comparison_period_days": 30}, observed_at=as_of - timedelta(days=1)),
    )
    availability = {name: {"status": "AVAILABLE"} for name in (
        "operational_case", "operational_rules", "risk_model", "human_review", "fraud_dna")}
    # Freshness and history exist, but no MAD/IQR scales or distributions establish stability.
    assessment = assess_case(case, evidence, availability,
        build_policy_snapshot(actor_ref="test", profile="BALANCED"))
    assert assessment.action != "CLOSURE_CANDIDATE"
    assert "behavioral_stability_not_demonstrated" in assessment.closure_blocker_codes


@pytest.mark.parametrize("population", [27, 90, 200])
def test_policy_simulation_is_deterministic_and_does_not_write(engine, monkeypatch, population):
    monkeypatch.setattr(config, "RESOLUTION_MAX_CASES_PER_RUN", 200)
    run_id = seed_run(engine, population, f"{population:012x}")
    snapshot = build_resolution_snapshot(engine, run_id)
    before = engine.connect().execute(select(casos).where(casos.c.run_id == run_id)).mappings().all()
    first = simulate_resolution_policy(snapshot, actor_ref="synthetic-analyst")
    second = simulate_resolution_policy(snapshot, actor_ref="synthetic-analyst")
    assert first["profiles"] == second["profiles"]
    assert first["case_count"] == population and first["generative_calls"] == 0
    assert all(profile["coverage_count"] == population for profile in first["profiles"].values())
    after = engine.connect().execute(select(casos).where(casos.c.run_id == run_id)).mappings().all()
    assert [dict(row) for row in before] == [dict(row) for row in after]


def test_resume_partial_run_preserves_source_fingerprint_and_existing_recommendations(engine, monkeypatch):
    monkeypatch.setattr(config, "RESOLUTION_ENABLED", True)
    run_id = seed_run(engine, 2)
    snapshot = build_resolution_snapshot(engine, run_id)
    resolution_id = "e" * 32
    trace_id = "f" * 32
    first = make_recommendation(resolution_run_id=resolution_id, operational_run_id=run_id,
        case=snapshot.case_records[0], evidence=snapshot.evidence_by_case["CASE-0001"],
        availability=snapshot.availability_by_case["CASE-0001"], trace_id=trace_id)
    partial = ResolutionRun(resolution_run_id=resolution_id, operational_run_id=run_id,
        owner_ref="synthetic-analyst", status="PARTIAL", started_at=datetime.now(UTC),
        finished_at=datetime.now(UTC), eligible_cases=2, processed_cases=1, recommendation_count=1,
        abstention_count=int(first.action == "ABSTAIN"), error_count=1, component_version="resolution-evidence-v1",
        policy_version=POLICY_VERSION, policy_snapshot=build_policy_snapshot(actor_ref="synthetic-analyst"),
        config_version=config.RESOLUTION_CONFIG_VERSION,
        trace_id=trace_id, source_fingerprint=snapshot.source_fingerprint,
        performance_metrics={"http_requests": 0.0, "logical_calls": 0.0, "tool_calls": 0.0,
                             "iterations": 0.0, "reserved_cost_usd": 0.0})
    assert persist_run(engine, partial)
    with pytest.raises(ResolutionConflict, match="policy snapshot is immutable"):
        update_run(engine, partial.model_copy(update={
            "policy_snapshot": build_policy_snapshot(actor_ref="synthetic-analyst", profile="STRICT")}))
    catalog = snapshot.evidence_catalog
    persist_recommendation(engine, first, catalog, set(snapshot.case_refs))
    result = asyncio.run(ResolutionAgent(engine=engine).execute(operational_run_id=run_id,
        owner_ref="synthetic-analyst", resolution_run_id=resolution_id))
    assert result["run"].status == "COMPLETED"
    assert result["run"].recommendation_count == 2
    assert {item.case_ref for item in result["recommendations"]} == {"CASE-0001", "CASE-0002"}
    assert get_run(engine, resolution_id).source_fingerprint == snapshot.source_fingerprint
    from fraudguard.resolution_analytics import policy_comparison
    assert policy_comparison(engine, result["run"])["case_count"] == 2


def test_budget_recovery_does_not_reset_counters_or_price_unknown_as_zero():
    prior = {"http_requests": 3, "logical_calls": 3, "tool_calls": 8,
             "iterations": 3, "reserved_cost_usd": 0.019, "priced_invocations": 0}
    budget = ResolutionBudget.create(prior, datetime.now(UTC))
    budget.max_logical = 3
    budget.max_iterations = 3
    assert budget.actual_http_requests == 3
    assert budget.tool_calls == 8
    assert budget.summary()["actual_cost_usd"] is None
    with pytest.raises(RuntimeError, match="resolution_final_synthesis_reserved"):
        budget.reserve_invocation({"test": "synthetic"})


def test_hard_budget_reserves_http_and_conservative_cost_before_provider_send():
    budget = ResolutionBudget.create()
    budget.max_logical = 4
    budget.max_iterations = 4
    envelope = {"request": "x" * 30000, "tools": [], "provider": {"zdr": True}}
    for _ in range(3):
        budget.reserve_invocation(envelope, http_required=True)
    assert budget.reserved_http_requests == 3
    assert budget.actual_http_requests == 0
    assert budget.reserved_cost_usd <= config.RESOLUTION_MAX_COST_USD
    with pytest.raises(RuntimeError, match="resolution_final_synthesis_reserved"):
        budget.reserve_invocation(envelope, http_required=True)
    budget.reserve_invocation(envelope, http_required=True, final_synthesis=True)
    assert budget.reserved_http_requests == 4
    assert budget.final_synthesis_used


def test_stale_running_execution_is_reconciled_without_deleting_persisted_recommendations(engine):
    stale = ResolutionRun(resolution_run_id="9"*32, operational_run_id="a"*12,
        owner_ref="synthetic-analyst", status="RUNNING",
        started_at=datetime(2026, 1, 1, tzinfo=UTC), finished_at=None, eligible_cases=2,
        processed_cases=0, recommendation_count=0, abstention_count=0, error_count=0,
        component_version="resolution-evidence-v1", policy_version=POLICY_VERSION,
        config_version="resolution-config-v1", trace_id="8"*32,
        performance_metrics={}, shadow_mode=True)
    assert persist_run(engine, stale)
    assert reconcile_stale_running_run(engine, stale.resolution_run_id, stale_after_seconds=1)
    recovered = get_run(engine, stale.resolution_run_id)
    assert recovered.status == "PARTIAL"
    assert recovered.error_count == 2
    assert recovered.finished_at is not None
    assert not reconcile_stale_running_run(engine, stale.resolution_run_id, stale_after_seconds=1)
