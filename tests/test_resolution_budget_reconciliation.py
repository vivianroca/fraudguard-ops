import concurrent.futures
import json
import time

import pytest


@pytest.fixture
def configured_budget(monkeypatch):
    from fraudguard import resolution_agent as module
    values = {
        "RESOLUTION_MAX_HTTP_REQUESTS": 20,
        "RESOLUTION_MAX_LOGICAL_CALLS": 20,
        "RESOLUTION_MAX_TOOL_CALLS": 40,
        "RESOLUTION_MAX_ITERATIONS": 15,
        "RESOLUTION_MAX_INPUT_BYTES_UTF8": 131072,
        "RESOLUTION_MAX_COST_USD": 0.05,
        "RESOLUTION_MAX_OUTPUT_TOKENS": 4000,
        "OPENROUTER_MAX_PROMPT_PRICE": 0.15,
        "OPENROUTER_MAX_COMPLETION_PRICE": 0.60,
    }
    original_rc = module._rc
    monkeypatch.setattr(module, "_rc", lambda name: values[name] if name in values else original_rc(name))
    return module.ResolutionBudget(http=module.HttpRequestBudget(20, time.monotonic() + 300),
        max_logical=20, max_tools=40, max_iterations=15, max_input_bytes=131072,
        max_cost_usd=0.05, max_output_tokens=4000)


def envelope_of_size(size):
    base = {"payload": ""}
    low, high = 0, size
    while low <= high:
        mid = (low + high) // 2
        base["payload"] = "x" * mid
        actual = len(json.dumps(base, separators=(",", ":")).encode())
        if actual == size:
            return base
        if actual < size:
            low = mid + 1
        else:
            high = mid - 1
    raise AssertionError(f"could not construct {size}-byte fixture")


def attach_transport_tracker(budget):
    def sink(event):
        budget.record_transport_event(event)
    budget.http.event_sink = sink


def emit(budget, sequence):
    budget.http.reserve()
    budget.http.mark_emitted()


def priced_response(budget, cost):
    budget.record_provider_response(type("Response", (), {
        "usage_metadata": {}, "response_metadata": {"cost": cost}})())


def test_exact_three_case_reconciliation_releases_confirmed_quote(configured_budget):
    budget = configured_budget
    attach_transport_tracker(budget)
    for seq, byte_count, actual in ((1, 44584, 0.00077085), (2, 57127, 0.00022539)):
        budget.reserve_invocation(envelope_of_size(byte_count), http_required=True)
        emit(budget, seq)
        priced_response(budget, actual)

    before_planner_3 = budget.summary()
    assert before_planner_3["confirmed_cost_usd"] == pytest.approx(0.00099624)
    assert before_planner_3["pending_reservations_usd"] == 0
    assert before_planner_3["unknown_cost_exposure_usd"] == 0
    assert before_planner_3["protected_synthesis_reserve_usd"] == pytest.approx(0.0220608)
    assert before_planner_3["available_budget_usd"] == pytest.approx(0.02694296)

    quote3 = 57127 * 0.15 / 1_000_000 + 4000 * 0.60 / 1_000_000
    planner3_reservation = budget.reserve_invocation(envelope_of_size(57127), http_required=True)
    assert planner3_reservation
    assert budget.summary()["available_budget_usd"] == pytest.approx(0.02694296 - quote3)

    old_available = 0.05 - 0.0090876 - 0.01096905 - 0.0220608
    assert old_available == pytest.approx(0.00788255)
    assert before_planner_3["available_budget_usd"] > old_available


@pytest.mark.parametrize("status", [400, 429])
def test_unpriced_http_response_retains_the_quote(configured_budget, status):
    budget = configured_budget
    attach_transport_tracker(budget)
    budget.reserve_invocation({"body": "synthetic"}, http_required=True)
    emit(budget, 1)
    budget.http.complete(status, 1)
    budget.record_unpriced_invocation()
    summary = budget.summary()
    assert summary["pending_reservations_usd"] == 0
    assert summary["unknown_cost_exposure_usd"] > 0
    assert summary["reserved_cost_usd"] == pytest.approx(summary["unknown_cost_exposure_usd"])
    assert budget._transition_reservation("rr-1", "UNKNOWN") is False


def test_timeout_unknown_cost_and_retry_are_separately_reserved(configured_budget):
    budget = configured_budget
    attach_transport_tracker(budget)
    request = {"messages": [{"content": "synthetic"}]}
    budget.reserve_invocation(request, http_required=True)
    emit(budget, 1)
    budget.record_unpriced_invocation()  # timeout after emission
    unknown = budget.summary()["unknown_cost_exposure_usd"]
    budget.reserve_retry(request)
    retry_quote = budget.summary()["pending_reservations_usd"]
    assert retry_quote > 0
    assert budget.summary()["unknown_cost_exposure_usd"] == pytest.approx(unknown)
    emit(budget, 2)
    priced_response(budget, 0.0002)
    summary = budget.summary()
    assert summary["unknown_cost_exposure_usd"] == pytest.approx(unknown)
    assert summary["pending_reservations_usd"] == 0
    assert summary["confirmed_cost_usd"] == pytest.approx(0.0002)


def test_reservation_admission_is_atomic_under_concurrency(configured_budget):
    budget = configured_budget
    request = {"payload": "x" * 120}
    def reserve():
        try:
            budget.reserve_invocation(request, http_required=True)
            return True
        except RuntimeError:
            return False
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        outcomes = list(pool.map(lambda _: reserve(), range(60)))
    assert budget.reserved_cost_usd <= budget.max_cost_usd
    assert budget.pending_reservations_usd > 0
    assert budget.logical_calls <= budget.max_logical
    assert sum(outcomes) == budget.logical_calls


def test_synthesis_reserve_is_protected_and_converted_once(configured_budget):
    budget = configured_budget
    protected = budget.summary()["protected_synthesis_reserve_usd"]
    assert protected == pytest.approx(0.0220608)
    budget.reserve_invocation({"stage": "synthesis"}, http_required=True, final_synthesis=True)
    assert budget.summary()["protected_synthesis_reserve_usd"] == 0
    assert budget.pending_reservations_usd > 0
    with pytest.raises(RuntimeError, match="resolution_final_synthesis_already_used"):
        budget.reserve_invocation({"stage": "synthesis"}, http_required=True, final_synthesis=True)


def test_duplicate_confirmation_cannot_double_count(configured_budget):
    budget = configured_budget
    attach_transport_tracker(budget)
    budget.reserve_invocation({"request": "synthetic"}, http_required=True)
    emit(budget, 1)
    priced_response(budget, 0.001)
    priced_response(budget, 0.001)
    assert budget.confirmed_cost_usd == pytest.approx(0.001)


def test_proven_pre_emission_failure_releases_only_its_pending_quote(configured_budget):
    budget = configured_budget
    first = budget.reserve_invocation({"request": "synthetic-1"}, http_required=True)
    second = budget.reserve_invocation({"request": "synthetic-2"}, http_required=True)
    before = budget.pending_reservations_usd
    assert budget.release_unemitted_reservation(second) is True
    assert budget.release_unemitted_reservation(second) is False
    assert budget.pending_reservations_usd < before
    assert budget._reservations[first]["state"] == "PENDING"
    assert budget._reservations[second]["state"] == "RELEASED"


def test_prior_unknown_hold_is_preserved_when_loading_legacy_metrics(configured_budget, monkeypatch):
    from fraudguard import resolution_agent as module
    budget = module.ResolutionBudget.create({"http_requests": 1, "reserved_http_requests": 1,
        "reserved_cost_usd": 0.05, "reported_cost_subtotal_usd": 0.0, "cost_complete": 0.0})
    assert budget.summary()["unknown_cost_exposure_usd"] == pytest.approx(0.05)
    assert budget.summary()["confirmed_cost_usd"] == 0


def test_resume_preserves_known_cost_and_converts_stale_pending_to_unknown(configured_budget):
    from fraudguard.resolution_agent import ResolutionBudget
    budget = ResolutionBudget.create({"http_requests": 2, "reserved_http_requests": 2,
        "reserved_cost_usd": 0.02, "confirmed_cost_usd": 0.001,
        "pending_reservations_usd": 0.004, "unknown_cost_exposure_usd": 0.015,
        "reported_cost_subtotal_usd": 0.001, "cost_complete": 0.0,
        "priced_invocations": 1, "final_synthesis_used": True})
    summary = budget.summary()
    assert summary["confirmed_cost_usd"] == pytest.approx(0.001)
    assert summary["unknown_cost_exposure_usd"] == pytest.approx(0.019)
    assert summary["pending_reservations_usd"] == 0
    assert summary["protected_synthesis_reserve_usd"] == 0
    assert summary["reserved_cost_usd"] == pytest.approx(0.020)


def test_complete_legacy_cost_releases_only_old_max_quote_overstatement():
    from fraudguard import resolution_agent as module
    prior = {"http_requests": 2, "reserved_http_requests": 2, "reserved_cost_usd": 0.028,
        "actual_cost_usd": 0.00173893, "reported_cost_subtotal_usd": 0.00173893,
        "cost_complete": 1.0, "priced_invocations": 2}
    budget = module.ResolutionBudget.create(prior)
    assert budget.summary()["confirmed_cost_usd"] == pytest.approx(0.00173893)
    assert budget.summary()["unknown_cost_exposure_usd"] == 0
    assert budget.summary()["reserved_cost_usd"] == pytest.approx(0.00173893)
