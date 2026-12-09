"""Read-only, privacy-minimized AI governance aggregations over persisted ledgers."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import MetaData, Table, and_, case, func, inspect, select


# Descriptions are checked against the registered MCP functions and their contracts in
# mcp_server.py. Unknown future tools remain visible with an explicit uncatalogued label.
MCP_TOOL_CATALOG = {
    "get_selected_case_summaries": ("Selected case summaries", "Retrieve bounded summaries for cases already authorized in this investigation.", "Investigation"),
    "compare_selected_cases": ("Compare selected cases", "Compute deterministic comparisons over exactly the authorized selected cases.", "Statistical Analysis"),
    "get_selected_case_evidence": ("Selected case evidence", "Retrieve paginated evidence for the authorized case selection.", "Investigation"),
    "get_execution_summary": ("Execution summary", "Summarize persisted cases, scores, rules, transactions and review load for the authorized execution.", "Investigation"),
    "get_execution_case_details": ("Execution case details", "Read sanitized rule evidence for a small set of aliases disclosed by execution aggregates.", "Investigation"),
    "get_execution_priority_candidates": ("Priority candidates", "Identify bounded priority candidates from the authorized execution using persisted scores.", "Investigation"),
    "get_resolution_summary": ("Resolution summary", "Summarize persisted recommendations and outcomes for the authorized Resolution run.", "Resolution"),
    "get_resolution_candidates": ("Resolution candidates", "Retrieve recommendations matching a permitted action in the authorized Resolution run.", "Resolution"),
    "get_resolution_blockers": ("Resolution blockers", "Identify documented conditions that prevent or restrict resolution recommendations.", "Resolution"),
    "explain_resolution": ("Explain Resolution recommendation", "Read the evidence, proposal validation, residual risks and limitations for one in-scope recommendation.", "Resolution"),
    "get_resolution_distribution": ("Resolution distribution", "Summarize recommendation and validation distributions for the authorized Resolution run.", "Resolution"),
    "get_resolution_generative_impact": ("Generative impact", "Summarize validated generative proposal changes against deterministic recommendations.", "Resolution"),
    "compare_resolution_groups": ("Compare Resolution groups", "Compare disjoint authorized case groups descriptively by actions, origins, rules and residual risks.", "Resolution"),
    "compare_resolution_policies": ("Compare policy simulations", "Read a previously computed policy simulation over the same authorized source snapshot.", "Resolution"),
    "get_resolution_performance": ("Resolution performance", "Read persisted run performance, request, tool, token, cost and trace-correlation metrics.", "Resolution"),
    "get_risk_group_profile": ("Risk group profile", "Summarize persisted profile metrics for an authorized risk group.", "Statistical Analysis"),
    "compare_risk_groups": ("Compare risk groups", "Compare complete authorized risk groups across selected persisted score, rule, category, priority, review and coverage dimensions.", "Statistical Analysis"),
    "get_common_rule_patterns": ("Common rule patterns", "Find frequent and common rule patterns in the selected authorized population.", "Statistical Analysis"),
    "get_rule_cooccurrence": ("Rule co-occurrence", "Measure persisted rule co-occurrence within the authorized population.", "Statistical Analysis"),
    "get_score_distribution": ("Score distribution", "Analyze the persisted statistical distribution of model or rule scores.", "Statistical Analysis"),
    "get_case": ("Case summary", "Read the authorized case summary without expanding the investigation scope.", "Investigation"),
    "get_case_evidence": ("Case evidence", "Retrieve evidence supporting risk signals for an authorized individual case.", "Investigation"),
    "get_behavior_profile": ("Behavior profile", "Read a compatible persisted Fraud DNA behavioral profile.", "Fraud DNA"),
    "get_behavior_changes": ("Behavior changes", "Read persisted behavioral changes relative to a compatible Fraud DNA profile.", "Fraud DNA"),
    "get_network_metrics": ("Network metrics", "Read available graph metrics for the authorized entity and compatible snapshot.", "Network Intelligence"),
    "get_shared_entities": ("Shared entities", "Retrieve permitted shared-entity evidence from the compatible network snapshot.", "Network Intelligence"),
    "get_entity_neighborhood": ("Entity neighborhood", "Read a bounded neighborhood from the compatible Fraud Network snapshot.", "Network Intelligence"),
    "get_community": ("Network community", "Read the persisted community assignment for the authorized entity.", "Network Intelligence"),
    "find_relationship_path": ("Find relationship path", "Find a bounded path between two authorized aliases in the compatible network snapshot.", "Network Intelligence"),
    "get_data_availability": ("Data availability", "Report which authorized evidence sources and snapshots are available in this session.", "Data Availability"),
    "search_fraud_memory": ("Search Fraud Memory", "Retrieve relevant authorized documentary knowledge through local Fraud Memory.", "Fraud Memory"),
}


def _tool_metadata(name):
    item = MCP_TOOL_CATALOG.get(name)
    return {"technical_name": name, "display_name": item[0] if item else name,
            "description": item[1] if item else "No verified functional description is catalogued.",
            "domain": item[2] if item else "Uncatalogued", "tool_type": "MCP read-only tool",
            "access_mode": "Read only"}


def _tables(engine):
    names = set(inspect(engine).get_table_names())
    metadata = MetaData()
    result = {}
    for name in ("investigations", "investigator_tool_calls", "investigator_http_requests",
                 "investigator_budget_sessions", "resolution_human_reviews", "resolution_runs",
                 "resolution_execution_events", "configuration_versions"):
        if name in names:
            result[name] = Table(name, metadata, autoload_with=engine)
    return result


def _cutoff(period: str) -> str | None:
    days = {"24h": 1, "7d": 7, "30d": 30}.get(period)
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat() if days else None


def _filtered_investigations(table, *, cutoff, model, status):
    conditions = []
    if cutoff:
        conditions.append(table.c.started_at >= cutoff)
    if model:
        conditions.append(table.c.effective_model == model)
    if status:
        conditions.append(table.c.result_status == status)
    return and_(*conditions) if conditions else None


def _resolution_governance(conn, tables, cutoff):
    """Resolution execution-level telemetry; independent of Investigator turn filters."""
    if "resolution_runs" not in tables:
        return {"status": "UNAVAILABLE", "reason": "resolution_run_telemetry_not_available"}
    runs = tables["resolution_runs"]
    stmt = select(runs.c.status, runs.c.started_at, runs.c.eligible_cases,
        runs.c.processed_cases, runs.c.recommendation_count, runs.c.performance_metrics_json,
        runs.c.config_version)
    if cutoff:
        stmt = stmt.where(runs.c.started_at >= cutoff)
    rows = conn.execute(stmt).mappings().all()
    known_configuration_versions = set()
    if "configuration_versions" in tables:
        known_configuration_versions = {row[0] for row in conn.execute(
            select(tables["configuration_versions"].c.version_id))}
    states, configuration_versions = {}, {}
    totals = {key: 0.0 for key in ("http_requests", "logical_calls", "tool_calls",
        "prompt_tokens", "completion_tokens", "reasoning_tokens", "selected_cases",
        "completed_cases", "eligible_cases", "intentionally_unselected_cases",
        "selected_not_processed_cases", "total_batches", "completed_batches",
        "ai_enriched", "ai_revised", "ai_rejected", "ai_unavailable")}
    total_population_cases = 0
    latencies, confirmed_costs, known_cost_runs, unknown_cost_runs = [], 0.0, 0, 0
    budget_totals = {key: 0.0 for key in ("pending_reservations_usd",
        "unknown_cost_exposure_usd", "protected_synthesis_reserve_usd", "available_budget_usd")}
    budget_runs = 0
    for row in rows:
        if isinstance(row["eligible_cases"], int) and row["eligible_cases"] >= 0:
            total_population_cases += row["eligible_cases"]
        state = row["status"] or "UNKNOWN"
        states[state] = states.get(state, 0) + 1
        config_version = row["config_version"]
        if config_version not in known_configuration_versions:
            config_version = "LEGACY_OR_UNKNOWN"
        configuration_versions[config_version] = configuration_versions.get(config_version, 0) + 1
        metrics = json.loads(row["performance_metrics_json"] or "{}")
        confirmed = metrics.get("confirmed_cost_usd")
        if isinstance(confirmed, (int, float)) and confirmed >= 0:
            confirmed_costs += confirmed
            known_cost_runs += 1
        else:
            cost = metrics.get("actual_cost_usd", metrics.get("cost_usd"))
            if metrics.get("cost_complete") and isinstance(cost, (int, float)):
                confirmed_costs += cost
                known_cost_runs += 1
        accounting_present = any(key in metrics for key in budget_totals)
        if accounting_present:
            budget_runs += 1
            for key in budget_totals:
                value = metrics.get(key)
                if isinstance(value, (int, float)) and value >= 0:
                    budget_totals[key] += value
        for metric in ("http_requests", "logical_calls", "tool_calls", "prompt_tokens",
                       "completion_tokens", "reasoning_tokens"):
            value = metrics.get(metric)
            if isinstance(value, (int, float)):
                totals[metric] += value
        mapping = {"selected_cases": "planner_cases_selected", "completed_cases": "planner_cases_completed",
            "eligible_cases": "eligible_cases",
            "intentionally_unselected_cases": "intentionally_unselected_cases",
            "selected_not_processed_cases": "planner_cases_not_fully_investigated",
            "total_batches": "total_batches", "completed_batches": "completed_batches",
            "ai_enriched": "recommendation_origin_count_generative_enriched",
            "ai_revised": "recommendation_origin_count_generative_action_changed",
            "ai_rejected": "recommendation_origin_count_generative_rejected",
            "ai_unavailable": "recommendation_origin_count_generative_unavailable"}
        for dest, source in mapping.items():
            value = metrics.get(source)
            if isinstance(value, (int, float)):
                totals[dest] += value
        elapsed = metrics.get("elapsed_ms")
        if isinstance(elapsed, (int, float)):
            latencies.append(elapsed)
        if not metrics.get("cost_complete"):
            unknown_cost_runs += 1
    event_counts = {}
    recent_failures = []
    if "resolution_execution_events" in tables:
        events = tables["resolution_execution_events"]
        event_stmt = select(events.c.event_name, func.count()).group_by(events.c.event_name)
        if cutoff:
            event_stmt = event_stmt.where(events.c.occurred_at >= cutoff)
        event_counts = {name: count for name, count in conn.execute(event_stmt)}
        failure_stmt = select(events.c.event_name, events.c.occurred_at,
            events.c.resolution_run_id, events.c.operational_run_id, events.c.payload_json).where(
                events.c.event_name.in_(("planner_failed", "final_synthesis_failed")))
        if cutoff:
            failure_stmt = failure_stmt.where(events.c.occurred_at >= cutoff)
        for row in conn.execute(failure_stmt.order_by(events.c.occurred_at.desc()).limit(20)).mappings():
            payload = json.loads(row["payload_json"] or "{}")
            recent_failures.append({"event": row["event_name"], "occurred_at": row["occurred_at"],
                "resolution_run_id": row["resolution_run_id"], "operational_run_id": row["operational_run_id"],
                "batch_id": payload.get("batch_id"), "stage": payload.get("stage"),
                "iteration": payload.get("iteration"), "case_count": payload.get("case_count"),
                "error_type": payload.get("error_type"),
                "original_exception_type": payload.get("original_exception_type"),
                "reason_code": payload.get("reason_code"), "finish_reason": payload.get("finish_reason"),
                "parsing_status": payload.get("parsing_status"),
                "schema_validation_status": payload.get("schema_validation_status"),
                "contract_error_locations": payload.get("contract_error_locations", []),
                "model": payload.get("model"), "provider": payload.get("provider"),
                "trace_id": payload.get("trace_id")})
    return {"status": "AVAILABLE", "granularity": "one persisted Resolution Run",
        "run_count": len(rows), "run_status": states,
        "configuration_versions": configuration_versions,
        "configuration_version_coverage": {"known": len(rows) - configuration_versions.get("LEGACY_OR_UNKNOWN", 0),
            "unknown_or_legacy": configuration_versions.get("LEGACY_OR_UNKNOWN", 0),
            "denominator": len(rows)},
        "total_population_cases": total_population_cases,
        "selected_cases": int(totals["selected_cases"]), "completed_cases": int(totals["completed_cases"]),
        "eligible_cases": int(totals["eligible_cases"]),
        "intentionally_unselected_cases": int(totals["intentionally_unselected_cases"]),
        "selected_not_processed_cases": int(totals["selected_not_processed_cases"]),
        "total_batches": int(totals["total_batches"]),
        "completed_batches": int(totals["completed_batches"]),
        "ai_enriched": int(totals["ai_enriched"]), "ai_revised": int(totals["ai_revised"]),
        "ai_rejected": int(totals["ai_rejected"]), "ai_unavailable": int(totals["ai_unavailable"]),
        "http_requests": int(totals["http_requests"]), "logical_calls": int(totals["logical_calls"]),
        "tool_calls": int(totals["tool_calls"]), "input_tokens": int(totals["prompt_tokens"]),
        "output_tokens": int(totals["completion_tokens"]),
        "reasoning_tokens": int(totals["reasoning_tokens"]),
        "confirmed_cost_usd": confirmed_costs if known_cost_runs else None,
        "runs_with_known_cost": known_cost_runs, "runs_with_unknown_cost": unknown_cost_runs,
        "budget_accounting": {"status": "AVAILABLE" if budget_runs else "LEGACY_OR_UNKNOWN",
            "granularity": "sum of independently bounded Resolution Runs",
            "runs_with_accounting": budget_runs, "denominator": len(rows),
            "confirmed_cost_usd": confirmed_costs if known_cost_runs else None,
            **budget_totals},
        "elapsed_ms_mean": sum(latencies) / len(latencies) if latencies else None,
        "latency_run_sample_n": len(latencies), "execution_events": event_counts,
        "recent_failures": recent_failures,
        "filters_applied": {"period": True, "investigator_model": False, "investigator_status": False},
        "denominators": {"selected_cases": "planner cases selected across runs",
            "total_population_cases": "operational cases in each Resolution Run, summed across runs",
            "completed_cases": "planner cases completed across runs",
            "eligible_cases": "policy-eligible cases across runs; not the total operational population",
            "intentionally_unselected_cases": "eligible cases excluded by LIMITED selection mode",
            "selected_not_processed_cases": "selected cases without completed Planner validation",
            "calls": "persisted per-run HTTP/logical/tool counters",
            "tokens": "persisted run token totals; not Investigator turns"}}


def governance_summary(engine, *, period="30d", model=None, status=None):
    """Compute population-wide KPIs; details are separately paginated."""
    tables = _tables(engine)
    if "investigations" not in tables:
        return {"status": "UNAVAILABLE", "reason": "investigation_telemetry_not_available",
                "updated_at": datetime.now(timezone.utc).isoformat(), "sources": []}
    inv = tables["investigations"]
    where = _filtered_investigations(inv, cutoff=_cutoff(period), model=model, status=status)
    with engine.connect() as conn:
        known_cost = and_(inv.c.cost_complete.is_(True), inv.c.cost_usd.is_not(None))
        stmt = select(func.count().label("n"), func.avg(inv.c.latency_ms).label("avg_latency"),
                      func.max(inv.c.latency_ms).label("max_latency"),
                      func.sum(inv.c.input_tokens).label("input_tokens"),
                      func.sum(case((inv.c.input_tokens.is_not(None), 1), else_=0)).label("input_token_n"),
                      func.sum(inv.c.output_tokens).label("output_tokens"),
                      func.sum(case((inv.c.output_tokens.is_not(None), 1), else_=0)).label("output_token_n"),
                      func.sum(inv.c.reasoning_tokens).label("reasoning_tokens"),
                      func.sum(case((inv.c.reasoning_tokens.is_not(None), 1), else_=0)).label("reasoning_token_n"),
                      func.sum(inv.c.logical_calls).label("logical_calls"),
                      func.sum(inv.c.http_requests).label("http_requests"),
                      func.sum(inv.c.tool_calls).label("tool_calls"),
                      func.sum(case((known_cost, inv.c.cost_usd), else_=None)).label("confirmed_cost"),
                      func.sum(case((known_cost, inv.c.cost_usd), else_=None)).label("known_cost_sum"),
                      func.sum(case((known_cost, 1), else_=0)).label("known_cost_n"),
                      func.sum(case((known_cost, 0), else_=1)).label("unknown_cost"))
        row = conn.execute(stmt.where(where) if where is not None else stmt).mappings().one()
        status_stmt = select(inv.c.result_status, func.count()).group_by(inv.c.result_status)
        status_stmt = status_stmt.where(where) if where is not None else status_stmt
        status_counts = {key or "UNKNOWN": count for key, count in conn.execute(status_stmt)}
        latencies = select(inv.c.latency_ms).where(inv.c.latency_ms.is_not(None))
        if where is not None:
            latencies = latencies.where(where)
        ordered = [value for (value,) in conn.execute(latencies.order_by(inv.c.latency_ms))]
        median = ((ordered[(len(ordered) - 1) // 2] + ordered[len(ordered) // 2]) / 2
                  if ordered else None)
        p95 = ordered[max(0, int(len(ordered) * .95 + .999999) - 1)] if ordered else None
        tool_counts = {}
        tool_rows = []
        if "investigator_tool_calls" in tables:
            tc = tables["investigator_tool_calls"]
            join_stmt = select(tc.c.requested_tool, tc.c.status, tc.c.reason, func.count(),
                               func.sum(case((tc.c.executed_tool.is_not(None), 1), else_=0)),
                               func.sum(tc.c.latency_ms), func.count(tc.c.latency_ms)).select_from(
                tc.join(inv, tc.c.investigation_id == inv.c.investigation_id)).group_by(
                    tc.c.requested_tool, tc.c.status, tc.c.reason)
            if where is not None:
                join_stmt = join_stmt.where(where)
            grouped = {}
            for name, state, reason, count, executions, latency_sum, latency_n in conn.execute(join_stmt):
                item = grouped.setdefault(name, {**_tool_metadata(name), "requests": 0,
                    "executions": 0, "states": {}, "reasons": {},
                    "_duration_sum": 0, "_duration_n": 0, "duration_ms_mean": None})
                item["requests"] += count
                item["states"][state or "UNKNOWN"] = item["states"].get(state or "UNKNOWN", 0) + count
                if reason:
                    item["reasons"][reason] = item["reasons"].get(reason, 0) + count
                item["executions"] += executions or 0
                if latency_sum is not None:
                    item["_duration_sum"] += latency_sum
                    item["_duration_n"] += latency_n or 0
                tool_counts[f"{name}:{state or 'UNKNOWN'}"] = tool_counts.get(f"{name}:{state or 'UNKNOWN'}", 0) + count
            tool_rows = sorted(grouped.values(), key=lambda x: (-x["requests"], x["technical_name"]))
            for item in tool_rows:
                item["duration_ms_mean"] = item.pop("_duration_sum") / item.pop("_duration_n") if item["_duration_n"] else None
        by_domain = {}
        for item in tool_rows:
            by_domain[item["domain"]] = by_domain.get(item["domain"], 0) + item["requests"]
        budget = None
        if "investigator_budget_sessions" in tables:
            bs = tables["investigator_budget_sessions"]
            budget = conn.execute(select(func.sum(bs.c.budget_usd), func.sum(bs.c.spent_usd),
                func.sum(bs.c.reserved_usd))).one()
        review_counts = {}
        review_actions = {}
        review_daily = []
        if "resolution_human_reviews" in tables:
            reviews = tables["resolution_human_reviews"]
            review_stmt = select(reviews.c.decision, func.count()).group_by(reviews.c.decision)
            review_where = None
            if period != "all":
                review_where = reviews.c.created_at >= _cutoff(period)
                review_stmt = review_stmt.where(review_where)
            review_counts = {decision: count for decision, count in conn.execute(review_stmt)}
            action_stmt = select(reviews.c.original_action, reviews.c.decision, func.count()).group_by(
                reviews.c.original_action, reviews.c.decision)
            timeline_day = func.substr(reviews.c.created_at, 1, 10)
            review_timeline_stmt = select(timeline_day, reviews.c.decision, func.count()).group_by(
                timeline_day, reviews.c.decision).order_by(timeline_day)
            if review_where is not None:
                action_stmt = action_stmt.where(review_where)
                review_timeline_stmt = review_timeline_stmt.where(review_where)
            review_actions = [{"original_action": action or "Unknown", "decision": decision or "Unknown", "count": count}
                              for action, decision, count in conn.execute(action_stmt)]
            timeline = {}
            for day_value, decision, count in conn.execute(review_timeline_stmt):
                timeline.setdefault(day_value, {})[decision or "Unknown"] = count
            review_daily = [{"date": day_value, "decisions": values} for day_value, values in timeline.items()]
        performance_by_model = _grouped(conn, inv, where, inv.c.effective_model)
        performance_by_provider = _grouped(conn, inv, where, inv.c.provider)
        daily = _daily(conn, inv, where)
        response_by_model = _status_group(conn, inv, where, inv.c.effective_model)
        response_by_provider = _status_group(conn, inv, where, inv.c.provider)
        response_daily = _status_daily(conn, inv, where)
        resolution = _resolution_governance(conn, tables, _cutoff(period))
    return {"status": "AVAILABLE", "period": period, "filters": {"model": model, "status": status},
        "updated_at": datetime.now(timezone.utc).isoformat(), "sources": [
            {"table": "investigations", "granularity": "one investigator turn", "coverage": "persisted rows"},
            {"table": "investigator_tool_calls", "granularity": "one requested/executed MCP call"},
            {"table": "investigator_budget_sessions", "granularity": "session ledger; not period-filtered"},
            {"table": "resolution_human_reviews", "granularity": "experimental feedback; not operational decisions"},
            {"table": "resolution_runs", "granularity": "one Resolution execution; distinct from Investigator turns"},
            {"table": "resolution_execution_events", "granularity": "sanitized planner, tool, validation, and transport events"}],
        "performance": {"investigations": row["n"], "latency_ms_mean": row["avg_latency"],
                        "latency_ms_median": median, "latency_ms_p95": p95,
                        "latency_ms_max": row["max_latency"],
                        "latency_sample_n": len(ordered)},
        "tokens": {"input": row["input_tokens"], "output": row["output_tokens"],
                   "reasoning": row["reasoning_tokens"], "input_sample_n": row["input_token_n"],
                   "output_sample_n": row["output_token_n"], "reasoning_sample_n": row["reasoning_token_n"],
                   "reasoning_note": "Stored separately; may be a subset of output."},
        "requests": {"logical": row["logical_calls"], "http": row["http_requests"],
                     "mcp_tool_calls": row["tool_calls"]},
        "cost": {"confirmed_usd": row["confirmed_cost"],
                 "average_per_known_investigation_usd": (row["known_cost_sum"] / row["known_cost_n"] if row["known_cost_n"] else None),
                 "investigations_with_known_cost": row["known_cost_n"],
                 "investigations_with_unknown_cost": row["unknown_cost"],
                 "session_budget_usd": budget[0] if budget else None,
                 "session_spent_usd": budget[1] if budget else None,
                 "session_reserved_usd": budget[2] if budget else None},
        "response_status": status_counts, "response_status_total": sum(status_counts.values()),
        "tool_status": tool_counts, "tools": tool_rows, "tool_domains": by_domain,
        "response_status_catalog": ["ANSWERED", "EVIDENCE_BACKED", "PARTIAL", "INSUFFICIENT", "CONVERSATIONAL", "OUT_OF_SCOPE"],
        "performance_by_model": performance_by_model,
        "performance_by_provider": performance_by_provider,
        "resolution": resolution,
        "response_status_by_model": response_by_model,
        "response_status_by_provider": response_by_provider,
        "response_status_daily": response_daily,
        "daily": daily,
        "experimental_human_feedback": review_counts,
        "human_review_actions": review_actions, "human_review_daily": review_daily,
        "limitations": ["No predictive accuracy metric is derived.",
            "Budget ledger totals are current session totals, not period filtered.",
            "Only persisted telemetry is included; missing values remain unknown.",
            "Planner and Synthesizer stage latency, cache tokens, conversation IDs, run links and trace IDs are not persisted in the investigated ledger."]}


def _grouped(conn, table, where, group_col):
    stmt = select(group_col, func.count(), func.avg(table.c.latency_ms)).group_by(group_col)
    if where is not None: stmt = stmt.where(where)
    return [{"name": name or "Unknown", "investigations": count, "latency_ms_mean": avg}
            for name, count, avg in conn.execute(stmt)]


def _status_group(conn, table, where, group_col):
    stmt = select(group_col, table.c.result_status, func.count()).group_by(group_col, table.c.result_status)
    if where is not None: stmt = stmt.where(where)
    grouped = {}
    for name, status, count in conn.execute(stmt):
        grouped.setdefault(name or "Unknown", {})[status or "UNKNOWN"] = count
    return [{"name": name, "statuses": statuses} for name, statuses in grouped.items()]


def _status_daily(conn, table, where):
    day = func.substr(table.c.started_at, 1, 10)
    stmt = select(day, table.c.result_status, func.count()).group_by(day, table.c.result_status).order_by(day)
    if where is not None: stmt = stmt.where(where)
    grouped = {}
    for date_value, status, count in conn.execute(stmt):
        grouped.setdefault(date_value, {})[status or "UNKNOWN"] = count
    return [{"date": date_value, "statuses": statuses} for date_value, statuses in grouped.items()]


def _daily(conn, table, where):
    # ISO timestamps sort lexically; date extraction is portable through substr for stored ISO strings.
    day = func.substr(table.c.started_at, 1, 10)
    stmt = select(day, func.count(), func.avg(table.c.latency_ms),
                  func.sum(case((and_(table.c.cost_complete.is_(True), table.c.cost_usd.is_not(None)), table.c.cost_usd), else_=None))).group_by(day).order_by(day)
    if where is not None: stmt = stmt.where(where)
    return [{"date": d, "investigations": n, "latency_ms_mean": latency, "confirmed_cost_usd": cost}
            for d, n, latency, cost in conn.execute(stmt)]


def governance_traces(engine, *, period="30d", model=None, status=None, limit=50, offset=0):
    from sqlalchemy import literal
    tables = _tables(engine)
    if "investigations" not in tables:
        return {"items": [], "total": 0, "status": "UNAVAILABLE"}
    inv = tables["investigations"]
    where = _filtered_investigations(inv, cutoff=_cutoff(period), model=model, status=status)
    with engine.connect() as conn:
        count_stmt = select(func.count()).select_from(inv)
        data_stmt = select(inv.c.investigation_id, inv.c.started_at, inv.c.finished_at, inv.c.status,
            inv.c.result_status, inv.c.response_mode, inv.c.llm_model, inv.c.effective_model,
            inv.c.provider, inv.c.latency_ms, inv.c.input_tokens, inv.c.output_tokens,
            inv.c.reasoning_tokens, inv.c.cost_usd, inv.c.cost_complete, inv.c.logical_calls,
        inv.c.http_requests, inv.c.tool_calls,
        (inv.c.configuration_version if "configuration_version" in inv.c else
         literal(None).label("configuration_version")))
        if where is not None:
            count_stmt = count_stmt.where(where)
            data_stmt = data_stmt.where(where)
        total = conn.execute(count_stmt).scalar_one()
        rows = conn.execute(data_stmt.order_by(inv.c.started_at.desc()).limit(limit).offset(offset)).mappings()
        items = [dict(row) for row in rows]
    return {"status": "AVAILABLE", "items": items, "total": total, "limit": limit,
            "offset": offset, "period": period,
            "privacy": "Case aliases, prompts, arguments, evidence contents, and private reasoning are omitted."}
