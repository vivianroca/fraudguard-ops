# Fraud Resolution Analytics (F16-J3)

Fraud Resolution remains an experimental, append-only recommendation module in mandatory Shadow Mode. These reads never alter operational categories, scores, priorities, HITL flags or analyst decisions.

## Authenticated API

All routes below require an analyst or administrator bearer credential and apply Resolution run ownership checks. A run is visible only while its operational execution remains available.

| Method and route | Purpose |
| --- | --- |
| `GET /resolution/runs` | Owner-scoped run listing; supports `operational_run_id`, `status`, pagination. |
| `GET /resolution/runs/{resolution_run_id}/analytics/summary` | Population, action distribution, deterministic/generative coverage, policy and validation counts. |
| `GET /resolution/runs/{resolution_run_id}/analytics/candidates` | Paginated exact filters: action, category, priority, model/rule score range, recommendation origin and proposal validation. |
| `GET /resolution/runs/{resolution_run_id}/analytics/recommendations/{CASE-####}` | Explain the stored recommendation, baseline, proposal, facts, evidence, contradictions, residual risk and gaps. |
| `GET /resolution/runs/{resolution_run_id}/analytics/blockers` | Separate proposal rejections, information limitations, residual risks and rule frequencies. |
| `GET /resolution/runs/{resolution_run_id}/analytics/distribution` | Score summaries and histograms by action, rule frequency and evidence-source coverage. |
| `GET /resolution/runs/{resolution_run_id}/analytics/compare?group_a=CASE-0001&group_a=CASE-0002` | Compare disjoint repeated `group_a` and optional `group_b` query aliases (max 200 each). |
| `GET /resolution/runs/{resolution_run_id}/analytics/policy-comparison` | Read-only STRICT/BALANCED/FLEXIBLE/CUSTOM simulation from the same source fingerprint; no persistence. |
| `GET /resolution/runs/{resolution_run_id}/analytics/generative-impact` | Accepted/rejected/unavailable proposals, changed actions, enrichment, and new cited references. |
| `GET /resolution/runs/{resolution_run_id}/analytics/performance` | Persisted run timing/usage metrics and trace correlation; unavailable fields remain absent/null. |

The pre-existing `GET /resolution/runs/{id}/summary`, recommendation list and detail routes remain compatible. Pagination max is 100 for API recommendations; analytic group comparison max is 200 aliases per group. Score summaries are descriptive, never calibrated fraud probabilities. Missing values are not imputed.

## Investigator Copilot

`POST /investigations/unified` accepts an optional `resolution_run_id`. When provided, the server verifies that the Resolution run belongs to the authenticated user (unless administrator), references the same operational run, and only exposes recommendations within the current case selection. The selected Resolution run is part of the signed conversation scope. Omitting it preserves the prior request contract and tool catalog.

The existing planner can select the following MCP tools when this context is authorized: `get_resolution_summary`, `get_resolution_candidates`, `explain_resolution`, `get_resolution_blockers`, `get_resolution_distribution`, `compare_resolution_groups`, `compare_resolution_policies`, `get_resolution_generative_impact`, and `get_resolution_performance`. MCP is read-only and returns opaque `RES-EV-*` references. Policy simulation is computed deterministically and no LLM is used by API analytics.

## F16-J4 view data

- **Overview:** analytics summary plus existing run summary.
- **Recommendations:** candidates page and recommendation detail endpoint.
- **Exploratory Data Analysis:** distribution endpoint.
- **Policy Simulation:** policy-comparison endpoint.
- **Generative Impact:** generative-impact endpoint.
- **Investigation Copilot:** existing unified investigation request with optional Resolution run context.

No endpoint starts or schedules a Resolution execution. F16-J4 may add a separately authorized manual trigger around the existing Resolution service; execution must remain Shadow Mode and require human decision.
