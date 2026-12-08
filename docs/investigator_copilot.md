# Investigator Copilot (F16 demo)

Investigator is a read-only, case-scoped assistant in the isolated `fraudguard-f16-demo` environment. It uses autonomous OpenRouter tool selection and the local MCP stdio server. Its answers are rendered from validated tool evidence; the current contract selects references rather than generating free-form prose, so successful responses are labeled `DETERMINISTIC_VERIFIED`. Invalid, out-of-scope, or unsupported requests remain `INSUFFICIENT`.

## Access and configuration

- Frontend: `http://127.0.0.1:5173`.
- API: `http://127.0.0.1:18001`.
- Sign in through the existing analyst login. The browser keeps the bearer credential in memory only.
- The demo Compose override enables Investigator while keeping `FRAUDGUARD_LLM=off` for the four operational agents.
- Model: `deepseek/deepseek-v4.1-flash-1017`.
- The OpenRouter key belongs only in the ignored local `.env.f16demo`; never add it to the frontend or repository. Recreate only the demo API after manual configuration:

```sh
docker compose --env-file .env.f16demo -p fraudguard-f16-demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml \
  up -d --no-deps api
```

The UI never reads or receives the key. In the current demo container the key is configured (presence checked without exposing its value); `FRAUDGUARD_LLM=off` still disables the four operational agents. Investigator has a separate enable flag and uses the key only after an analyst submits a question.

## Use

1. Open **Investigator** and select a completed execution.
2. Select the server-issued `CASE-####` alias shown with the operational category and priority.
3. Review the available sources, lineage/as-of limitations, and suggested questions.
4. Enter a question or choose a suggestion. The backend independently resolves the run and alias and enforces analyst/admin authorization.
5. Review status, response mode, tools, evidence references, source facts, limitations, token/cost telemetry, and latency.

Conversation history exists only in the current tab and is cleared when the run or case changes. No case-row database ID or persistent entity ID is sent by the frontend.

## F16-C3 historical workspace and compare mode

This section describes the prior C3 interface. Its separate Single case / Compare cases controls were superseded by the unified F16-C4 workspace below.

The Investigator page is a chat-first workspace. The message history scrolls independently of the composer; the composer remains visible, and **Expand chat** opens a full-screen workspace. Evidence, MCP tools/limitations, and telemetry are collapsed until opened. Message text uses a larger, high-contrast reading size.

Execution selection stays single-run. Search supports filename, processing date, and run ID; repeated processing of the same file is labeled. The selection is retained while moving between pages in the current tab. Selecting a run does not process it.

**Single case** preserves the existing `POST /investigations` request. **Compare cases** supports 2–20 aliases from the currently selected execution, with alias search, category/priority/HITL filters, select-all-filtered, and clear-selection. `POST /investigations/compare` re-resolves every alias against the completed run server-side; a mixed-run, nonexistent, duplicate, or oversized selection is rejected. The frontend selection is not an authorization boundary.

The existing Investigator planner and MCP stdio server expose three additional read-only tools: `get_selected_case_summaries`, `compare_selected_cases`, and `get_selected_case_evidence`. The deterministic comparison summarizes persisted categories, priorities, model/rule scores, rule frequency and overlap, transaction counts, and HITL state. It reports case counts only; it does not infer unique-customer cardinality or cross-case device/card/profile links. The renderer accepts comparison findings only when the queried MCP result covers the exact authorized selection and its per-case references match the local catalog.

Conversation state is held in memory and isolated by execution, mode, and selected case set. Changing the selection opens a separate history. The demo High Capacity limits and persistent spend ledger are unchanged. No inference is sent automatically; a provider request is initiated only when the analyst submits a question.

The compare case cap is configurable with `FRAUDGUARD_INVESTIGATOR_MAX_COMPARE_CASES` (2–20, default 20). MCP response size remains bounded by the existing 8 KiB result limit. If a selection’s detailed evidence exceeds that bound, the tool reports a limit state rather than truncating silently.

## F16-C4 unified workspace and execution aggregates

The React page has one execution selector, one checkbox-based case selector, and one primary chat. It supports one or up to 20 selected aliases, or an explicit complete-execution scope. Filters are presentation aids; `POST /investigations/unified` re-resolves aliases against the selected completed run. Complete-run scope is resolved server-side and may exclude up to 20 explicitly unchecked aliases. No case can be selected from another run.

The Investigator selects read-only MCP tools autonomously. `get_execution_summary` returns compact deterministic distributions for the whole run; `get_execution_case_details` can retrieve at most three case records whose aliases appeared in a tool result during the same investigation. Raw execution rows are not sent as LLM input. Complete-run answers cite `RUN-EV-AGG-0001`; per-case evidence keeps its case-scoped references. Aggregates do not imply unique customers or relationships.

The active demo uses High Capacity bounds: 15 logical calls, 15 HTTP requests, 12 MCP calls, 15 planning iterations, 8,000 output tokens, 64,000 UTF-8 input bytes, 180 seconds, USD 0.25 per investigation, and USD 2.00 cumulative session budget. Concurrency remains one and automatic retries remain disabled. The conservative maximum-price estimate at the configured routing caps is USD 0.216 per investigation.

The persistent budget ledger reserves the full per-investigation cap before planning. Verified costs are charged at settlement and unused reservation is released. If emitted HTTP requests lack verified costs, the full reservation is charged conservatively; if no request was emitted, the reservation is released. Increasing the session cap preserves historical spend and records an additive row in `investigator_budget_adjustments`. The Investigator budget endpoint is authenticated and exposes available, reserved, and consumed amounts to the UI. Operational FraudGuard agents remain independent and `FRAUDGUARD_LLM=off`.

For rule questions, the deterministic renderer may answer from the case evidence tool and the current `config/rules.json` rule-name catalog, even if the planner abstains. It lists only persisted rule IDs/evidence and labels. Missing definitions produce a partial answer. An actual scope violation, unverified reference, or invented reference still blocks deterministic recovery. Repeated tool calls and exhausted planning/tool budgets are recorded as planning limitations, not mislabeled as authorization violations.

F16-C4 live acceptance used three synthetic investigations against run `5584a7720b46`. The single-case, five-case, and full-run queries each reached the 15-request/15-iteration ceiling and returned `INSUFFICIENT`, even though pertinent MCP results were available. The persisted tools were respectively case evidence; selected-case comparison; and the full-run aggregate. Provider responses repeatedly ended with `finish_reason=stop` and did not produce a validated final tool contract. Before C4, plain-text planner output became an empty plan and triggered another provider call; a generic invalid-final limitation then blocked the deterministic renderer. The C4 correction treats unstructured text only as a terminal signal, discards its prose, and permits a local answer only from a pertinent, complete, reference-verified tool result. Unknown references and scope violations remain blocking. Offline coverage passed after this correction, but no further live inference was authorized; the C4 live outcome remains a failed acceptance, not proof that the correction improves live responses.

After the three runs, the persistent ledger retained the earlier USD 0.10 spend and charged the three reported costs exactly: USD 0.00356223, USD 0.00488711, and USD 0.00310159. Session consumption was USD 0.11155093, with USD 1.88844907 available and no reservation outstanding. The cap increase to USD 2.00 is preserved in the additive adjustment audit table.

## Demo guardrails

| Limit | Demo value |
|---|---:|
| HTTP requests / logical model calls | 15 / 15 per investigation |
| MCP tool calls / planning iterations | 12 / 15 per investigation |
| Concurrency / retries / provider fallback | 1 / 0 / disabled |
| Deadline / output / request body | 180 s / 8,000 tokens / 64,000 UTF-8 bytes |
| Maximum reserved spend | USD 0.25 per investigation |
| Cumulative session budget | USD 2.00, persisted in demo PostgreSQL |

Each investigation reserves USD 0.25 before it can call the provider. The session ledger is keyed by a stable demo session ID and is not reset when the API container is recreated. Verified provider costs are charged and unused reservation is released. If provider cost is unavailable after an HTTP emission, the full reservation is charged conservatively. The LLM operational mode stays off; this configuration is independent of Investigator.

## Source availability

Case evidence and Fraud Memory are available for the selected F16 demo case. The currently selected operational run has no Fraud DNA profile or Fraud Network snapshot matching its source lineage, namespace/key version, and strict as-of time. The UI explains that absence; it does not link independent fixtures or treat missing history as risk.

## Stop only the demo services

To stop the demo UI and API while leaving databases and other projects untouched:

```sh
docker compose --env-file .env.f16demo -p fraudguard-f16-demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml stop frontend api
```

Do not use `down -v`; the demo volumes contain existing demonstration data. Airflow DAGs remain paused.

## F16-J3 Resolution exploration

`POST /investigations/unified` may optionally include `resolution_run_id` to let the existing planner inspect recommendations from an owner-authorized Resolution run that matches the same operational `run_id`. The Resolution identifier is included in the signed conversation scope. MCP tools are added only for that authorized context; otherwise the original catalog remains in effect. Their contracts and API routes are documented in [resolution_analytics.md](resolution_analytics.md).
