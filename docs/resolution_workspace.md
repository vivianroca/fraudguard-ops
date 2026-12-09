# Fraud Resolution Workspace

The Fraud Resolution Workspace is available in the isolated `fraudguard-f16-demo` environment. It displays persisted Shadow Mode recommendations and deterministic policy simulations. It does not close cases or change operational decisions.

## Open the workspace

1. Start the existing `fraudguard-f16-demo` Compose project using its `.env.f16demo` file and `docker-compose.f16-demo.yaml` overlay.
2. Open <http://127.0.0.1:5173>.
3. Sign in with the local analyst bearer credential configured in `.env.f16demo`. Do not paste or publish the credential in screenshots or reports.
4. Select **Fraud Resolution** in the left navigation.
5. Select one or more completed Operational Runs, then choose a persisted Resolution Run from the combined list. The analysis uses the Operational Run associated with the selected Resolution Run. To start a new Resolution Run, select exactly one Operational Run, choose a policy and **Deterministic** mode, confirm Shadow Mode, and use **Run Resolution**. This starts an authenticated experimental run; opening the page never starts one.

Generative Resolution is disabled in the current demo deployment. No LLM request is made by this workspace validation.

When enabled through its existing administrator-controlled process settings, Configuration independently controls `LIMITED` versus `ALL_ELIGIBLE`, the maximum selected cases in LIMITED mode, and batch size. Batches are sequential, use the same run-wide budget/deadline, and persist validated recommendations after each batch. Progress distinguishes eligible cases excluded by LIMITED scope from selected cases left unprocessed. `ALL_CASES` is unavailable because it would bypass selective escalation eligibility.

## Explore

- The workspace is one vertically scrolling view: **Overview**, **Recommendations**, **EDA**, **Group Comparison**, **Policy Simulation**, **AI Impact**, and the experimental human feedback ledger. Panel visibility can be adjusted in **Customize Workspace**; there are no Resolution tabs. The original J4 implementation was not present in readable local history, so this is a reconstruction of its integrated composition and interactions, not an exact restoration.
- Use the global filters to narrow the recommendation explorer and Copilot scope. Population charts continue to show full-run denominators unless the panel says otherwise.
- Score filtering uses **Score type** (Model or Rule) and **Score level**: Low `[0.00, 0.30)`, Medium `[0.30, 0.70)`, High `[0.70, 1.00]`, or All. Missing scores are not treated as zero. These are exploration bands, not operational thresholds.
- Select rows across pages, then assign selected cases to Group A or Group B. Choose **Compare Groups** to request the backend comparison; changing membership does not run it automatically.
- Select up to 50 recommended cases and choose **Review selected** to record experimental `ACCEPT`, `MODIFY`, or `REJECT` feedback. The confirmation dialog lists the exact selected aliases and persisted recommendations. `MODIFY` and `REJECT` require a reason. This is append-only feedback in Shadow Mode; it never changes Alert Management decisions or closes cases.
- Groups can also be built from the complete filtered population (up to the authorized 200-case comparison limit), renamed, swapped, cleared, or compared with the population complement. Groups are disjoint; an overlap is surfaced instead of silently removed.
- Open a case alias for the recommendation detail drawer. Evidence details are loaded separately from the compact paginated table.
- Policy Simulation compares profiles over the same authorized snapshot. A CUSTOM simulation is temporary and does not replace persisted recommendations.
- Copilot receives the scope shown in its context selector only after the analyst sends a question. Filter or selection changes do not send prompts.
- Collapse the application sidebar to icon navigation or collapse the Copilot panel; these are visual changes and keep the workspace mounted. Sidebar preference is local. Copilot continuation is held in the active workspace and sent only with the authenticated, authorized request; it is not written to browser preferences.
- Use **Customize Workspace** to open the controls and show or hide analytical panels. It is available before selecting a Resolution Run. Panel preferences are stored locally in the browser; authentication tokens are not stored in local storage.

Errors are presented according to status: 401 offers an explicit sign-in recovery, 403 reports insufficient permission, and feature-disabled, oversized-response, timeout, server, and availability errors do not silently clear authentication. Refresh invalidates API queries without reloading the page. Executive report downloads include the existing in-memory bearer credential.

## API and development

- Frontend: `http://127.0.0.1:5173`
- FastAPI: `http://127.0.0.1:18001`
- OpenAPI: `http://127.0.0.1:18001/docs`
- Reproducible browser capture: `node frontend/scripts/capture_f16j4_fix.mjs` (offline continuity responses are explicitly synthetic; it does not call the LLM or MCP).

The historical continuity capture scripts under `frontend/scripts/` target earlier tabbed builds and are not acceptance evidence for the integrated reconstruction. Do not treat their screenshots as proof of the current layout.

AI Governance and Configuration are separate administrator-only pages. See [F16 final operations](f16-final-operations.md) for their source tables, roles and privacy boundaries. Resolution execution ceilings are administrator-editable, versioned and apply to new runs; Investigator limits remain separate.

Only stop the demo environment using its explicit project name, `fraudguard-f16-demo`. Do not run Compose commands without the project and demo overlay when intending to manage this environment.
