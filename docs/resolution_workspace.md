# Fraud Resolution Workspace

The Fraud Resolution Workspace is available in the isolated `fraudguard-f16-demo` environment. It displays persisted Shadow Mode recommendations and deterministic policy simulations. It does not close cases or change operational decisions.

## Open the workspace

1. Start the existing `fraudguard-f16-demo` Compose project using its `.env.f16demo` file and `docker-compose.f16-demo.yaml` overlay.
2. Open <http://127.0.0.1:5173>.
3. Sign in with the local analyst bearer credential configured in `.env.f16demo`. Do not paste or publish the credential in screenshots or reports.
4. Select **Fraud Resolution** in the left navigation.
5. Choose a completed Operational Run, then select an existing Resolution Run. If none exists, choose a policy and **Deterministic** mode, confirm Shadow Mode, and use **Run Resolution**. This starts an authenticated experimental run; opening the page never starts one.

Generative Resolution is disabled in the current demo deployment. No LLM request is made by this workspace validation.

## Explore

- The workspace has six persistent tabs: **Overview**, **Recommendations**, **EDA**, **Group Comparison**, **Policy Simulation**, and **AI Impact**. The selected operational and Resolution runs, filters, case selection, A/B groups, and Copilot state are owned above the tab content so switching tabs does not reset them.
- Use the global filters to narrow the recommendation explorer and Copilot scope. Population charts continue to show full-run denominators unless the panel says otherwise.
- Score filtering uses **Score type** (Model or Rule) and **Score level**: Low `[0.00, 0.30)`, Medium `[0.30, 0.70)`, High `[0.70, 1.00]`, or All. Missing scores are not treated as zero. These are exploration bands, not operational thresholds.
- Select rows across pages, then assign selected cases to Group A or Group B for backend comparison.
- Groups can also be built from the complete filtered population (up to the authorized 200-case comparison limit), renamed, swapped, cleared, or compared with the population complement. Groups are disjoint; an overlap is surfaced instead of silently removed.
- Open a case alias for the recommendation detail drawer. Evidence details are loaded separately from the compact paginated table.
- Policy Simulation compares profiles over the same authorized snapshot. A CUSTOM simulation is temporary and does not replace persisted recommendations.
- Copilot receives the scope shown in its context selector only after the analyst sends a question. Filter or selection changes do not send prompts.
- Collapse the application sidebar to icon navigation or collapse the Copilot panel; these are visual changes and keep the workspace mounted. Sidebar preference is local. Copilot continuation is held in the active workspace and sent only with the authenticated, authorized request; it is not written to browser preferences.
- Use **Customize Workspace** to show or hide analytical panels. Panel preferences are stored locally in the browser; authentication tokens are not stored in local storage.

Errors are presented according to status: 401 offers an explicit sign-in recovery, 403 reports insufficient permission, and feature-disabled, oversized-response, timeout, server, and availability errors do not silently clear authentication. Refresh invalidates API queries without reloading the page. Executive report downloads include the existing in-memory bearer credential.

## API and development

- Frontend: `http://127.0.0.1:5173`
- FastAPI: `http://127.0.0.1:18001`
- OpenAPI: `http://127.0.0.1:18001/docs`
- Reproducible browser capture: `node frontend/scripts/capture_f16j4_fix.mjs` (offline continuity responses are explicitly synthetic; it does not call the LLM or MCP).

The continuity capture reuses an existing completed run, intercepts Copilot requests with explicitly labelled synthetic responses, records `providerCalls: 0`, and writes screenshots under `docs/screenshots/resolution/f16j4_fix/`. It reads the local demo credential in memory for browser sign-in and never writes it to screenshots or reports.

Only stop the demo environment using its explicit project name, `fraudguard-f16-demo`. Do not run Compose commands without the project and demo overlay when intending to manage this environment.
