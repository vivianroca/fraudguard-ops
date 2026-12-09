# FraudGuard frontend demo

This isolated demo is intended for macOS with Docker Desktop. Its Compose project is `fraudguard-f16-demo`; it uses project-specific volumes and does not attach to the persistent FraudGuard database or volumes.

## Start

From the repository root, create the local demo credentials if they do not already exist, then start the demo:

```sh
python3 scripts/prepare_f16_demo.py
docker compose -p fraudguard-f16-demo --env-file .env.f16demo -f docker-compose.yaml -f docker-compose.f16-demo.yaml up -d --build
```

The credential file is local, ignored by Git, and created with owner-only permissions. Do not copy its values into documentation, screenshots, or support messages. The browser holds the analyst bearer token in memory for the current tab only.

Open:

| Service | URL | Notes |
|---|---|---|
| React frontend | <http://127.0.0.1:5173> | Authenticate using `FRAUDGUARD_API_TOKEN_ANALISTA` from the local `.env.f16demo` file. |
| FastAPI | <http://127.0.0.1:18001/docs> | API documentation; authenticated routes require a bearer token. |
| Airflow | <http://127.0.0.1:18080> | Both DAGs are initialized paused. |
| MLflow | <http://127.0.0.1:15002> | Demo experiment tracking. |
| Operational PostgreSQL | `127.0.0.1:15433` | Published only on loopback for local inspection. |
| Fraud Memory PostgreSQL | Not published | Internal Compose network only. |

The Audit & Monitoring link to FastAPI Docs is compiled from `FRAUDGUARD_API_DOCS_URL` (default for
this demo: `http://127.0.0.1:18001/docs`). Set it in the Compose environment when the API is exposed
under a different host or port; it opens Swagger UI in a new tab.

The demo uses synthetic processing. `.env.f16demo` is the persistent source for demo credentials and LLM mode. The demo is configured with `FRAUDGUARD_LLM=on` so an authenticated administrator can select Generative Resolution; this does not start a run or issue an inference. Resolution remains Shadow Mode and the API enforces the administrator role. To disable all provider requests for safety, set `FRAUDGUARD_LLM=off` in `.env.f16demo` and recreate only the API service with the Compose command above; the UI will then expose deterministic mode. Fraud DNA, Fraud Network, Fraud Memory, and Investigator have separate demo-only flags and isolated data. Investigator can make provider requests only after an analyst submits a question and only when the demo's local OpenRouter credential is configured; its budgets and live limitations are documented in [docs/investigator_copilot.md](investigator_copilot.md). The interface reports unavailable or insufficient evidence rather than fabricating a result.

The first image build downloads the pinned local embedding model `intfloat/multilingual-e5-small` at revision `614241f622f53c4eeff9890bdc4f31cfecc418b3` (384 dimensions) into the demo's `cache_modelo` volume. Encoding runs locally on CPU. The model is used for the isolated Fraud Memory index; lexical retrieval is the operational search strategy. No document is sent to an embedding provider.

Fraud DNA (`synthetic-fraud-dna-*`) and Fraud Network (`fraud-network-structural-fixture`) remain separate synthetic sources with their own namespaces and provenance. The frontend does not join or imply that the entities in these snapshots are the same.

## Stop while preserving demo data

Stop only this Compose project and preserve its volumes:

```sh
docker compose -p fraudguard-f16-demo --env-file .env.f16demo -f docker-compose.yaml -f docker-compose.f16-demo.yaml down
```

To restart, run the `up -d --build` command above. These instructions intentionally do not remove volumes. Do not use `down -v` if you want to preserve the demonstration data.

## Reproduce the synthetic fixtures

The initial Compose startup applies the additive F12–F15 schema setup to the isolated demo databases, indexes the versioned local Fraud Memory corpus, and seeds the versioned synthetic Fraud DNA and Fraud Network fixtures. Re-running the fixture seed is idempotent. The existing demo CSV/report source remains separate and unchanged.

To run the sanitized API smoke check locally (it reads the analyst token into process memory and prints only status/count summaries):

```sh
node scripts/validate_f16_demo.mjs
```

For a read-only health, snapshot, and human-review aggregate check:

```sh
node scripts/verify_f16_readonly.mjs
```

To refresh product screenshots in a local Chrome installation, run `node frontend/scripts/capture_screenshots.mjs`. It is read-only by default. Set `F16_UPLOAD_SYNTHETIC=1` only when you explicitly want it to upload the packaged synthetic CSV and create another demo run.

The human review endpoint closes review for a whole run; unselected cases are bulk approved according to the existing API contract. Use the UI warning and review the displayed case evidence before submitting.

Investigator Copilot configuration, source availability, budgets, and usage are documented in [investigator_copilot.md](investigator_copilot.md).
