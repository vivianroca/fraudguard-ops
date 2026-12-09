# FraudGuard frontend demo

This is the recommended academic demo for macOS with Docker Desktop or Linux with Docker Engine and Docker Compose v2. Its Compose project is `fraudguard-f16-demo`; project-scoped volumes keep its databases separate from the base Compose environment. The demo publishes services on loopback only.

## Start

From the repository root, create the local demo credentials if they do not already exist, then start the demo:

```sh
python3 scripts/prepare_environment.py
python3 scripts/prepare_f16_demo.py
docker compose -p fraudguard-f16-demo --env-file .env.f16demo -f docker-compose.yaml -f docker-compose.f16-demo.yaml up -d --build
```

The first script creates the `.env` required by the base Compose file; the second creates separate demo credentials in `.env.f16demo`. Both files are local, ignored by Git, and created with owner-only permissions. Do not copy their values into documentation, screenshots, or support messages. The browser holds the analyst bearer token in memory for the current tab only.

Open:

| Service | URL | Notes |
|---|---|---|
| React frontend | <http://127.0.0.1:5173> | Authenticate using `FRAUDGUARD_API_TOKEN_ANALISTA` from the local `.env.f16demo` file. |
| FastAPI | <http://127.0.0.1:18001/docs> | API documentation; authenticated routes require a bearer token. |
| Airflow | <http://127.0.0.1:18080> | Both DAGs are initialized paused. |
| MLflow | <http://127.0.0.1:15002> | Demo experiment tracking. |
| Operational PostgreSQL | `127.0.0.1:15433` | Published only on loopback for local inspection. |
| Fraud Memory PostgreSQL | Not published | Internal Compose network only. |

The generated `.env.f16demo` sets `FRAUDGUARD_LLM=off` and leaves `OPENROUTER_API_KEY` empty. A fresh installation therefore starts in deterministic mode and does not call an LLM. Airflow login is `admin`; its unique password is in the local environment file. New DAGs are paused. The first startup pulls Docker images and downloads the pinned local embedding model for Fraud Memory; this does not use OpenRouter.

Check startup from the repository root:

```sh
docker compose -p fraudguard-f16-demo --env-file .env.f16demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml ps
curl --fail http://127.0.0.1:18001/health
curl --fail http://127.0.0.1:18001/docs
curl --fail http://127.0.0.1:5173/
curl --fail http://127.0.0.1:15002/health
curl --fail http://127.0.0.1:18080/api/v2/monitor/health
docker compose -p fraudguard-f16-demo --env-file .env.f16demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml exec -T db \
  pg_isready -U fraudguard -d fraudguard
```

The Audit & Monitoring link to FastAPI Docs is compiled from `FRAUDGUARD_API_DOCS_URL` (default for
this demo: `http://127.0.0.1:18001/docs`). Set it in the Compose environment when the API is exposed
under a different host or port; it opens Swagger UI in a new tab.

The demo uses synthetic processing. `.env.f16demo` is the persistent source for demo credentials and LLM mode. To enable generative features, add your own OpenRouter key and explicitly set `FRAUDGUARD_LLM=on` in that local file, then recreate only the API service. This enables eligible features but does not initiate a run or inference. Generative Resolution is available only to administrators and remains in Shadow Mode; Investigator sends a request only after an analyst submits a question. Never commit or share the key. Setting `FRAUDGUARD_LLM=off` disables provider requests. Fraud DNA, Fraud Network, Fraud Memory, and Investigator also have separate feature flags and demo-only data. The interface reports unavailable or insufficient evidence rather than fabricating a result.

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

Human Review submits only the explicitly selected aliases shown in its confirmation dialog. Backend authorization, run scope, duplicate protection and atomicity are enforced server-side. In Shadow Mode, feedback is append-only experimental data and does not mutate operational cases or decisions.

Investigator Copilot configuration, source availability, budgets, and usage are documented in [investigator_copilot.md](investigator_copilot.md).
