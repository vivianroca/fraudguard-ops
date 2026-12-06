# Frontend API contracts

The frontend calls the same-origin `/api` proxy configured by nginx. Bearer credentials are held in JavaScript memory only. The backend remains responsible for role checks and all business decisions.

| UI area | Method and route | Role / flag | Data displayed or action | Availability in F16 demo |
|---|---|---|---|---|
| Sign-in | `GET /metricas` | Analyst or administrator | Credential check; token never persisted by the browser | Available; anonymous request returns 401 |
| Overview | `GET /health`, `GET /metricas`, `GET /alertas?limite=8` | Health is public; metrics and alerts require analyst/admin | Live service health, persisted counts, categories, recent runs | Available; health can say `degradado` while LLM is deliberately disabled; DB/API status is shown separately |
| Alert inbox | `GET /bandeja` | Analyst/admin | Synthetic cut inbox | Available |
| Process cut | `POST /cortes` multipart CSV; `POST /cortes/bandeja/{archivo}` | Authenticated route | Validates and processes CSV through existing pipeline | Available; synthetic demo data only |
| Case queue/detail | `GET /alertas`, `GET /alertas/{run_id}` | Analyst/admin | Case category, priority, scores, rule evidence, HITL state | Available; API response is rendered without browser-side scoring |
| Human review | `POST /alertas/{run_id}/revision` | Analyst/admin; backend derives analyst identity | Approved/corrected human decisions with optional comment | Available; one review closes the run and cannot be replaced |
| Executive report | `GET /alertas/{run_id}/informe` | Analyst/admin | Existing report as plain text | Available when the run has a report |
| Fraud DNA | `GET /fraud-dna/profiles`, `GET /fraud-dna/profiles/{snapshot_id}` | Analyst/admin; `FRAUDGUARD_DNA_ENABLED=on` in demo | Persisted snapshots, states, windows, source/version, metrics and limitations | Available; read-only, aliases only |
| Fraud Network | `GET /fraud-network/snapshots`, `GET /fraud-network/snapshots/{snapshot_id}` | Analyst/admin; `FRAUDGUARD_NETWORK_ENABLED=on` in demo | Authorized graph nodes/edges, snapshot metadata, structural metrics and evidence | Available; read-only aliases; shared links do not mean fraud |
| Investigator scope | `GET /investigations/availability?run_id=…&case_ref=CASE-####` | Analyst/admin | Run-scoped source availability, sanitized lineage/as-of limitation codes, and suggested questions | Available; the alias is checked against a completed run; no provider call |
| Investigator | `POST /investigations` with `run_id`, `case_ref`, `question` | Analyst/admin; `FRAUDGUARD_INVESTIGATOR_ENABLED=on` in demo | Autonomous MCP tool planning, verified findings, response mode and bounded telemetry | UI is enabled; live requests are blocked until the local OpenRouter key is configured; no request is sent automatically |
| Fraud Memory | `POST /fraud-memory/search` | Analyst/admin; `FRAUDGUARD_RAG_ENABLED=on`; lexical strategy | Search results, references, source/version/provenance, retrieval score and limitation | Available; lexical mode only. Semantic-only remains experimental; scores are not fraud probabilities |
| Audit | `GET /auditoria/{run_id}` | Analyst/admin | Sanitized agent steps, LLM/HTTP telemetry, decisions | Available; response allowlists fields and excludes prompts/raw bodies |
| Model reload | `POST /modelo/recargar` | Administrator | Existing model reload operation | Not exposed in this frontend |
| Airflow metrics | `POST /metricas/registrar` | Airflow service or administrator | Existing service-only metrics write | Not exposed in this frontend |

## Data contracts and boundaries

- The UI does not calculate Fraud DNA metrics, graph metrics, case scores, classifications, or HITL decisions.
- Case identifiers are rendered as server-issued run-local `CASE-####` references. Investigator never accepts a case database ID from the browser or model.
- The Investigator request accepts 12–32 lowercase hexadecimal run IDs and a `CASE-####` alias; the backend independently resolves the alias within that completed execution.
- Investigator source availability does not imply source compatibility. Fraud DNA and Fraud Network remain unavailable unless lineage, pseudonymization namespace/key version, and strict as-of conditions match.
- Investigator response modes are `GENERATED_VERIFIED`, `DETERMINISTIC_VERIFIED`, and `INSUFFICIENT`. The current structured model contract selects evidence references and the local renderer creates the answer, so successful current responses are `DETERMINISTIC_VERIFIED`.
- The demo persists a USD 0.10 cumulative Investigator session ledger and reserves up to USD 0.02 before each investigation; API recreation does not reset it.
- Graph and profile identifiers in the UI are authorized snapshot references and entity aliases, not persistent customer identifiers.
- Fraud Memory documents are rendered as text. Retrieved text is not treated as a verified customer fact or executable instruction.
- `GET /health` may report `degradado` because LLM is disabled. This is expected for deterministic demo mode; API and database health are reported separately.
- MLflow and Airflow links open the loopback-only demo services. Both Airflow DAGs remain paused.
