# F16 product screenshots

Screenshots in this directory are captured from the running local F16 product using a real browser and synthetic demo data. They are not mockups. Case IDs are presented as run-local aliases. The original `f16-investigator.png` records the pre-F16-C unavailable state; the updated integration capture is listed below.

| File | View | Evidence |
|---|---|---|
| `f16-overview.png` | Overview dashboard | Live demo API metrics, component state, run history |
| `f16-alert-management.png` | Alert management | Synthetic run, persisted cases, evidence and review status |
| `f16-fraud-dna.png` | Fraud DNA | Persisted behavioral snapshots and source/window metadata |
| `f16-fraud-network.png` | Fraud Network | Interactive graph snapshot and structural metrics |
| `f16-network-details.png` | Fraud Network details | Selected alias, relationships, edge time range and metrics |
| `f16-fraud-memory.png` | Fraud Memory | Lexical retrieval and document provenance |
| `f16-audit-monitoring.png` | Audit & monitoring | Sanitized execution ledger and local service links |
| `f16-investigator.png` | Investigator | Honest unavailable state and contract blocker |
| `investigator/f16c-investigator.png` | Investigator F16-C | Authenticated React → FastAPI case alias/source availability; OpenRouter key is absent, no inference was sent |
| `investigator/f16c-browser-validation.json` | Investigator F16-C browser evidence | Chrome/Playwright result, source states, zero inference requests and zero page errors |
| `f16_browser_validation.json` | Browser run summary | Viewport, authentication, screenshot count and page errors |

Any screenshot not yet present remains pending and must not be represented as captured evidence.
