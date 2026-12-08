# Unified synthetic FraudGuard dataset v1.2

All records are synthetic. `events.csv`, `entities.csv`, `cuts/`, score inputs, and blocklists are agent-facing inputs. `evaluation_reserved/ground_truth.csv` is evaluator-only and must be opened only after recommendations have been finalized. No score is an output from trained HistGradientBoosting.

Generation (from the repository root; use a new output directory because overwrite is refused):

```sh
docker run --rm --network none -e PYTHONPATH=/workspace/src -v "$PWD:/workspace" -w /workspace fraudguard-f16-demo/api:1.0.0 python scripts/generate_unified_synthetic_dataset.py --output data/synthetic/unified_fraud_v1_2_repro --seed 20261207 --days 600
```

Offline integrated validation:

```sh
docker run --rm --network none -e PYTHONPATH=/workspace/src -e FRAUDGUARD_LLM=off -e OPENROUTER_API_KEY= -v "$PWD:/workspace" -w /workspace fraudguard-f16-demo/api:1.0.0 python scripts/validate_unified_synthetic_dataset.py --dataset data/synthetic/unified_fraud_v1_2
```

The full manifest records source lineage, seed, temporal coverage, cohort sizes, contract versions and SHA-256 hashes. The stricter `fraud_dna_manifest.json` is the manifest passed to the existing DNA and Network validators. Existing demo data and databases are not used.
