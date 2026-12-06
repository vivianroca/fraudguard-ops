"""Direct Fraud Memory endpoint authorization and default-off behavior, isolated subprocess."""
from __future__ import annotations

import os
import subprocess
import sys


def test_fraud_memory_search_requires_role_and_is_off_by_default(tmp_path):
    code = r'''
import json, os
from fastapi.testclient import TestClient
from fraudguard.api import app
out = {}
with TestClient(app) as client:
    out["anonymous"] = client.post("/fraud-memory/search", json={"query":"rules R01"}).status_code
    analyst = TestClient(app, headers={"Authorization":"Bearer " + os.environ["FRAUDGUARD_API_TOKEN_ANALISTA"]})
    out["analyst_off"] = analyst.post("/fraud-memory/search", json={"query":"rules R01"}).status_code
    airflow = TestClient(app, headers={"Authorization":"Bearer " + os.environ["FRAUDGUARD_API_TOKEN_AIRFLOW"]})
    out["airflow"] = airflow.post("/fraud-memory/search", json={"query":"rules R01"}).status_code
print(json.dumps(out))
'''
    env = {**os.environ, "PYTHONPATH": os.pathsep.join((os.getcwd() + "/src",)),
        "FRAUDGUARD_AUDIT_DB": str(tmp_path / "api.sqlite"),
        "FRAUDGUARD_RAG_ENABLED": "off", "FRAUDGUARD_LLM": "off",
        "FRAUDGUARD_API_TOKEN_ANALISTA": "synthetic-analyst-token",
        "FRAUDGUARD_API_TOKEN_ADMIN": "synthetic-admin-token",
        "FRAUDGUARD_API_TOKEN_AIRFLOW": "synthetic-airflow-token"}
    for name in ("FRAUDGUARD_DB_URL", "MLFLOW_TRACKING_URI", "OPENROUTER_API_KEY",
                 "FRAUDGUARD_RAG_DATABASE_URL"):
        env.pop(name, None)
    completed = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=env,
        capture_output=True, text=True, timeout=45)
    assert completed.returncode == 0, completed.stderr[-2000:]
    import json
    status = json.loads(completed.stdout.strip().splitlines()[-1])
    assert status == {"anonymous": 401, "analyst_off": 404, "airflow": 403}
