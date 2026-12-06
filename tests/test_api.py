"""API de punta a punta con la demo sintética (SQLite temporal, sin MLflow ni LLM).

Se corre en otro proceso: config fija rutas y base al importarse.
"""
from __future__ import annotations

import json
import os
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCRIPT = r"""
import json
import os
from fastapi.testclient import TestClient
from fraudguard.api import app
from fraudguard.api import _audit

out = {}
c = TestClient(app, headers={"Authorization": "Bearer " + os.environ["FRAUDGUARD_API_TOKEN_ANALISTA"]})
svc = TestClient(app, headers={"Authorization": "Bearer " + os.environ["FRAUDGUARD_API_TOKEN_AIRFLOW"]})
with c:
    s = c.get("/health").json()
    out["health"] = s
    b = c.get("/bandeja").json()
    out["bandeja_total"] = b["total"]

    r1 = svc.post("/cortes/siguiente?origen=prueba").json()
    r2 = svc.post("/cortes/siguiente?origen=prueba").json()
    out["siguientes"] = [r1["archivo"], r2["archivo"]]
    out["pendientes"] = c.get("/bandeja?pendientes=true").json()["total"]

    out["rechazo"] = c.post("/cortes", files={"archivo": ("malo.csv", b"a,b\n1,2\n", "text/csv")}).status_code
    out["no_existe"] = c.post("/cortes/bandeja/alerta_20990101_0900.csv").status_code
    out["traversal"] = c.post("/cortes/bandeja/..%2F..%2Fetc%2Fpasswd").status_code

    det = c.get(f"/alertas/{r1['run_id']}").json()
    out["n_casos"] = len(det["casos"])
    out["n_casos_resumen"] = sum(r1["conteo_por_categoria"].values())
    out["orden_ok"] = det["casos"][0]["categoria"] != "Sin Anomalía (Falso Positivo)" or \
        all(x["categoria"] == "Sin Anomalía (Falso Positivo)" for x in det["casos"])
    out["informe"] = c.get(f"/alertas/{r1['run_id']}/informe").text[:40]

    cli = det["casos"][0]["cliente_id"]
    out["historial"] = len(c.get(f"/clientes/{cli}/casos").json())

    rev = c.post(f"/alertas/{r1['run_id']}/revision", json={
        "analista": "payload-falso", "segundos": 90,
        "decisiones": [{"cliente_id": cli, "decision_analista": "Posible Fraude Confirmado", "comentario": "x"}]}).json()
    out["revision"] = rev
    out["revision_actor"] = _audit().table("revisiones_analista").iloc[-1]["analista"]
    out["revision_cliente_ajeno"] = c.post(f"/alertas/{r1['run_id']}/revision", json={
        "analista": "payload-falso", "segundos": 1,
        "decisiones": [{"cliente_id": "no-existe", "decision_analista": "Posible Fraude Confirmado"}]}).status_code
    m = c.get("/metricas").json()
    out["metricas"] = {k: m.get(k) for k in ("cortes_procesados", "cortes_con_error", "casos")}
    out["metricas_revision"] = m.get("revision_analista")
print(json.dumps(out, default=str))
"""


def test_api_de_punta_a_punta(tmp_path):
    env = {**os.environ, "FRAUDGUARD_DATA_DIR": str(ROOT / "demo" / "data"),
           "FRAUDGUARD_AUDIT_DB": str(tmp_path / "api.sqlite"), "FRAUDGUARD_CACHE_MODELO": str(tmp_path / "m.joblib"),
           "PYTHONPATH": str(ROOT / "src")}
    for k in ("FRAUDGUARD_DB_URL", "MLFLOW_TRACKING_URI", "OPENROUTER_API_KEY"):
        env.pop(k, None)
    env["FRAUDGUARD_LLM"] = "off"
    env["FRAUDGUARD_API_TOKEN_ANALISTA"] = "synthetic-test-analyst-token"
    env["FRAUDGUARD_API_TOKEN_ADMIN"] = "synthetic-test-admin-token"
    env["FRAUDGUARD_API_TOKEN_AIRFLOW"] = "synthetic-test-airflow-token"
    p = subprocess.run([sys.executable, "-c", SCRIPT], env=env, capture_output=True, text=True, cwd=tmp_path)
    assert p.returncode == 0, p.stderr[-3000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])

    h = out["health"]
    assert h["estado"] == "degradado" and h["base_datos"] and not h["mlflow"] and not h["llm"]
    assert h["datos"] == "demo sintética"
    assert out["bandeja_total"] == 15
    assert out["siguientes"] == ["alerta_20261123_0900.csv", "alerta_20261123_1200.csv"]
    assert out["pendientes"] == 13
    assert out["rechazo"] == 422 and out["no_existe"] == 404 and out["traversal"] == 404
    assert out["n_casos"] == out["n_casos_resumen"] > 0 and out["orden_ok"]
    assert out["informe"].startswith("#")
    assert out["historial"] >= 1
    assert out["revision"]["casos"] == out["n_casos"] and out["revision"]["revisados_uno_a_uno"] == 1
    assert out["revision_actor"] == "analista-local"
    assert out["revision_cliente_ajeno"] == 422
    assert out["metricas"]["cortes_procesados"] == 2
    assert out["metricas_revision"]["casos_revisados"] == out["n_casos"]
