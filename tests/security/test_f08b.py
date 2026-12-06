from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from fraudguard import api
from fraudguard.audit import AuditLog


def test_s09_http_auth_roles_and_review_identity(monkeypatch, tmp_path):
    tokens = {"FRAUDGUARD_API_TOKEN_ANALISTA": "test-analyst-secret",
              "FRAUDGUARD_API_TOKEN_ADMIN": "test-admin-secret",
              "FRAUDGUARD_API_TOKEN_AIRFLOW": "test-airflow-secret"}
    for key, value in tokens.items():
        monkeypatch.setenv(key, value)
    audit = AuditLog(tmp_path / "auth.sqlite")
    monkeypatch.setattr(api, "_audit", lambda: audit)
    client = TestClient(api.app)
    assert client.get("/alertas").status_code == 401
    assert client.get("/alertas", headers={"Authorization": "Bearer invalid"}).status_code == 401
    assert client.get("/alertas", headers={"Authorization": "Bearer test-airflow-secret"}).status_code == 403
    assert client.get("/alertas", headers={"Authorization": "Bearer test-analyst-secret"}).status_code == 200
    assert client.post("/modelo/recargar", headers={"Authorization": "Bearer test-analyst-secret"}).status_code == 403


def test_human_decision_requires_analyst_and_uses_authenticated_subject(monkeypatch, tmp_path):
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ANALISTA", "test-analyst-secret")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_ADMIN", "test-admin-secret")
    monkeypatch.setenv("FRAUDGUARD_API_TOKEN_AIRFLOW", "test-airflow-secret")
    audit = AuditLog(tmp_path / "decision.sqlite")
    run = audit.start_run("synthetic.csv", False, "—")
    audit._exec(api.casos.insert().values(run_id=run, id_alerta="ALR-SYNTH-01", corte="12:00",
                                         cliente_id="a" * 64, categoria="Requiere Seguimiento Menor"))
    monkeypatch.setattr(api, "_audit", lambda: audit)
    client = TestClient(api.app)
    body = {"analista": "forged-user", "segundos": 4, "decisiones": []}
    url = f"/alertas/{run}/revision"
    assert client.post(url, json=body).status_code == 401
    assert client.post(url, json=body, headers={"Authorization": "Bearer test-airflow-secret"}).status_code == 403
    response = client.post(url, json=body, headers={"Authorization": "Bearer test-analyst-secret"})
    assert response.status_code == 200
    assert audit.table("revisiones_analista", run).iloc[0]["analista"] == "analista-local"
    second = client.post(url, json=body, headers={"Authorization": "Bearer test-analyst-secret"})
    assert second.status_code == 409
    assert len(audit.table("revisiones_analista", run)) == 1


def test_all_published_compose_ports_are_loopback_only():
    root = Path(__file__).resolve().parents[2]
    text = (root / "docker-compose.yaml").read_text()
    mappings = [line.strip().strip("- ").strip('"') for line in text.splitlines()
                if line.strip().startswith('- "') and ":" in line]
    published = [mapping for mapping in mappings if "5432" in mapping or "5000" in mapping or
                 "8000" in mapping or "8080:8080" in mapping]
    assert len(published) == 4
    assert all(mapping.startswith("127.0.0.1:") for mapping in published)
    assert "127.0.0.1:5433:5432" in published


def test_airflow_requests_use_service_credential():
    root = Path(__file__).resolve().parents[2]
    source = (root / "dags" / "fraudguard_cortes.py").read_text()
    assert 'API_TOKEN = os.getenv("FRAUDGUARD_API_TOKEN_AIRFLOW", "")' in source
    assert 'req.add_header("Authorization", f"Bearer {API_TOKEN}")' in source
    assert 'raise RuntimeError("FRAUDGUARD_API_TOKEN_AIRFLOW no está configurado")' in source
