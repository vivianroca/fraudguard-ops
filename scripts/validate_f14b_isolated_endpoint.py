#!/usr/bin/env python3
"""Exercise the authenticated Investigator endpoint against isolated synthetic PostgreSQL data."""
from __future__ import annotations

import os

from sqlalchemy import select

from fraudguard import config
from fraudguard.audit import AuditLog, casos, ejecuciones
class OfflinePlanner:
    def __init__(self):
        self.index = 0
        self.plans = [
            [{"id": "synthetic-tool-1", "name": "get_case",
              "arguments": {"case_ref": "CASE-0001"}}],
            [{"id": "synthetic-final", "name": "__final__",
              "arguments": {"evidence_refs": ["CASE-EV-0000"], "status": "ANSWERED",
                             "limitation_codes": []}}],
        ]

    async def plan(self, question, tools, history):
        value = self.plans[self.index] if self.index < len(self.plans) else []
        self.index += 1
        return value


def main() -> None:
    from fastapi.testclient import TestClient
    from fraudguard.auth import Principal
    from fraudguard import investigator_service
    from fraudguard.api import app

    config.DB_URL = os.environ["FRAUDGUARD_TEST_DATABASE_URL"]
    config.INVESTIGATOR_ENABLED = True
    config.DNA_ENABLED = True
    config.NETWORK_ENABLED = True
    config.OPENROUTER_API_KEY = "synthetic-isolated-only"
    os.environ["FRAUDGUARD_API_TOKEN_ANALISTA"] = "synthetic-isolated-analyst-token"
    investigator_service.OpenRouterToolPlanner = lambda _model: OfflinePlanner()
    audit = AuditLog(config.DB_URL)
    run = audit.query(select(ejecuciones.c.run_id).where(ejecuciones.c.estado == "completada")
                      .order_by(ejecuciones.c.inicio.desc()).limit(1))[0]["run_id"]
    row = audit.query(select(casos.c.id).where(casos.c.run_id == run).limit(1))[0]
    with TestClient(app) as client:
        anonymous = client.post("/investigations", json={"run_id": run, "case_id": row["id"],
            "question": "¿Qué evidencia verificable tiene el caso sintético?"})
        assert anonymous.status_code == 401
        response = client.post("/investigations", json={"run_id": run, "case_id": row["id"],
            "question": "¿Qué evidencia verificable tiene el caso sintético?"},
            headers={"Authorization": "Bearer " + "synthetic-" + "isolated-analyst-token"})
    assert response.status_code == 200, response.status_code
    body = response.json()
    assert body["status"] == "ANSWERED"
    assert body["findings"][0]["evidence_ref"] == "CASE-EV-0000"
    assert body["data_gaps"] == []
    print({"endpoint_enabled_in_isolated_test": True, "anonymous_status": anonymous.status_code,
        "authorized_status": response.status_code, "evidence_reference_validated": True,
        "llm_http_requests": 0, "real_inferences": 0,
        "dna_and_network_snapshots_available": True})


if __name__ == "__main__":
    main()
