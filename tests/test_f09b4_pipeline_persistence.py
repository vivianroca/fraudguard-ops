"""Pruebas de persistencia del fallback y comunicación explícita de errores."""
from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.sql.sqltypes import Text

from fraudguard import config
from fraudguard.audit import AuditLog, casos, ejecuciones
from fraudguard.orchestrator import PersistenceError, run_pipeline


def test_f09b4_new_audit_schema_has_unbounded_reason_and_error_fields():
    from fraudguard.audit import llamadas_llm, solicitudes_http_llm

    assert isinstance(llamadas_llm.c.stop_reason.type, Text)
    assert isinstance(llamadas_llm.c.error.type, Text)
    assert isinstance(solicitudes_http_llm.c.tipo_error.type, Text) or \
        solicitudes_http_llm.c.tipo_error.type.length >= 80


def test_f09b4_invalid_llm_result_persists_hitl_case_and_completed_run(tmp_path, monkeypatch):
    from test_pipeline import _reporte
    from fraudguard.llm import LLMClient

    class InvalidChain:
        def invoke(self, _messages):
            return {"raw": None, "parsed": None, "parsing_error": "synthetic reasoning exhausted"}

    monkeypatch.setattr(config, "LLM_MAX_CALLS_PER_RUN", 1)
    audit = AuditLog(tmp_path / "persist-hitl.sqlite")
    client = LLMClient(audit, "pending", enabled=True, modelo="synthetic/model", modelo_respaldo="",
                       fabrica=lambda *_args: InvalidChain())
    result = run_pipeline("synthetic_gray.csv", _reporte(), use_llm=True, audit=audit, llm=client,
                          id_provenance="hmac_sha256_v1")

    assert all(d.categoria == config.CAT_SEGUIMIENTO and d.escalado_humano
               for d in result.clasificacion.dictamenes if d.fuente == "politica_hitl")
    with audit.engine.connect() as conn:
        run = conn.execute(select(ejecuciones).where(ejecuciones.c.run_id == result.run_id)).mappings().one()
        saved = conn.execute(select(casos).where(casos.c.run_id == result.run_id)).mappings().all()
    assert run["estado"] == "completado"
    assert saved and any(row["fuente"] == "politica_hitl" and row["escalado_humano"] for row in saved)


def test_f09b4_case_persistence_failure_marks_run_error_and_raises(tmp_path, monkeypatch):
    from test_pipeline import _reporte

    audit = AuditLog(tmp_path / "persist-error.sqlite")
    monkeypatch.setattr(audit, "guardar_casos",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("synthetic database error")))
    with pytest.raises(PersistenceError, match="no se confirma"):
        run_pipeline("synthetic.csv", _reporte(), use_llm=False, audit=audit,
                     id_provenance="hmac_sha256_v1")
    with audit.engine.connect() as conn:
        run = conn.execute(select(ejecuciones).order_by(ejecuciones.c.inicio.desc()).limit(1)).mappings().one()
        saved = conn.execute(select(casos).where(casos.c.run_id == run["run_id"])).all()
    assert run["estado"] == "error"
    assert saved == []


def test_f09b4_api_returns_explicit_service_error_for_persistence_failure(monkeypatch):
    from fastapi import HTTPException
    from fraudguard import api

    monkeypatch.setattr(api, "run_pipeline",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(PersistenceError(
                            "No se pudo persistir el resultado; la ejecución no se confirma como escalada.")))
    with pytest.raises(HTTPException) as error:
        api._procesar("synthetic.csv", b"synthetic", None, "test")
    assert error.value.status_code == 503
    assert "no se confirma" in error.value.detail
