from __future__ import annotations

import asyncio
import json
import logging

import pytest


def _synthetic_execution_rows():
    long_findings = [{"regla_id": "R04", "nombre": "Synthetic rule",
                     "evidencia": f"Synthetic evidence item {index} " + ("x" * 130)}
                    for index in range(20)]
    rows = []
    for index in range(1, 5):
        findings = long_findings if index == 4 else long_findings[:1]
        rows.append({"id": index, "cliente_id": "", "categoria": "Follow-up",
            "prioridad": "Normal", "hallazgos": json.dumps(findings),
            "score_modelo": 0.5, "score_reglas": 0.4, "n_tx": 3,
            "escalado_humano": index == 1})
    return rows


def test_finding_conversion_bounds_summary_and_preserves_strict_facts(monkeypatch):
    import fraudguard.investigator_service as service
    from fraudguard.schemas import InvestigationFinding

    monkeypatch.setattr(service, "_ordered_run_cases", lambda *_: (
        {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": "2026-01-01T00:00:00Z"},
        _synthetic_execution_rows()))

    class Audit:
        engine = None

    context, _alias, catalog = service.build_execution_context(Audit(), "a1b2c3d4e5f6")
    ref = "CMP-EV-CASE-0004"
    raw_summary = catalog[ref]["summary"]
    assert len(raw_summary) > 500
    finding = service._finding_from_catalog(ref, catalog, "a" * 32)
    assert finding is not None
    parsed = InvestigationFinding.model_validate(finding)
    assert len(parsed.summary) == 500
    assert parsed.facts["rules"]
    assert context["execution_scope"] is True


def test_finding_catalog_sources_and_reference_combinations_work_over_real_mcp_stdio(monkeypatch):
    import fraudguard.investigator_service as service
    from fraudguard.investigator import Investigator, SimulatedPlanner

    rows = _synthetic_execution_rows()
    monkeypatch.setattr(service, "_ordered_run_cases", lambda *_: (
        {"run_id": "a1b2c3d4e5f6", "estado": "completado", "inicio": "2026-01-01T00:00:00Z"},
        rows))

    class Audit:
        engine = None

    context, _alias, catalog = service.build_execution_context(Audit(), "a1b2c3d4e5f6")
    selected = ["RUN-EV-AGG-0001", "RUN-EV-PRIORITY-0004", "CMP-EV-CASE-0004"]
    plans = [
        [{"id": "summary", "name": "get_execution_summary", "arguments": {"intent": "ANALYSIS"}}],
        [{"id": "priority", "name": "get_execution_priority_candidates",
          "arguments": {"limit": 4, "intent": "RECOMMENDATION"}}],
        [{"id": "details", "name": "get_execution_case_details",
          "arguments": {"case_refs": ["CASE-0004"], "intent": "ANALYSIS"}}],
        [{"id": "final", "name": "__final__", "arguments": {
            "status": "ANSWERED", "intent": "ANALYSIS",
            "topics": ["RULE_FREQUENCY", "PRIORITIZATION", "CASE_EVIDENCE"],
            "evidence_refs": selected, "limitation_codes": []}}],
    ]
    result = asyncio.run(Investigator(planner=SimulatedPlanner(plans)).investigate(
        question="Consulta evidencia agregada, shortlist y detalle sintético", context=context,
        role="analista"))
    assert result["status"] == "EVIDENCE_BACKED", {
        "limitations": result.get("limitations"),
        "tools": [(item.get("tool"), item.get("result", {}).get("status"),
                   item.get("result", {}).get("reason"), item.get("result", {}).get("evidence_refs"))
                  for item in result.get("consulted_tools", [])],
        "findings": result.get("findings"),
    }
    assert {item["tool"] for item in result["consulted_tools"]} == {
        "get_execution_summary", "get_execution_priority_candidates", "get_execution_case_details"}
    assert set(result["findings"]) == set(selected)
    for ref in selected:
        finding = service._finding_from_catalog(ref, catalog, result["investigation_id"])
        assert finding is not None

    claims = [{"text": "Se consultó evidencia correspondiente.",
               "topics": [topic], "evidence_refs": [ref]}
              for topic, ref in zip(
                  ("RULE_FREQUENCY", "PRIORITIZATION", "CASE_EVIDENCE"), selected)]
    result.update({"status": "EVIDENCE_BACKED", "topics": [
        "RULE_FREQUENCY", "PRIORITIZATION", "CASE_EVIDENCE"], "claims": claims})
    status, _text, findings = service.render_investigation_result(result, context, catalog)
    assert status == "ANSWERED"
    assert {item["evidence_ref"] for item in findings} == set(selected)


def test_invalid_finding_is_audited_without_input_values(caplog):
    import fraudguard.investigator_service as service

    secret_marker = "SYNTHETIC_SENTINEL_SHOULD_NOT_BE_LOGGED"
    sensitive_key = "analyst@example.invalid"
    with caplog.at_level(logging.ERROR, logger="fraudguard.investigator.delivery"):
        finding = service._finding_from_catalog("CASE-EV-0001", {
            "CASE-EV-0001": {"source": "case", "summary": "safe",
                             "bad_fact": {sensitive_key: [secret_marker]}},
        }, "b" * 32)
    assert finding is None
    record = next(record for record in caplog.records
                  if record.name == "fraudguard.investigator.delivery")
    assert "model=InvestigationFinding" in record.message
    assert "loc" in record.message and "bad_fact" in record.message
    assert "string_type" in record.message
    assert "function=_finding_from_catalog" in record.message
    assert "investigation_id=" + "b" * 32 in record.message
    assert secret_marker not in record.message
    assert sensitive_key not in record.message


def test_mixed_valid_and_invalid_claim_findings_return_partial(caplog):
    import fraudguard.investigator_service as service

    investigation_id = "c" * 32
    catalog = {
        "RUN-EV-AGG-0001": {"source": "case", "summary": "Verified aggregate",
            "case_count": 1, "human_review_required": 0, "human_review_percentage": 0.0,
            "rule_frequency": json.dumps([]), "priority_distribution": json.dumps({})},
        "CMP-EV-CASE-0004": {"source": "case", "summary": "Safe", "bad_fact": ["invalid"]},
    }
    result = {"status": "EVIDENCE_BACKED", "investigation_id": investigation_id,
        "intent": "ANALYSIS", "topics": ["RULE_FREQUENCY", "CASE_EVIDENCE"],
        "findings": ["RUN-EV-AGG-0001", "CMP-EV-CASE-0004"], "limitations": [],
        "consulted_tools": [
            {"tool": "get_execution_summary", "result": {"status": "AVAILABLE",
                "case_count": 1, "human_review": {"required": 0, "percentage": 0.0},
                "rule_frequency": [], "priority_distribution": {},
                "evidence_refs": ["RUN-EV-AGG-0001"]}},
            {"tool": "get_execution_case_details", "result": {"status": "AVAILABLE",
                "cases": [{"case_ref": "CASE-0004"}], "evidence_refs": ["CMP-EV-CASE-0004"]}},
        ],
        "claims": [
            {"text": "Hay evidencia agregada consultada.", "topics": ["RULE_FREQUENCY"],
             "evidence_refs": ["RUN-EV-AGG-0001"]},
            {"text": "Hay detalle de caso consultado.", "topics": ["CASE_EVIDENCE"],
             "evidence_refs": ["CMP-EV-CASE-0004"]},
        ]}
    with caplog.at_level(logging.INFO, logger="fraudguard.investigator.claim_validation"):
        status, _text, findings = service.render_investigation_result(result, {}, catalog)
    assert status == "PARTIAL"
    assert [item["evidence_ref"] for item in findings] == ["RUN-EV-AGG-0001"]
    assert "finding_contract_invalid" in result["limitations"]
    assert "accepted_structural_and_reference_checks" in caplog.text
    assert "finding_contract_invalid" in caplog.text
    assert "SYNTHETIC_SENTINEL_SHOULD_NOT_BE_LOGGED" not in caplog.text


def test_performance_collector_reports_nested_inclusive_and_exclusive_time():
    from fraudguard.investigator_performance import PerformanceCollector, activate, deactivate

    collector = PerformanceCollector()
    token = activate(collector)
    try:
        with collector.span("outer"):
            with collector.span("inner"):
                pass
    finally:
        deactivate(token)
    report = collector.report()
    assert report["stages"]["outer"]["inclusive_total_ms"] >= report["stages"]["outer"]["exclusive_total_ms"]
    assert report["stages"]["outer"]["exclusive_total_ms"] >= 0
    assert report["stages"]["inner"]["inclusive_total_ms"] >= 0


def test_instrumented_http_stream_measures_full_body_consumption():
    from fraudguard.investigator_performance import PerformanceCollector, activate, deactivate
    from fraudguard.transport import _MeasuredAsyncByteStream

    class Stream:
        async def __aiter__(self):
            yield b"synthetic-"
            yield b"body"

        async def aclose(self):
            return None

    async def consume():
        return [chunk async for chunk in _MeasuredAsyncByteStream(Stream())]

    collector = PerformanceCollector()
    token = activate(collector)
    try:
        chunks = asyncio.run(consume())
    finally:
        deactivate(token)
    assert chunks == [b"synthetic-", b"body"]
    stage = collector.report()["stages"]["http_response_body_read_complete"]
    assert stage["count"] == 1
    assert stage["inclusive_total_ms"] >= 0


def test_api_middleware_reports_serialization_and_total_without_payload(caplog):
    from fraudguard.api import InvestigatorPerformanceMiddleware
    from fraudguard.investigator_performance import current

    caplog.set_level(logging.INFO, logger="fraudguard.investigator.performance")
    sent = []

    async def application(_scope, _receive, send):
        collector = current()
        assert collector is not None
        collector.mark("response_model_ready")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"synthetic-response"})

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    asyncio.run(InvestigatorPerformanceMiddleware(application)(
        {"type": "http", "method": "POST", "path": "/investigations/unified"},
        receive, send))
    assert [message["type"] for message in sent] == ["http.response.start", "http.response.body"]
    record = next(record for record in caplog.records
                  if record.name == "fraudguard.investigator.performance")
    assert '"api_request_total"' in record.message
    assert '"fastapi_response_serialization"' in record.message
    assert "synthetic-response" not in record.message
