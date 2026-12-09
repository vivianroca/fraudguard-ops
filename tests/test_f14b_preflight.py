from __future__ import annotations

import asyncio
import json
import time
from types import SimpleNamespace

import httpx
import pytest

from fraudguard.transport import (BudgetedAsyncTransport, HttpRequestBudget, make_invocation,
                                 invocation_scope)


class AuditStub:
    def __init__(self):
        self.rows = {}
        self.emitted = 0
        self.finished = []

    def begin(self, *args, **kwargs):
        pass

    def log_tool(self, *args):
        pass

    def finish(self, *args, **kwargs):
        pass

    def begin_http_request(self, run, invocation, agent, model, sequence):
        self.rows[sequence] = {"emitted": False, "status": None}
        return sequence

    def mark_http_request_emitted(self, row_id):
        self.emitted += 1
        self.rows[row_id]["emitted"] = True

    def finish_http_request(self, row_id, status_code, latency, error, emitted=True):
        self.rows[row_id]["status"] = status_code
        self.finished.append((row_id, error, emitted))


def test_async_budget_wrapper_cancels_inflight_request_and_blocks_later_send(monkeypatch):
    async def run():
        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def handler(request):
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                raise

        budget = HttpRequestBudget(1, time.monotonic() + 10)
        transport = BudgetedAsyncTransport(httpx.MockTransport(handler), budget)
        audit = AuditStub()
        invocation = make_invocation(budget, audit, "f" * 32, "a" * 32, "investigator",
                                     "deepseek/deepseek-v4.1-flash-1017")
        with invocation_scope(invocation):
            request = asyncio.create_task(transport.handle_async_request(
                httpx.Request("POST", "https://router.invalid/chat/completions")))
            await asyncio.wait_for(started.wait(), timeout=2)
            budget.cancel("shared_deadline_exceeded")
            request.cancel()
            with pytest.raises(asyncio.CancelledError):
                await request
        assert cancelled.is_set()
        assert audit.emitted == 1
        assert budget.snapshot()["http_requests"] == 1
        assert budget.snapshot()["cancelled"] is True
        with invocation_scope(invocation):
            with pytest.raises(Exception):
                await transport.handle_async_request(httpx.Request("POST", "https://example.invalid"))
        assert audit.emitted == 1

    asyncio.run(run())


def test_langchain_openrouter_async_method_uses_httpx_async_transport(monkeypatch):
    async def run():
        calls = []

        async def handler(request):
            calls.append(request)
            return httpx.Response(200, json={"id": "sim-1", "object": "chat.completion",
                "created": 1, "model": "deepseek/deepseek-v4.1-flash-1017",
                "system_fingerprint": None, "choices": [{
                    "index": 0, "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop"}], "usage": {"prompt_tokens": 1,
                "completion_tokens": 1, "total_tokens": 2}}, request=request)

        monkeypatch.setattr("fraudguard.config.OPENROUTER_API_KEY", "synthetic-test-key")
        from langchain_openrouter import ChatOpenRouter
        client = ChatOpenRouter(model="deepseek/deepseek-v4.1-flash-1017",
            openrouter_api_key="synthetic-test-key", max_retries=0,
            openrouter_provider={"require_parameters": True, "allow_fallbacks": False,
                "data_collection": "deny", "zdr": True,
                "max_price": {"prompt": 0.15, "completion": 0.60}})
        client.client.sdk_configuration.async_client._transport = httpx.MockTransport(handler)
        bound = client.bind_tools([{"name": "synthetic_tool", "parameters": {
            "type": "object", "properties": {}, "additionalProperties": False}}],
            tool_choice="auto", strict=True, parallel_tool_calls=False)
        message = await asyncio.wait_for(bound.ainvoke([("human", "synthetic")]), timeout=5)
        assert message.content == "ok"
        assert len(calls) == 1
        # The standalone SDK omits provider preferences on tool-bound calls in this
        # installed version. The production adapter test below verifies transport-level
        # enforcement of those preferences.

    asyncio.run(run())


def test_async_transport_discards_late_response_after_cancellation():
    async def run():
        started, release = asyncio.Event(), asyncio.Event()

        async def handler(request):
            started.set()
            await release.wait()
            return httpx.Response(200, json={"late": True}, request=request)

        budget = HttpRequestBudget(1, time.monotonic() + 5)
        audit = AuditStub()
        invocation = make_invocation(budget, audit, "f" * 32, "a" * 32, "investigator", "model")
        transport = BudgetedAsyncTransport(httpx.MockTransport(handler), budget)
        with invocation_scope(invocation):
            task = asyncio.create_task(transport.handle_async_request(
                httpx.Request("POST", "https://router.invalid/chat/completions")))
            await asyncio.wait_for(started.wait(), timeout=2)
            budget.cancel("shared_deadline_exceeded")
            release.set()
            with pytest.raises(Exception):
                await task
        assert budget.snapshot()["http_requests"] == 1
        assert audit.emitted == 1
        assert budget.snapshot()["cancelled"] is True

    asyncio.run(run())


@pytest.mark.parametrize("failure", ["429", "502", "503", "timeout", "connection", "redirect", "invalid_json"])
def test_async_openrouter_adapter_failures_are_one_mocked_request(monkeypatch, failure):
    from fraudguard.llm import invocar_herramientas_openrouter_async

    async def run():
        sent = []

        async def handler(request):
            sent.append(request)
            if failure == "timeout":
                raise httpx.ReadTimeout("synthetic timeout", request=request)
            if failure == "connection":
                raise httpx.ConnectError("synthetic connection failure", request=request)
            if failure == "invalid_json":
                return httpx.Response(200, content=b"{bad-json", headers={
                    "content-type": "application/json"}, request=request)
            if failure == "redirect":
                return httpx.Response(302, headers={"location": "https://router.invalid/again"},
                                      request=request)
            return httpx.Response(int(failure), json={"error": {"message": "synthetic"}},
                                  request=request)

        monkeypatch.setattr("fraudguard.config.OPENROUTER_API_KEY", "synthetic-test-key")
        budget = HttpRequestBudget(1, time.monotonic() + 5)
        audit = AuditStub()
        with pytest.raises(Exception):
            await invocar_herramientas_openrouter_async("deepseek/deepseek-v4.1-flash-1017",
                [{"type": "function", "function": {"name": "read_case", "parameters": {
                    "type": "object", "properties": {}, "additionalProperties": False}}}],
                [("human", "synthetic-only")], budget, audit, "b" * 32, "e" * 32,
                32, async_transport=httpx.MockTransport(handler))
        assert len(sent) == 1
        assert budget.snapshot()["http_requests"] == 1
        assert audit.emitted == 1

    asyncio.run(run())


def test_investigator_transport_rejects_non_openrouter_host():
    from fraudguard.transport import BudgetedAsyncTransport
    transport = BudgetedAsyncTransport(httpx.MockTransport(lambda request: httpx.Response(200)),
        HttpRequestBudget(1, time.monotonic() + 5), required_provider={"zdr": True})
    with pytest.raises(Exception, match="unexpected_llm_endpoint"):
        transport._enforce_provider(httpx.Request("POST", "https://router.invalid/api/v1/chat/completions",
            json={"model": "synthetic/model", "messages": []}))


def test_investigator_transport_enforces_serialized_utf8_body_limit():
    async def run():
        sent = []
        audit = AuditStub()
        budget = HttpRequestBudget(1, time.monotonic() + 5)
        invocation = make_invocation(budget, audit, "f" * 32, "a" * 32, "investigator", "model")
        transport = BudgetedAsyncTransport(httpx.MockTransport(
            lambda request: (sent.append(request), httpx.Response(200, request=request))[1]),
            budget, required_provider={"zdr": True}, required_max_bytes=100)
        request = httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions",
            json={"model": "model", "messages": [{"role": "user", "content": "x" * 200}]})
        with invocation_scope(invocation), pytest.raises(Exception, match="input_byte_budget_exhausted"):
            await transport.handle_async_request(request)
        assert sent == []
        assert budget.snapshot()["http_requests"] == 0
        assert audit.emitted == 0

    asyncio.run(run())


def test_openrouter_adapter_mcp_tool_roundtrip_offline(monkeypatch):
    from fraudguard.investigator import Investigator, OpenRouterToolPlanner

    async def run():
        requests = []

        async def handler(request):
            requests.append(json.loads(request.content))
            if len(requests) == 1:
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "call-synthetic-1", "type": "function", "function": {
                        "name": "get_case_evidence", "arguments": '{"case_ref":"CASE-0001","intent":"ANALYSIS"}'}}]}
                finish = "tool_calls"
            elif len(requests) == 2:
                message = {"role": "assistant", "content": json.dumps({
                    "evidence_refs": ["CASE-EV-0001"], "status": "ANSWERED",
                    "limitation_codes": [], "intent": "ANALYSIS", "topics": ["CASE_EVIDENCE"]})}
                finish = "stop"
            else:
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "call-synthesis-1", "type": "function", "function": {
                        "name": "__synthesis__", "arguments": json.dumps({"limitations": [],
                            "claims": [{"kind": "FACT", "topics": ["CASE_EVIDENCE"],
                                "evidence_refs": ["CASE-EV-0001"],
                                "text": "La evidencia registrada corresponde al caso sintético."}]})}}]}
                finish = "tool_calls"
            return httpx.Response(200, json={"id": f"synthetic-{len(requests)}",
                "object": "chat.completion", "created": 1, "system_fingerprint": None,
                "model": "deepseek/deepseek-v4.1-flash-1017", "choices": [{"index": 0,
                    "message": message, "finish_reason": finish}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 10,
                          "total_tokens": 60}}, request=request)

        monkeypatch.setattr("fraudguard.config.OPENROUTER_API_KEY", "synthetic-test-key")
        monkeypatch.setattr("fraudguard.config.INVESTIGATOR_MAX_OUTPUT_TOKENS", 2000)
        audit = AuditStub()
        planner = OpenRouterToolPlanner(async_transport=httpx.MockTransport(handler))
        unavailable = {"status": "UNAVAILABLE", "reason": "fixture_only", "evidence_refs": []}
        mcp_context = {"case_alias": "CASE-0001", "target_entity_alias": "ENTITY-0001",
            "entity_aliases": ["ENTITY-0001"], "tools": {
                "get_case": {"status": "AVAILABLE", "category": "Requiere Seguimiento Menor",
                             "evidence_refs": ["CASE-EV-0001"]},
                "get_case_evidence": {"status": "AVAILABLE", "items": [{
                    "evidence_ref": "CASE-EV-0001", "summary": "fixture sintético"}],
                    "evidence_refs": ["CASE-EV-0001"]},
                **{name: unavailable for name in ("get_behavior_profile", "get_behavior_changes",
                    "get_network_metrics", "get_shared_entities", "get_entity_neighborhood",
                    "get_community", "find_relationship_path")},
                "get_data_availability": {"status": "AVAILABLE", "fraud_dna": "OFF",
                    "fraud_network": "OFF", "evidence_refs": []}}}
        mcp_context["evidence_catalog"] = {"CASE-EV-0001": {
            "source": "case", "summary": "fixture sintético verificable", "rule": "R04"}}
        result = await Investigator(planner=planner, audit=audit).investigate(
            question="¿Qué evidencia verificable tiene el caso sintético?",
            context=mcp_context, role="analista", investigation_id="c" * 32)
        assert result["status"] == "EVIDENCE_BACKED", (result, requests, audit.rows, planner.last_request_bytes)
        assert result["findings"] == ["CASE-EV-0001"]
        assert len(requests) == 3
        assert result["claims"][0]["evidence_refs"] == ["CASE-EV-0001"]
        assert audit.emitted == 3
        for request in requests:
            assert request["max_tokens"] == 2000
            assert "provider" in request, request.keys()
            assert request["provider"]["require_parameters"] is True
            assert request["provider"]["allow_fallbacks"] is False
            assert request["provider"]["zdr"] is True
            assert request["provider"]["data_collection"] == "deny"
        assert "CASE-EV-0001" in json.dumps(requests[1])
        assert "La evidencia registrada" not in json.dumps(requests[2])
        assert [request["model"] for request in requests] == [
            "deepseek/deepseek-v4.1-flash-1017"] * 3

    asyncio.run(run())


def test_openrouter_adapter_mcp_fraud_network_roundtrip_offline(monkeypatch):
    from fraudguard.fraud_network import build_snapshot, get_neighbors, shared_entities
    from fraudguard.investigator import Investigator, OpenRouterToolPlanner
    from fraudguard.schemas import FraudDnaEvent, FraudDnaSourceManifest
    from scripts.generate_fraud_network_fixtures import generate

    async def run():
        rows, manifest_raw, _labels = generate()
        events = [FraudDnaEvent.model_validate(row) for row in rows]
        manifest = FraudDnaSourceManifest.model_validate(manifest_raw)
        snapshot = build_snapshot(events, manifest, manifest.coverage_end_at, 90)
        target = "syn_ent_" + __import__("hashlib").sha256(b"f13-1313|ent|c1").hexdigest()[:24]
        expected_related = shared_entities(snapshot, target, "device")
        assert len(expected_related) == 2
        neighborhood = get_neighbors(snapshot, target, 2)
        aliases = {target: "ENTITY-0001"}
        entity_alias_by_id = {target: "ENTITY-0001"}
        node_aliases = {}
        authorized = {"ENTITY-0001", "CASE-0001"}
        next_entity, next_artifact = 2, 1
        for node in snapshot.nodes:
            if node.node_id not in set(neighborhood.node_ids):
                continue
            if node.node_type == "CUSTOMER":
                entity = node.node_id.split(":", 2)[-1]
                alias = entity_alias_by_id.get(entity)
                if alias is None:
                    alias = f"ENTITY-{next_entity:04d}"; next_entity += 1
                    aliases[entity] = alias; entity_alias_by_id[entity] = alias
                authorized.add(alias)
            else:
                alias = f"ARTIFACT-{next_artifact:04d}"; next_artifact += 1
                authorized.add(alias)
            node_aliases[node.node_id] = alias
        edge_refs = {edge.edge_id: f"NET-EV-{index:04d}"
                     for index, edge in enumerate(snapshot.edges, 1)}
        expected_aliases = sorted(entity_alias_by_id[entity] for entity in expected_related)
        assert len(expected_aliases) == 2
        # References must support the actual shared-device relationships returned
        # by MCP (principal→device plus related-entity→device), not the whole ego graph.
        target_node = next(node.node_id for node in snapshot.nodes
                           if node.node_type == "CUSTOMER" and node.node_id.endswith(target))
        related_nodes = {node.node_id for node in snapshot.nodes
                         if node.node_type == "CUSTOMER"
                         and node.node_id.split(":", 2)[-1] in set(expected_related)}
        target_artifacts = {edge.target for edge in snapshot.edges if edge.source == target_node
                            and edge.target.startswith("DEVICE:")}
        shared_edge_ids = {edge.edge_id for edge in snapshot.edges
            if ((edge.source == target_node and edge.target in target_artifacts)
                or (edge.source in related_nodes and edge.target in target_artifacts))}
        shared_refs = [edge_refs[edge.edge_id] for edge in snapshot.edges
                       if edge.edge_id in shared_edge_ids]
        context = {"case_alias": "CASE-0001", "target_entity_alias": "ENTITY-0001",
            "entity_aliases": sorted(authorized), "tools": {
                "get_case": {"status": "AVAILABLE", "evidence_refs": []},
                "get_case_evidence": {"status": "AVAILABLE", "evidence_refs": []},
                "get_data_availability": {"status": "AVAILABLE", "fraud_dna": "OFF",
                    "fraud_network": "AVAILABLE", "evidence_refs": []},
                "get_shared_entities": {"status": "AVAILABLE", "evidence_refs": shared_refs}},
            "network": {"snapshots": {"90": snapshot.model_dump(mode="json")},
                "alias_to_entity": {"CASE-0001": target, "ENTITY-0001": target,
                    **{alias: entity for entity, alias in aliases.items()}},
                "entity_alias_by_id": entity_alias_by_id, "node_to_alias": node_aliases,
                "edge_to_ref": edge_refs, "shared_evidence_refs": {"ENTITY-0001": shared_refs},
                "node_evidence_refs": {}, "target_alias": "ENTITY-0001"}}
        requests = []

        async def handler(request):
            requests.append(json.loads(request.content))
            if len(requests) == 1:
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "call-network-1", "type": "function", "function": {
                        "name": "get_shared_entities",
                        "arguments": '{"entity_ref":"ENTITY-0001","intent":"ANALYSIS"}'}}]}
                finish = "tool_calls"
            else:
                message = {"role": "assistant", "content": json.dumps({
                    "evidence_refs": shared_refs[:1], "status": "ANSWERED",
                    "limitation_codes": [], "intent": "ANALYSIS", "topics": ["NETWORK_RELATIONSHIPS"]})}
                finish = "stop"
            return httpx.Response(200, json={"id": f"network-{len(requests)}",
                "object": "chat.completion", "created": 1,
                "system_fingerprint": None,
                "model": "deepseek/deepseek-v4.1-flash-1017", "choices": [{
                    "index": 0, "message": message, "finish_reason": finish}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 5,
                    "total_tokens": 25}}, request=request)

        monkeypatch.setattr("fraudguard.config.OPENROUTER_API_KEY", "synthetic-test-key")
        audit = AuditStub()
        planner = OpenRouterToolPlanner(async_transport=httpx.MockTransport(handler))
        result = await Investigator(planner=planner, audit=audit).investigate(
            question="¿Cuántas entidades comparten dispositivos con este cliente?",
            context=context, role="analista", investigation_id="d" * 32)
        assert result["status"] == "EVIDENCE_BACKED", (result, requests)
        assert len(result["findings"]) == 1
        assert len(requests) == 2 and audit.emitted == 2
        second_request = json.dumps(requests[1])
        assert all(alias in second_request for alias in expected_aliases)
        assert all(request["provider"]["zdr"] is True for request in requests)
        assert all(request["provider"]["allow_fallbacks"] is False for request in requests)
        assert all("reasoning_effort" not in request for request in requests)

    asyncio.run(run())


def test_investigator_snapshot_selection_is_strictly_before_run():
    from sqlalchemy import Column, MetaData, String, Table, create_engine, insert
    from fraudguard.investigator_service import _snapshot_rows

    engine = create_engine("sqlite://")
    metadata = MetaData()
    table = Table("fraud_dna_profiles", metadata,
        Column("snapshot_id", String, primary_key=True), Column("entity_id", String),
        Column("as_of", String), Column("identifier_namespace", String),
        Column("pseudonymization_version", String))
    metadata.create_all(engine)
    with engine.begin() as conn:
        for key, as_of in (("prior", "2026-01-01T00:00:00+00:00"),
                           ("same", "2026-01-02T00:00:00+00:00"),
                           ("future", "2026-01-03T00:00:00+00:00")):
            conn.execute(insert(table).values(snapshot_id=key, entity_id="synthetic-entity",
                as_of=as_of, identifier_namespace="fraudguard_customer",
                pseudonymization_version="hmac_sha256_v1"))
    rows = _snapshot_rows(engine, "fraud_dna_profiles", "synthetic-entity",
                          "2026-01-02T00:00:00+00:00")
    assert [row["snapshot_id"] for row in rows] == ["prior"]
