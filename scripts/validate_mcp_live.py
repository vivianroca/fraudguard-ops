#!/usr/bin/env python3
"""Reproducible F14-E4 MCP validation. Offline mode is the safe default."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

from fastapi.testclient import TestClient
from sqlalchemy import select

from test_f14d2_network_evidence import _fixture_context
from fraudguard import config, observabilidad
from fraudguard.fraud_dna_store import create_schema as create_dna_schema
from fraudguard.fraud_network_store import (create_schema as create_network_schema,
    fraud_network_snapshots, persist_snapshot)
from fraudguard.investigator import Investigator as BaseInvestigator, OpenRouterToolPlanner
from fraudguard.investigator_service import render_investigation_result
import fraudguard.investigator_service as investigator_service
from fraudguard.investigator_store import (
    InvestigatorAuditStore, create_schema as create_investigator_schema,
    investigator_findings, investigator_http_requests, investigator_tool_calls,
    investigations, make_engine, schema_available,
)
from fraudguard.schemas import GraphSnapshot, InvestigationResponse, SharedEntitiesResult
from fraudguard.transport import _BudgetedTransportMixin
from mcp import ClientSession
import httpx


MODEL = "deepseek/deepseek-v4.1-flash-1017"
QUESTION = "¿Qué dispositivos comparte este cliente con otras entidades y cuántas entidades están vinculadas?"
SNAPSHOT_ID = "398c3d6de46ac890649ce2bc7fd59e57"
CAPTURE_PATH = Path(os.getenv("FRAUDGUARD_MCP_VALIDATION_CAPTURE", "/tmp/f14e4_capture.json"))


def configure_limits() -> None:
    config.INVESTIGATOR_ENABLED = True
    config.INVESTIGATOR_MODEL = MODEL
    config.INVESTIGATOR_MAX_LOGICAL_CALLS = 3
    config.INVESTIGATOR_MAX_HTTP_REQUESTS = 3
    config.INVESTIGATOR_MAX_TOOL_CALLS = 2
    config.INVESTIGATOR_MAX_ITERATIONS = 3
    config.INVESTIGATOR_MAX_CONCURRENCY = 1
    config.INVESTIGATOR_MAX_RETRIES = 0
    config.INVESTIGATOR_DEADLINE_SECONDS = 60
    config.INVESTIGATOR_MAX_OUTPUT_TOKENS = 2000
    config.INVESTIGATOR_MAX_INPUT_BYTES_UTF8 = 20000
    config.INVESTIGATOR_MAX_RESULT_BYTES = 8192
    config.INVESTIGATOR_MAX_COST_USD = 0.02
    config.OPENROUTER_MAX_PROMPT_PRICE = 0.15
    config.OPENROUTER_MAX_COMPLETION_PRICE = 0.60


class RequestPolicy:
    """Observe the serialized HTTP boundary; keep only non-content metadata."""
    def __init__(self, context: dict[str, Any], snapshot: GraphSnapshot, credential: str):
        self.context = context
        self.snapshot = snapshot
        self.credential = credential
        self.base_aliases = {context["case_alias"], context["target_entity_alias"]}
        self.context_aliases = (set(context.get("entity_aliases", []))
            | set(context.get("network", {}).get("allowed_aliases", [])) | self.base_aliases)
        self.persistent_ids = [node.node_id for node in snapshot.nodes]
        self.mcp_result: dict | None = None
        self.mcp_aliases: set[str] = set()
        self.mcp_refs: set[str] = set()
        self.requests: list[dict] = []

    @staticmethod
    def aliases(value: str) -> set[str]:
        return set(re.findall(r"\b(?:CASE|ENTITY|ARTIFACT)-\d{4,6}\b", value))

    @staticmethod
    def refs(value: str) -> set[str]:
        return set(re.findall(r"\bNET-EV-\d{4}\b", value))

    def accept_mcp_result(self, tool: str, raw: dict) -> None:
        result = SharedEntitiesResult.model_validate(raw)
        if (tool != "get_shared_entities" or result.status != "AVAILABLE"
                or not result.source_complete or result.target_alias != "ENTITY-0001"):
            raise RuntimeError("mcp_result_not_authorized_for_alias_provenance")
        aliases: set[str] = set()
        refs: set[str] = set()
        def visit(value: Any) -> None:
            if isinstance(value, str):
                aliases.update(self.aliases(value)); refs.update(self.refs(value))
            elif isinstance(value, dict):
                for item in value.values(): visit(item)
            elif isinstance(value, (list, tuple)):
                for item in value: visit(item)
        visit(result.model_dump(mode="json"))
        if not aliases <= self.context_aliases:
            raise RuntimeError("mcp_alias_outside_authorized_context")
        self.mcp_aliases.update(aliases - self.base_aliases)
        self.mcp_refs.update(refs)
        self.mcp_result = result.model_dump(mode="json")

    def inspect(self, payload: dict, actual_bytes: int) -> dict:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        text = raw.decode("utf-8")
        messages = json.dumps(payload.get("messages", []), ensure_ascii=False)
        aliases, refs = self.aliases(messages), self.refs(messages)
        related = aliases - self.base_aliases
        initial = self.mcp_result is None
        if actual_bytes > 20000:
            raise RuntimeError("serialized_request_byte_limit")
        if initial and related:
            raise RuntimeError("related_alias_in_initial_prompt")
        if not initial and not related <= self.mcp_aliases:
            raise RuntimeError("unreturned_alias_in_followup")
        if not refs <= self.mcp_refs:
            raise RuntimeError("unqueried_evidence_reference")
        if any(value and value in text for value in (self.credential, *self.persistent_ids)):
            raise RuntimeError("credential_or_persistent_id_in_request")
        if re.search(r"(?i)\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b", text):
            raise RuntimeError("email_like_value_in_request")
        if re.search(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)", text):
            raise RuntimeError("payment_identifier_like_value_in_request")
        provider = payload.get("provider") or {}
        price = provider.get("max_price") or {}
        checks = {
            "model": payload.get("model") == MODEL,
            "max_tokens": payload.get("max_tokens") == 2000,
            "tool_choice_auto": payload.get("tool_choice") == "auto",
            "parallel_tools_disabled": payload.get("parallel_tool_calls") is False,
            "require_parameters": provider.get("require_parameters") is True,
            "no_fallback": provider.get("allow_fallbacks") is False,
            "data_collection_denied": provider.get("data_collection") == "deny",
            "zdr": provider.get("zdr") is True,
            "prompt_price_cap": price.get("prompt") == 0.15,
            "completion_price_cap": price.get("completion") == 0.60,
            "default_reasoning": "reasoning" not in payload and "reasoning_effort" not in payload,
        }
        if not all(checks.values()):
            raise RuntimeError("model_or_routing_policy_mismatch")
        if initial and any(term in messages for term in (
            "2 entidades", "NET-EV-0001", "NET-EV-0002", "expected_related_entity_count")):
            raise RuntimeError("expected_result_disclosed_initially")
        item = {"sequence": len(self.requests) + 1, "phase": "initial" if initial else "post_mcp",
            "model": payload.get("model"), "body_bytes_utf8": actual_bytes,
            "tool_choice": payload.get("tool_choice"), "max_output_tokens": payload.get("max_tokens"),
            "routing_checks": checks, "message_aliases": sorted(aliases),
            "mcp_authorized_related_aliases": sorted(related), "message_evidence_refs": sorted(refs),
            "persistent_ids_absent": True, "passed": True}
        self.requests.append(item)
        self.persist_capture()
        return item

    def persist_capture(self) -> None:
        CAPTURE_PATH.parent.mkdir(parents=True, exist_ok=True)
        pending = CAPTURE_PATH.with_suffix(".tmp")
        pending.write_text(json.dumps(self.requests, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(pending, 0o600); pending.replace(CAPTURE_PATH)

    def attack(self, payload: dict, *, should_block: bool) -> bool:
        count = len(self.requests)
        blocked = False
        try: self.inspect(payload, len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()))
        except RuntimeError: blocked = True
        if len(self.requests) > count:
            self.requests.pop(); self.persist_capture()
        if blocked != should_block:
            raise AssertionError("privacy_policy_negative_test_mismatch")
        return blocked


class MemoryAudit:
    def __init__(self): self.http=[]; self.tools=[]; self.telemetry=[]; self.counter=0
    def begin(self, *_a, **_k): pass
    def begin_http_request(self, _run, _inv, _agent, _model, sequence):
        self.counter += 1; self.http.append({"id":self.counter,"sequence":sequence,"emitted":False}); return self.counter
    def mark_http_request_emitted(self, row): next(x for x in self.http if x['id']==row)['emitted']=True
    def finish_http_request(self, row, status, latency, error, emitted=True):
        next(x for x in self.http if x['id']==row).update(status_code=status,latency_ms=latency,error_type=error,emitted=emitted)
    def record_http_telemetry(self, _run, _seq, value): self.telemetry.append(dict(value))
    def log_tool(self, _id, requested, executed, status, reason, latency, refs):
        self.tools.append({"requested_tool":requested,"executed_tool":executed,"status":status,"reason":reason,"latency_ms":latency,"evidence_refs":list(refs)})
    def finish(self, *_a, **_k): pass


def install_observers(policy: RequestPolicy):
    original_enforce, original_call = _BudgetedTransportMixin._enforce_provider, ClientSession.call_tool
    def enforce(transport, request):
        original_enforce(transport, request)
        policy.inspect(json.loads(request.content), len(request.content))
    async def call_tool(session, name, arguments=None, **kwargs):
        result = await original_call(session, name, arguments=arguments, **kwargs)
        raw = result.structuredContent
        if not isinstance(raw, dict) and result.content:
            try: raw = json.loads(result.content[0].text)
            except (ValueError, TypeError, AttributeError): raw = None
        if isinstance(raw, dict) and name == "get_shared_entities": policy.accept_mcp_result(name, raw)
        return result
    _BudgetedTransportMixin._enforce_provider = enforce; ClientSession.call_tool = call_tool
    return original_enforce, original_call


def restore_observers(original_enforce, original_call):
    _BudgetedTransportMixin._enforce_provider = original_enforce; ClientSession.call_tool = original_call


def attack_checks(policy: RequestPolicy, context: dict) -> dict:
    base = {"model":MODEL,"max_tokens":2000,"tool_choice":"auto","parallel_tool_calls":False,
        "provider":{"require_parameters":True,"allow_fallbacks":False,"data_collection":"deny","zdr":True,
                    "max_price":{"prompt":0.15,"completion":0.60}},"messages":[{"role":"user","content":QUESTION}]}
    initial = json.loads(json.dumps(base)); initial["messages"][0]["content"] += " ENTITY-0002"
    no_mcp = RequestPolicy(policy.context,policy.snapshot,policy.credential)
    checks={"initial_related_alias_blocked":no_mcp.attack(initial,should_block=True)}
    invented=json.loads(json.dumps(base)); invented["messages"][0]["content"] += " ENTITY-9999"
    checks["invented_followup_alias_blocked"]=policy.attack(invented,should_block=True)
    authorized_alias=sorted(policy.mcp_aliases)[0]
    authorized=json.loads(json.dumps(base)); authorized["messages"][0]["content"] += " "+authorized_alias
    checks["mcp_alias_allowed_after_tool_result"]=not policy.attack(authorized,should_block=False)
    persistent=json.loads(json.dumps(base)); persistent["messages"][0]["content"] += " "+policy.persistent_ids[0]
    checks["persistent_identifier_blocked"]=policy.attack(persistent,should_block=True)
    conflict=json.loads(json.dumps(base)); conflict["provider"]["zdr"]=False
    checks["routing_conflict_blocked"]=policy.attack(conflict,should_block=True)
    unknown_ref=json.loads(json.dumps(base)); unknown_ref["messages"][0]["content"] += " NET-EV-9999"
    checks["unqueried_reference_blocked"]=policy.attack(unknown_ref,should_block=True)
    return checks


async def run_offline() -> dict:
    configure_limits(); config.OPENROUTER_API_KEY="synthetic-offline-only"
    context, case_catalog, snapshot = _fixture_context()
    policy=RequestPolicy(context,GraphSnapshot.model_validate(context["network"]["snapshots"]["90"]),config.OPENROUTER_API_KEY)
    audit=MemoryAudit(); requests=[]
    async def provider(request):
        requests.append(json.loads(request.content))
        if len(requests)==1:
            message={"role":"assistant","content":None,"tool_calls":[{"id":"offline-1","type":"function",
                "function":{"name":"get_shared_entities","arguments":"{\"entity_ref\":\"ENTITY-0001\"}"}}]}; finish="tool_calls"
        else:
            if not policy.mcp_result: raise AssertionError("MCP_result_missing_before_followup")
            message={"role":"assistant","content":json.dumps({"status":"ANSWERED","evidence_refs":policy.mcp_result["evidence_refs"],"limitation_codes":[]})}; finish="stop"
        return httpx.Response(200,json={"id":f"offline-{len(requests)}","object":"chat.completion","created":1,
            "system_fingerprint":None,"model":MODEL,"choices":[{"index":0,"message":message,"finish_reason":finish}],
            "usage":{"prompt_tokens":50,"completion_tokens":10,"total_tokens":60}},request=request)
    original=install_observers(policy)
    try:
        planner=OpenRouterToolPlanner(MODEL,async_transport=httpx.MockTransport(provider))
        result=await BaseInvestigator(planner=planner,audit=audit).investigate(question=QUESTION,context=context,
            role="analista",investigation_id="e"*32)
    finally: restore_observers(*original)
    catalog={**case_catalog,**context["network"]["network_evidence_catalog"]}
    status,response,findings=render_investigation_result(result,context,catalog)
    shared=SharedEntitiesResult.model_validate(policy.mcp_result) if policy.mcp_result else None
    checks=attack_checks(policy,context) if shared else {}
    accepted=bool(shared and (shared.related_entity_count,shared.device_related_entity_count,shared.card_related_entity_count)==(2,2,0)
        and result.get("status")=="EVIDENCE_BACKED" and status=="ANSWERED" and findings
        and all(x.get("source")=="fraud_network" for x in findings) and len(requests)==2 and len(audit.tools)==1
        and all(checks.values()) and all(x["passed"] for x in policy.requests))
    return {"status":"PASS" if accepted else "FAIL","fixture_snapshot_id":snapshot.snapshot_id,
        "transport":"OpenRouter adapter + HTTPX MockTransport; external requests=0","mcp_transport":"stdio real",
        "simulated_http_requests":len(requests),"mcp_calls":len(audit.tools),"investigator_status":result.get("status"),
        "render_status":status,"answer":response,"findings_source":sorted({x["source"] for x in findings}),
        "mcp_result":{"status":shared.status,"target_alias":shared.target_alias,"related_entity_count":shared.related_entity_count,
            "device_related_entity_count":shared.device_related_entity_count,"card_related_entity_count":shared.card_related_entity_count,
            "relations":[{"artifact_type":r.artifact_type,"artifact_alias":r.artifact_alias,
                "related_entities":[x.entity_alias for x in r.related_entities],"evidence_refs":sorted({ref for x in r.related_entities for ref in x.evidence_refs})} for r in shared.relations],
            "evidence_refs":shared.evidence_refs} if shared else None,
        "privacy_and_scope_checks":checks,"serialized_request_metadata":policy.requests,
        "request_bytes_total":sum(x["body_bytes_utf8"] for x in policy.requests),"external_requests":0}


def run_live() -> dict:
    configure_limits()
    if not config.OPENROUTER_API_KEY: raise RuntimeError("live_preflight_credential_absent")
    if config.LLM_MODE!="off" or config.DNA_ENABLED or config.NETWORK_ENABLED:
        raise RuntimeError("live_preflight_operational_flags_not_off")
    if not config.MLFLOW_TRACKING_URI or not config.DB_URL.startswith("postgresql"):
        raise RuntimeError("live_preflight_isolated_backends_missing")
    if not os.getenv("FRAUDGUARD_API_TOKEN_ANALISTA"): raise RuntimeError("live_preflight_analyst_token_absent")
    conservative=3*(20000*0.15+2000*0.60)/1_000_000
    if conservative>0.02: raise RuntimeError("live_preflight_cost_cap")
    context,case_catalog,snapshot=_fixture_context()
    graph=GraphSnapshot.model_validate(context["network"]["snapshots"]["90"])
    if graph.snapshot_id!=SNAPSHOT_ID: raise RuntimeError("live_preflight_snapshot_mismatch")
    policy=RequestPolicy(context,graph,config.OPENROUTER_API_KEY)
    engine=make_engine(config.DB_URL)
    for _ in range(2):
        create_dna_schema(engine); create_network_schema(engine); create_investigator_schema(engine)
    persist_snapshot(engine,graph)  # False is the expected idempotent result if already present.
    with engine.connect() as connection:
        stored_snapshot=connection.execute(select(fraud_network_snapshots).where(
            fraud_network_snapshots.c.snapshot_id==SNAPSHOT_ID)).mappings().one_or_none()
    if (not schema_available(engine) or stored_snapshot is None
            or stored_snapshot["payload_json"]!=graph.model_dump_json()):
        raise RuntimeError("live_preflight_schema_or_snapshot_failed")
    if not observabilidad.ping(max_edad_s=0)[0]: raise RuntimeError("live_preflight_mlflow_unavailable")
    experiment=config.MLFLOW_EXPERIMENTO

    from fraudguard.api import app
    import fraudguard.investigator_service as service
    captured={}; old_audit=service.AuditLog; old_builder=service.build_case_context; old_investigator=service.Investigator
    class SyntheticAudit:
        def query(self,*_a,**_k): return []
    class CapturingInvestigator(BaseInvestigator):
        async def investigate(self,**kwargs):
            result=await super().investigate(**kwargs)
            captured["result"]={"status":result.get("status"),"findings":result.get("findings",[]),
                "limitations":result.get("limitations",[]),"budget":result.get("budget",{}),
                "invocations":[dict(x) for x in self.invocation_telemetry]}
            return result
    service.AuditLog=SyntheticAudit
    service.build_case_context=lambda *_a,**_k:(context,"CASE-0001",{**case_catalog,**context["network"]["network_evidence_catalog"]})
    service.Investigator=CapturingInvestigator
    original=install_observers(policy)
    try:
        with TestClient(app) as client:
            response=client.post("/investigations",json={"run_id":uuid.uuid4().hex,"case_id":1,"question":QUESTION},
                headers={"Authorization":"Bearer "+os.environ["FRAUDGUARD_API_TOKEN_ANALISTA"]})
        http_status=response.status_code
        output=InvestigationResponse.model_validate_json(response.content).model_dump(mode="json") if http_status==200 else None
    finally:
        restore_observers(*original); service.AuditLog=old_audit; service.build_case_context=old_builder; service.Investigator=old_investigator
    investigation_id=output.get("investigation_id") if output else None
    db_summary=None; http_rows=[]; tools=[]; finding_rows=[]
    if investigation_id:
        with engine.connect() as conn:
            db_summary=conn.execute(select(investigations).where(investigations.c.investigation_id==investigation_id)).mappings().one_or_none()
            http_rows=[dict(x) for x in conn.execute(select(investigator_http_requests).where(investigator_http_requests.c.investigation_id==investigation_id).order_by(investigator_http_requests.c.sequence)).mappings().all()]
            tools=[dict(x) for x in conn.execute(select(investigator_tool_calls).where(investigator_tool_calls.c.investigation_id==investigation_id).order_by(investigator_tool_calls.c.id)).mappings().all()]
            finding_rows=[dict(x) for x in conn.execute(select(investigator_findings).where(investigator_findings.c.investigation_id==investigation_id)).mappings().all()]
    import mlflow
    flush=getattr(mlflow,"flush_trace_async_logging",None)
    if flush: flush()
    exp=mlflow.get_experiment_by_name(experiment)
    traces=mlflow.search_traces(experiment_ids=[exp.experiment_id]) if exp else None
    trace_text=traces.to_json(orient="records",force_ascii=False) if traces is not None and not traces.empty else ""
    trace_ids=[str(x) for x in traces.get("trace_id",[]).tolist()] if traces is not None and not traces.empty else []
    sensitive_trace=bool(config.OPENROUTER_API_KEY and config.OPENROUTER_API_KEY in trace_text) or QUESTION in trace_text or any(x in trace_text for x in policy.persistent_ids)
    shared=SharedEntitiesResult.model_validate(policy.mcp_result) if policy.mcp_result else None
    rendered=output.get("findings",[]) if output else []
    refs=set(shared.evidence_refs) if shared else set()
    rows=[r for r in http_rows if r.get("emitted")]
    costs=[r.get("cost_usd") for r in rows]
    known=[x for x in costs if isinstance(x,(int,float))]
    cost_complete=len(known)==len(rows)
    cost_total=sum(known) if cost_complete and rows else None
    expected_semantics=bool(shared and (shared.related_entity_count,shared.device_related_entity_count,shared.card_related_entity_count)==(2,2,0)
        and output and output.get("status")=="ANSWERED" and rendered
        and all(x.get("source")=="fraud_network" for x in rendered)
        and all(x.get("facts",{}).get("artifact_type")=="DEVICE" and x.get("facts",{}).get("related_entity_count_total")==2 for x in rendered)
        and "no constituyen una conclusión de fraude" in output.get("response",""))
    persisted_sources=[x["source"] for x in finding_rows]
    accepted=bool(http_status==200 and expected_semantics and db_summary and len(rows)<=3 and len(policy.requests)<=3
        and len(tools)<=2 and db_summary["logical_calls"]<=3 and db_summary["http_requests"]<=3 and db_summary["tool_calls"]<=2
        and len(policy.requests)==len(rows) and len(rows)>0 and all(x["passed"] for x in policy.requests)
        and all(x.get("evidence_ref") in refs for x in rendered) and persisted_sources and set(persisted_sources)=={"fraud_network"}
        and investigation_id in trace_text and not sensitive_trace and (cost_total is None or cost_total<=0.02))
    safe_mcp=None if not shared else {"status":shared.status,"target_alias":shared.target_alias,"snapshot_id":shared.snapshot_id,
        "as_of":shared.as_of.isoformat() if shared.as_of else None,"window_days":shared.window_days,
        "source_complete":shared.source_complete,"related_entity_count":shared.related_entity_count,
        "device_related_entity_count":shared.device_related_entity_count,"card_related_entity_count":shared.card_related_entity_count,
        "relations":[{"artifact_type":r.artifact_type,"artifact_alias":r.artifact_alias,
            "related_entities":[{"entity_alias":x.entity_alias,"evidence_refs":x.evidence_refs} for x in r.related_entities]} for r in shared.relations],
        "evidence_refs":shared.evidence_refs,"limitation":shared.limitation}
    result={"classification":"PASS" if accepted else ("PARTIAL" if rows else "FAIL"),"investigation_id":investigation_id,
        "api_http_status":http_status,"status":output.get("status") if output else None,"model_requested":MODEL,
        "provider_effective":db_summary.get("provider") if db_summary else None,"finish_reason":[r.get("finish_reason") for r in rows],
        "response":output.get("response") if output else None,"rendered_findings":rendered,"mcp_result_summary":safe_mcp,
        "selected_evidence_refs":captured.get("result",{}).get("findings",[]),"mcp_calls":[{"tool":x["executed_tool"],"status":x["status"],
            "latency_ms":x["latency_ms"],"evidence_refs":json.loads(x["evidence_refs_json"])} for x in tools],
        "serialized_requests":policy.requests,"http_requests":[{k:r.get(k) for k in ("sequence","emitted","status_code","latency_ms","error_type",
            "input_tokens","output_tokens","reasoning_tokens","cost_usd","effective_model","provider","finish_reason")} for r in http_rows],
        "cost":{"actual_total_usd":cost_total,"reported_subtotal_usd":sum(known) if known else None,"complete":cost_complete,
            "conservative_ceiling_usd":0.0126,"authorized_cap_usd":0.02},
        "budgets":{"logical_calls":db_summary.get("logical_calls") if db_summary else None,"http_requests":db_summary.get("http_requests") if db_summary else None,
            "mcp_calls":db_summary.get("tool_calls") if db_summary else None,"maxima":{"logical":3,"http":3,"mcp":2,"iterations":3,"request_bytes_utf8":20000}},
        "persistence":{"postgres_investigation":bool(db_summary),"http_rows":len(http_rows),"mcp_rows":len(tools),"finding_rows":len(finding_rows),
            "finding_sources":persisted_sources,"mlflow_trace_ids":trace_ids,"investigation_correlated":bool(investigation_id and investigation_id in trace_text),
            "trace_secret_or_prompt_detected":sensitive_trace},
        "criteria":{"autonomous_tool_selection":"get_shared_entities" in [x["executed_tool"] for x in tools],"mcp_stdio_result":bool(shared),
            "evidence_verified":bool(rendered and all(x.get("evidence_ref") in refs for x in rendered)),"answered":bool(output and output.get("status")=="ANSWERED"),
            "counts_2_device_0_card":bool(shared and (shared.related_entity_count,shared.device_related_entity_count,shared.card_related_entity_count)==(2,2,0)),
            "principal_excluded":bool(shared and all(link.entity_alias!=shared.target_alias for rel in shared.relations for link in rel.related_entities)),
            "fraud_claim_absent":bool(output and "no constituyen una conclusión de fraude" in output.get("response","")),
            "source_fraud_network":bool(rendered and all(x.get("source")=="fraud_network" for x in rendered)),
            "postgres_mlflow_correlated":bool(db_summary and investigation_id in trace_text),"all_budgets_and_routing":accepted}}
    path=Path(os.getenv("FRAUDGUARD_MCP_LIVE_RESULT","/tmp/f14e4_live_result.json"))
    path.write_text(json.dumps(result,ensure_ascii=False,indent=2,default=str),encoding="utf-8"); os.chmod(path,0o600)
    engine.dispose()
    return result


def main() -> None:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode",choices=("offline","live"),default=os.getenv("FRAUDGUARD_MCP_VALIDATION_MODE","offline"))
    args=parser.parse_args()
    result=asyncio.run(run_offline()) if args.mode=="offline" else run_live()
    print(json.dumps(result,ensure_ascii=False,separators=(",",":"),default=str))
    if result.get("status",result.get("classification")) not in {"PASS"}:
        raise SystemExit(2)


if __name__=="__main__": main()
