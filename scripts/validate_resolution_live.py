#!/usr/bin/env python3
"""Reproducible F16-J2 Resolution harness. Offline is the default; no labels are read.

Run inside the supported API image with the repository mounted read-only and an output directory
mounted separately. Live mode requires --confirm-live and an externally supplied API key.
Evidence is appended and fsynced to JSONL before any derived report is written.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import fcntl
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import uuid
from urllib.parse import urlsplit, urlunsplit
from collections import Counter
from datetime import timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT / "data/synthetic/unified_fraud_v1_2"


class EvidenceJournal:
    """Append-only, sanitized JSONL journal with an fsync per event."""
    def __init__(self, path: Path, investigation_id: str | None = None):
        self.path = path
        self.investigation_id = investigation_id or uuid.uuid4().hex
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        os.chmod(self.path, 0o600)

    def append(self, event: dict[str, Any]) -> None:
        event = {"investigation_id": self.investigation_id, **event}
        raw = json.dumps(event, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        if len(raw.encode("utf-8")) > 64_000:
            raise ValueError("resolution_evidence_event_size_limit")
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(raw + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def recover(self) -> list[dict[str, Any]]:
        records = []
        if not self.path.is_file():
            return records
        with self.path.open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"journal_corrupt_at_line_{line_number}") from exc
        return records


def write_json_atomic(path: Path, value: dict[str, Any]) -> None:
    """Write derived artifacts atomically; the evidence journal is independent of this step."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2, allow_nan=False, default=str)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except BaseException:
        try: os.unlink(temp_path)
        except FileNotFoundError: pass
        raise


def derive_report(events: list[dict[str, Any]], *, inject_error: bool = False) -> dict[str, Any]:
    """Build a report from retained events; intentionally injectable for retention regression."""
    if inject_error:
        raise TypeError("synthetic_report_serialization_failure")
    kinds = Counter(event.get("event") for event in events)
    return {"status": "PASS" if events else "PARTIAL", "event_count": len(events),
            "event_types": dict(kinds), "evidence_recoverable": bool(events)}


class ExperimentalCostLedger:
    """Locked cumulative reservation ledger; unknown provider cost keeps the full reservation."""
    def __init__(self, path: Path, cap_usd: float, reservation_usd: float = 0.20):
        self.path, self.lock_path = path, path.with_suffix(path.suffix + ".lock")
        self.cap_usd, self.reservation_usd = cap_usd, reservation_usd
        path.parent.mkdir(parents=True, exist_ok=True)

    def _locked(self):
        self.lock_path.touch(mode=0o600, exist_ok=True)
        os.chmod(self.lock_path, 0o600)
        handle = self.lock_path.open("r+")
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        return handle

    def _read(self):
        if not self.path.exists():
            return {"cap_usd": self.cap_usd, "entries": []}
        value = json.loads(self.path.read_text(encoding="utf-8"))
        if value.get("cap_usd") != self.cap_usd or not isinstance(value.get("entries"), list):
            raise RuntimeError("experimental_cost_ledger_invalid")
        return value

    def _write(self, value):
        write_json_atomic(self.path, value)
        os.chmod(self.path, 0o600)

    def _committed(self, ledger):
        return sum(float(item.get("charged_usd", 0)) + float(item.get("reserved_usd", 0))
                   for item in ledger["entries"])

    def reserve(self, investigation_id: str, *, experiment: str):
        lock = self._locked()
        try:
            ledger = self._read()
            if any(item.get("investigation_id") == investigation_id for item in ledger["entries"]):
                raise RuntimeError("experimental_cost_ledger_duplicate_investigation")
            if self._committed(ledger) + self.reservation_usd > self.cap_usd + 1e-12:
                raise RuntimeError("experimental_cumulative_budget_insufficient")
            ledger["entries"].append({"investigation_id": investigation_id, "experiment": experiment,
                "status": "RESERVED", "reservation_usd": self.reservation_usd,
                "reserved_usd": self.reservation_usd, "charged_usd": 0.0,
                "cost_known": False, "updated_at": time.time()})
            self._write(ledger)
            return {"reserved_usd": self.reservation_usd, "committed_after_reserve_usd": self._committed(ledger),
                    "remaining_usd": round(self.cap_usd-self._committed(ledger), 8)}
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN); lock.close()

    def reconcile(self, investigation_id: str, *, actual_cost: float | None, http_requests: int,
                  completed: bool):
        lock = self._locked()
        try:
            ledger = self._read()
            entry = next((item for item in ledger["entries"] if item.get("investigation_id") == investigation_id), None)
            if entry is None or entry.get("status") != "RESERVED":
                raise RuntimeError("experimental_cost_ledger_reservation_missing")
            known = (http_requests == 0) or (actual_cost is not None and completed)
            if http_requests == 0:
                charged, held = 0.0, 0.0
            elif known:
                charged, held = float(actual_cost), 0.0
            else:
                charged, held = 0.0, float(entry["reservation_usd"])
            entry.update({"status": "SETTLED" if known else "HELD_UNKNOWN_COST",
                "charged_usd": round(charged, 8), "reserved_usd": round(held, 8),
                "cost_known": bool(known), "reported_actual_cost_usd": actual_cost,
                "http_requests": http_requests, "completed": completed, "updated_at": time.time()})
            self._write(ledger)
            committed = self._committed(ledger)
            return {"status": entry["status"], "charged_usd": entry["charged_usd"],
                "held_reservation_usd": entry["reserved_usd"], "cost_known": entry["cost_known"],
                "committed_usd": round(committed, 8), "remaining_usd": round(self.cap_usd-committed, 8)}
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN); lock.close()


def seed_cost_ledger_from_report(source: Path, destination: Path, cap_usd: float) -> dict[str, Any]:
    """Copy prior ledger entries into a larger authorized cap without reconciling them."""
    if destination.exists():
        raise RuntimeError("experimental_cost_ledger_destination_already_exists")
    prior = json.loads(source.read_text(encoding="utf-8"))
    ledger = prior.get("ledger", prior)
    source_cap = float(ledger.get("cap_usd", 0)) if isinstance(ledger, dict) else 0
    if (not isinstance(ledger, dict) or source_cap <= 0 or source_cap > cap_usd
            or not isinstance(ledger.get("entries"), list)):
        raise RuntimeError("experimental_cost_ledger_seed_invalid")
    entries = ledger["entries"]
    if not entries or any(not isinstance(item, dict) for item in entries):
        raise RuntimeError("experimental_cost_ledger_seed_missing_history")
    committed = sum(float(item.get("charged_usd", 0)) + float(item.get("reserved_usd", 0))
                    for item in entries)
    if committed > cap_usd + 1e-12:
        raise RuntimeError("experimental_cost_ledger_seed_exceeds_cap")
    value = {"cap_usd": cap_usd, "entries": entries}
    write_json_atomic(destination, value)
    os.chmod(destination, 0o600)
    return {"source_sha256": _sha256(source), "entry_count": len(entries),
            "source_cap_usd": source_cap,
            "previously_committed_usd": round(committed, 8),
            "remaining_before_new_reservation_usd": round(cap_usd - committed, 8)}

class OfflineMCPPlanner:
    """Synthetic planner substitute; the tool protocol remains real MCP stdio."""
    def __init__(self):
        self.calls = 0
        self.mcp_result_seen = False

    async def plan(self, *, question, batch, evidence, tools, history, budget):
        from langchain_core.messages import AIMessage
        from fraudguard.resolution_agent import ResolutionPlannerOutput, ResolutionToolCall
        self.calls += 1
        case_refs = [item["case_ref"] for item in batch]
        tool_names = {item.get("name") for item in tools}
        if not {"get_selected_case_evidence", "get_risk_group_profile"} <= tool_names:
            return ResolutionPlannerOutput()
        if self.calls == 1:
            call_data = [("get_selected_case_evidence", {"case_refs": case_refs}),
                         ("get_risk_group_profile", {"group": {"top_n": 5}})]
        elif self.calls == 2:
            self.mcp_result_seen = any(getattr(message, "tool_call_id", None) for message in history)
            call_data = [("get_risk_group_profile", {"group": {"top_n": 5,
                                                                "top_by": "model_score"}})]
        else:
            self.mcp_result_seen = any(getattr(message, "tool_call_id", None) for message in history)
            return ResolutionPlannerOutput()
        calls, wire_calls = [], []
        for index, (name, arguments) in enumerate(call_data, start=1):
            call_id = f"offline-resolution-{self.calls}-{index}"
            wire_calls.append({"id": call_id, "name": name, "args": arguments, "type": "tool_call"})
            calls.append(ResolutionToolCall(id=call_id, name=name, arguments=arguments))
        return ResolutionPlannerOutput(tool_calls=calls,
            assistant_message=AIMessage(content="", tool_calls=wire_calls))

    async def synthesize(self, *, question, batch, evidence, baseline, tool_observations,
                         omitted_tool_observations, history, budget):
        from fraudguard.resolution_agent import ResolutionPlannerOutput, ResolutionProposal
        budget.reserve_invocation({"stage": "synthetic_final_synthesis", "evidence": evidence,
            "observations": tool_observations}, final_synthesis=True)
        proposals = []
        thresholds = __import__("fraudguard.config", fromlist=["rules"]).rules()
        for case in batch:
            case_ref = case["case_ref"]
            case_evidence = evidence.get(case_ref, [])
            refs = [item["evidence_ref"] for item in case_evidence]
            if not refs:
                continue
            critical_refs = [item["evidence_ref"] for item in case_evidence
                if item.get("source") == "operational_rules" and item.get("metrics", {}).get("critical_rule") is True]
            rule_refs = [item["evidence_ref"] for item in case_evidence
                if item.get("source") == "operational_rules" and item.get("metrics", {}).get("rule_id")]
            score_refs = [item["evidence_ref"] for item in case_evidence
                if item.get("source") == "risk_model"]
            elevated = ((case.get("model_score") is not None and
                         case["model_score"] >= thresholds["modelo_riesgo"]["umbral_alto"])
                        or (case.get("rule_score") is not None and
                            case["rule_score"] >= thresholds["clasificador"]["umbral_fraude"]))
            if critical_refs:
                proposal = ResolutionProposal(case_ref=case_ref, action="PRIORITY_ESCALATION",
                    evidence_refs=critical_refs, reason_code="critical_rule_escalation",
                    rationale_codes=["verified_critical_rule"])
            elif elevated and score_refs:
                proposal = ResolutionProposal(case_ref=case_ref, action="PRIORITY_ESCALATION",
                    evidence_refs=score_refs, reason_code="elevated_risk_signal",
                    rationale_codes=["elevated_score_signal"])
            elif rule_refs:
                proposal = ResolutionProposal(case_ref=case_ref, action="CONTINUE_INVESTIGATION",
                    evidence_refs=rule_refs, reason_code="signals_need_review",
                    rationale_codes=["rule_signal_requires_context"])
            elif case.get("missing_fields"):
                proposal = ResolutionProposal(case_ref=case_ref, action="CONTINUE_INVESTIGATION",
                    evidence_refs=refs, reason_code="information_gap",
                    rationale_codes=["information_gap_requires_review"])
            else:
                proposal = ResolutionProposal(case_ref=case_ref, action="ABSTAIN",
                    evidence_refs=refs, reason_code="evidence_insufficient",
                    rationale_codes=["insufficient_positive_evidence"])
            proposals.append(proposal)
        return ResolutionPlannerOutput(proposals=proposals, provider_metadata={"simulated": True})


def _set_runtime_env(mode: str, database: Path, dataset: Path,
                     live_budget_cap_usd: float | None = None) -> None:
    budget_cap = live_budget_cap_usd if live_budget_cap_usd is not None else 1.00
    run_cap = min(0.20, live_budget_cap_usd) if live_budget_cap_usd is not None else 0.20
    os.environ.update({
        "FRAUDGUARD_LLM": "off",
        "FRAUDGUARD_RESOLUTION_ENABLED": "on",
        "FRAUDGUARD_RESOLUTION_LLM_ENABLED": "on" if mode == "live" else "off",
        "FRAUDGUARD_RESOLUTION_POLICY_PROFILE": "BALANCED",
        "FRAUDGUARD_RESOLUTION_EXPERIMENT_CUMULATIVE_BUDGET_USD": f"{budget_cap:.2f}",
        "FRAUDGUARD_RESOLUTION_MAX_HTTP_REQUESTS": "20",
        "FRAUDGUARD_RESOLUTION_MAX_LOGICAL_CALLS": "20",
        "FRAUDGUARD_RESOLUTION_MAX_TOOL_CALLS": "40",
        "FRAUDGUARD_RESOLUTION_MAX_ITERATIONS": "15",
        "FRAUDGUARD_RESOLUTION_MAX_OUTPUT_TOKENS": "4000",
        "FRAUDGUARD_RESOLUTION_MAX_COST_USD": f"{run_cap:.2f}",
        "FRAUDGUARD_RESOLUTION_DEADLINE_SECONDS": "180",
        "FRAUDGUARD_RESOLUTION_FINAL_SYNTHESIS_RESERVE_SECONDS": "30",
        "FRAUDGUARD_RESOLUTION_PARALLEL_TOOL_CALLS": "on",
        "FRAUDGUARD_RESOLUTION_MAX_CONCURRENCY": "1",
        "FRAUDGUARD_RESOLUTION_MAX_CASES_PER_LLM_BATCH": "12",
        "FRAUDGUARD_RESOLUTION_MAX_INPUT_BYTES_UTF8": "131072",
        "FRAUDGUARD_RESOLUTION_MAX_MCP_CONTEXT_BYTES": "65536",
        "FRAUDGUARD_RESOLUTION_HTTP_429_RETRIES": "2",
        "FRAUDGUARD_OPENROUTER_MAX_PROMPT_PRICE": "0.15",
        "FRAUDGUARD_OPENROUTER_MAX_COMPLETION_PRICE": "0.60",
        "FRAUDGUARD_DNA_ENABLED": "on",
        "FRAUDGUARD_DNA_EVENTS_PATH": str(dataset / "events.csv"),
        "FRAUDGUARD_DNA_MANIFEST_PATH": str(dataset / "fraud_dna_manifest.json"),
        "FRAUDGUARD_DNA_INPUT_TIMEZONE": "UTC",
        "FRAUDGUARD_NETWORK_ENABLED": "on",
        "FRAUDGUARD_DB_URL": f"sqlite:///{database}",
        "FRAUDGUARD_INVESTIGATOR_ENABLED": "off",
        "FRAUDGUARD_RAG_ENABLED": "off",
        "MLFLOW_HTTP_REQUEST_MAX_RETRIES": "0",
    })


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _operational_fingerprint(engine, run_id: str) -> tuple[str, str]:
    from sqlalchemy import select
    from fraudguard.audit import casos, decisiones_analista
    keys = ("categoria", "prioridad", "score_modelo", "score_reglas", "escalado_humano", "reglas_activadas")
    rows = engine.connect().execute(select(casos).where(casos.c.run_id == run_id)
        .order_by(casos.c.id.asc())).mappings().all()
    payload = [{key: row[key] for key in keys} for row in rows]
    decisions = engine.connect().execute(select(decisiones_analista).where(
        decisiones_analista.c.run_id == run_id).order_by(decisiones_analista.c.id.asc())).mappings().all()
    human_payload = [{key: row[key] for key in decisiones_analista.c.keys() if key != "id"}
                     for row in decisions]
    combined = {"cases": payload, "human_decisions": human_payload}
    return (hashlib.sha256(json.dumps(combined, sort_keys=True, default=str).encode()).hexdigest(),
            hashlib.sha256(json.dumps(human_payload, sort_keys=True, default=str).encode()).hexdigest())


def _sanitized_tracking_uri(uri: str | None) -> str | None:
    if not uri:
        return None
    parsed = urlsplit(uri)
    if not parsed.scheme:
        return "configured_non_http_uri"
    host = parsed.hostname or ""
    if parsed.port:
        host = f"{host}:{parsed.port}"
    return urlunsplit((parsed.scheme, host, parsed.path, "", ""))


def _wait_for_mlflow_and_configure(observabilidad, *, timeout_seconds: float = 30.0) -> dict[str, Any]:
    """Wait for the isolated tracking service before one-time SDK initialization."""
    from fraudguard import config
    deadline = time.monotonic() + timeout_seconds
    last_reason = "mlflow_not_ready"
    while time.monotonic() < deadline:
        ready, reason = observabilidad.ping(max_edad_s=0)
        if ready:
            observabilidad.verificar()
            if observabilidad.activo():
                import mlflow
                client = mlflow.MlflowClient()
                experiments = client.search_experiments()
                selected = next((item for item in experiments
                    if item.name == config.MLFLOW_EXPERIMENTO), None)
                if selected is None:
                    raise RuntimeError("mlflow_experiment_not_found_after_configuration")
                roundtrip = _verify_mlflow_roundtrip(mlflow=mlflow,
                    experiment_id=str(selected.experiment_id))
                if not roundtrip["write_enqueue_fetch"]:
                    raise RuntimeError("mlflow_trace_roundtrip_failed")
                return {"ready": True, "tracking_uri": _sanitized_tracking_uri(config.MLFLOW_TRACKING_URI),
                    "experiment_name": selected.name, "experiment_id": str(selected.experiment_id),
                    "trace_roundtrip": roundtrip}
            last_reason = "mlflow_sdk_not_configured"
        else:
            last_reason = reason or "mlflow_not_ready"
        time.sleep(0.5)
    raise RuntimeError(f"mlflow_preflight_timeout:{last_reason}")


def _recover_mlflow_traces(*, mlflow, experiment_id: str, resolution_run_id: str,
                           timeout_seconds: float = 20.0) -> list[str]:
    """Flush and correlate exported traces through sanitized span input metadata."""
    deadline = time.monotonic() + timeout_seconds
    flush = getattr(mlflow, "flush_trace_async_logging", None)
    if callable(flush):
        flush()
    client = mlflow.MlflowClient()
    while time.monotonic() < deadline:
        # Only a bounded recent page is scanned. The caller needs one durable correlation proof,
        # not every span emitted by a run; fetching all trace payloads grows memory with history.
        traces = mlflow.search_traces(locations=[experiment_id], max_results=100, flush=True)
        trace_ids = []
        if hasattr(traces, "to_dict"):
            try:
                trace_ids = [row.get("trace_id") for row in traces.to_dict("records")]
            except Exception:
                trace_ids = []
        elif isinstance(traces, list):
            trace_ids = [getattr(getattr(row, "info", row), "trace_id", None) for row in traces]
        for trace_id in filter(None, trace_ids):
            try:
                trace = client.get_trace(trace_id)
            except Exception:
                continue
            data = getattr(trace, "data", None)
            for span in getattr(data, "spans", []) or []:
                inputs = getattr(span, "inputs", None)
                if isinstance(inputs, dict) and inputs.get("resolution_run_id") == resolution_run_id:
                    return [trace_id]
        time.sleep(0.5)
    return []


def _verify_mlflow_roundtrip(*, mlflow, experiment_id: str, timeout_seconds: float = 15.0) -> dict[str, Any]:
    """Prove a sanitized trace can be enqueued, exported, and fetched before any live inference."""
    probe_id = uuid.uuid4().hex
    with mlflow.start_span(name="resolution_trace_preflight") as span:
        span.set_inputs({"resolution_run_id": probe_id, "stage": "preflight_probe"})
        span.set_outputs({"status": "PREFLIGHT_ONLY"})
    flush = getattr(mlflow, "flush_trace_async_logging", None)
    if callable(flush):
        flush()
    trace_ids = _recover_mlflow_traces(mlflow=mlflow, experiment_id=experiment_id,
        resolution_run_id=probe_id, timeout_seconds=timeout_seconds)
    return {"write_enqueue_fetch": bool(trace_ids), "trace_count": len(trace_ids),
            "probe_trace_ids": trace_ids, "correlation_key": "resolution_run_id"}


def run(args: argparse.Namespace) -> int:
    if args.target_case and args.target_cases:
        raise SystemExit("use either --target-case or --target-cases, not both")
    selected_case_list = args.target_cases or ([args.target_case] if args.target_case else [])
    if len(selected_case_list) != len(set(selected_case_list)) or any(
            not re.fullmatch(r"CASE-[0-9]{4}", item) for item in selected_case_list):
        raise SystemExit("target case aliases must be unique CASE-NNNN values")
    if args.mode == "live" and not args.confirm_live:
        raise SystemExit("live mode requires --confirm-live; no inference was made")
    if args.mode == "live" and not bool(os.getenv("OPENROUTER_API_KEY")):
        raise SystemExit("live mode blocked: OPENROUTER_API_KEY is absent")
    if args.mode == "live" and (args.live_budget_cap_usd is None
            or not 0 < args.live_budget_cap_usd <= 0.05
            or args.cut != 27 or len(selected_case_list) != 3):
        raise SystemExit("live mode blocked: require exactly three explicitly selected cases in cut 27 and a per-run cap <= USD 0.05")
    cumulative_cap = (args.live_cumulative_budget_cap_usd or args.live_budget_cap_usd
                      or 0.0)
    if args.mode == "live" and (cumulative_cap < args.live_budget_cap_usd
            or cumulative_cap > args.live_budget_cap_usd + 0.05 + 1e-12):
        raise SystemExit("live mode blocked: cumulative cap may add at most USD 0.05 to the per-run cap")
    cut = args.dataset / f"cuts/cut_{args.cut}.csv"
    if not args.dataset.is_dir() or not cut.is_file():
        raise SystemExit("the unified_fraud_v1_2 dataset and 27-case cut are required")

    db_path = args.database or Path(tempfile.mkdtemp(prefix="resolution-live-")) / "isolated.sqlite"
    _set_runtime_env(args.mode, db_path, args.dataset, args.live_budget_cap_usd)
    # Imports occur after all isolated config is set.
    import pandas as pd
    from sqlalchemy import select
    from fraudguard import config, risk_model
    from fraudguard.audit import AuditLog, casos
    from fraudguard.agents import AuditorAgent, ClasificadorAgent, IngestaAgent, SintetizadorAgent
    from fraudguard.fraud_dna_store import create_schema as create_dna_schema
    from fraudguard.fraud_network_store import create_schema as create_network_schema
    from fraudguard.resolution_evidence import build_resolution_snapshot
    from fraudguard.resolution_policy import simulate_resolution_policy
    from fraudguard.resolution_store import create_schema as create_resolution_schema
    from fraudguard.resolution_agent import ResolutionAgent
    from fraudguard.schemas import IngestaInput, SintetizadorInput
    from scripts.validate_unified_synthetic_dataset import profiles_before
    from fraudguard import observabilidad

    config.DNA_ENABLED = True
    config.NETWORK_ENABLED = True
    config.DNA_EVENTS_PATH = str(args.dataset / "events.csv")
    config.DNA_MANIFEST_PATH = str(args.dataset / "fraud_dna_manifest.json")
    config.DNA_INPUT_TIMEZONE = "UTC"
    cut_df = pd.read_csv(cut, parse_dates=["fecha_hora"])
    if cut_df.cliente_id.nunique() != args.cut:
        raise RuntimeError("cut_case_count_invalid")
    as_of = cut_df.fecha_hora.min().to_pydatetime().replace(tzinfo=timezone.utc)
    profiles = profiles_before(args.dataset, as_of)
    lists_raw = json.loads((args.dataset / "listas.json").read_text(encoding="utf-8"))
    lists = {key: set(lists_raw[key]) for key in
             ("clientes", "tarjetas", "dispositivos", "dominios_email_riesgo")}
    scores = pd.read_csv(args.dataset / "scores_transacciones.csv").set_index("transaction_id")["score"]
    original_score = risk_model.score_transacciones
    risk_model.score_transacciones = lambda ids: scores.reindex(pd.Index(ids)).astype(float)

    harness_id = uuid.uuid4().hex
    journal = EvidenceJournal(args.output_dir / f"resolution_{args.mode}_{harness_id}_capture.jsonl",
                              investigation_id=harness_id)
    ledger_path = args.cost_ledger or (args.output_dir / "resolution_live_v3_cost_ledger.json")
    ledger_cap = (args.live_cumulative_budget_cap_usd or args.live_budget_cap_usd
                  or config.RESOLUTION_EXPERIMENT_CUMULATIVE_BUDGET_USD)
    ledger_seed = None
    if args.mode == "live" and not ledger_path.exists():
        if args.cost_ledger_seed is None and args.live_budget_cap_usd is None:
            raise SystemExit("live mode blocked: existing cumulative cost ledger or explicit seed is required")
        if args.cost_ledger_seed is not None:
            ledger_seed = seed_cost_ledger_from_report(args.cost_ledger_seed, ledger_path, ledger_cap)
    elif args.mode == "live" and args.cost_ledger_seed is not None:
        raise SystemExit("live mode blocked: refusing to overwrite an existing ledger with a seed")
    ledger = ExperimentalCostLedger(ledger_path, ledger_cap,
        reservation_usd=args.live_budget_cap_usd or 0.20)
    experiment = args.experiment or ("A" if args.cut == 27 and selected_case_list else
                                    "C" if args.cut == 95 else "offline")
    ledger_reservation = None
    modules = ["scripts/validate_resolution_live.py", "src/fraudguard/config.py", "src/fraudguard/agents/auditor.py",
        "src/fraudguard/api.py", "src/fraudguard/governance.py",
        "src/fraudguard/agents/clasificador.py", "src/fraudguard/agents/sintetizador.py",
        "src/fraudguard/resolution_agent.py", "src/fraudguard/resolution_evidence.py",
        "src/fraudguard/resolution_policy.py", "src/fraudguard/resolution_store.py",
        "src/fraudguard/transport.py", "src/fraudguard/mcp_server.py"]
    hashes = {path: _sha256(ROOT / path) for path in modules}
    audit = AuditLog(db_path)
    create_dna_schema(audit.engine)
    create_network_schema(audit.engine)
    create_resolution_schema(audit.engine)
    # The standalone harness does not run FastAPI's startup hook. Initialize the
    # configured isolated MLflow backend explicitly so Resolution spans are exported.
    mlflow_preflight = _wait_for_mlflow_and_configure(observabilidad)
    started = time.monotonic()
    run_id = audit.start_run(cut.name, False, "—", origen="f16j2_live_harness")
    try:
        ingested = IngestaAgent(audit, run_id).run(IngestaInput(nombre_archivo=cut.name,
            corte_declarado="09:00", contenido_csv=cut.read_bytes(), id_provenance="synthetic_sha256_v1"))
        audited = AuditorAgent(audit, run_id, perfiles=profiles, listas=lists,
            usar_modelo=True, fraud_dna_enabled=True).run(ingested)
        classified = ClasificadorAgent(audit, run_id, llm=None).run(audited)
        report = SintetizadorAgent(audit, run_id, llm=None).run(
            SintetizadorInput(auditoria=audited, clasificacion=classified))
        audit.guardar_casos(run_id, audited, classified)
        audit.end_run(run_id, estado="completado", latencia_s=time.monotonic()-started,
            id_alerta=report.id_alerta, corte=report.corte, n_casos=len(classified.dictamenes),
            dictamen_reporte=report.dictamen_reporte, informe=report)
        snapshot = build_resolution_snapshot(audit.engine, run_id, include_experimental_sources=True)
        baseline = simulate_resolution_policy(snapshot, profiles=("BALANCED",),
            actor_ref="f16j2-live-baseline")["profiles"]["BALANCED"]
        baseline_event = {"event": "deterministic_baseline_checkpoint", "timestamp": time.time(),
            "operational_run_id": run_id, "source_fingerprint": snapshot.source_fingerprint,
            "case_count": len(snapshot.case_records), "profile": "BALANCED",
            "action_distribution": baseline["counts"], "decision_reason_counts": baseline["decision_reason_counts"],
            "closure_blocker_counts": baseline["closure_blocker_counts"],
            "decisions": baseline["decisions"], "selected_labels_read": False,
            "module_sha256": hashes}
        journal.append(baseline_event)
        # Save the baseline before any potentially external work.
        write_json_atomic(args.output_dir / f"resolution_{args.mode}_{harness_id}_baseline.json", baseline_event)
        before, human_before = _operational_fingerprint(audit.engine, run_id)
        planner = None if args.mode == "live" else OfflineMCPPlanner()
        selected_case_refs = set(selected_case_list) if selected_case_list else None
        if selected_case_refs is not None and args.cut != 27:
            raise RuntimeError("target_case_only_allowed_for_cut_27")
        if args.mode == "live":
            ledger_reservation = ledger.reserve(harness_id, experiment=experiment)
            journal.append({"event": "experimental_budget_reserved", "timestamp": time.time(),
                            **ledger_reservation, "per_run_cap_usd": config.RESOLUTION_MAX_COST_USD,
                            "seed_ledger": ledger_seed})
        result = asyncio.run(ResolutionAgent(engine=audit.engine, audit=audit,
            planner=planner, event_sink=journal.append).execute(operational_run_id=run_id,
                owner_ref="synthetic-resolution-operator", policy_profile="BALANCED",
                planner_case_refs=selected_case_refs))
        budget_summary = result.get("budget") or {}
        ledger_settlement = None
        if args.mode == "live":
            ledger_settlement = ledger.reconcile(harness_id,
                actual_cost=budget_summary.get("actual_cost_usd"),
                http_requests=int(budget_summary.get("http_requests", 0)),
                completed=bool(budget_summary.get("cost_complete")))
            journal.append({"event": "experimental_budget_reconciled", "timestamp": time.time(),
                            **ledger_settlement})
        try:
            import mlflow
            flush_traces = getattr(mlflow, "flush_trace_async_logging", None)
            if callable(flush_traces):
                flush_traces()
        except Exception:
            # MLflow is observational; the durable evidence journal remains authoritative.
            pass
        after, human_after = _operational_fingerprint(audit.engine, run_id)
        journal.append({"event": "operational_invariance", "timestamp": time.time(),
            "operational_run_id": run_id, "fields_unchanged": before == after,
            "fingerprint_before": before, "fingerprint_after": after,
            "human_decisions_unchanged": human_before == human_after,
            "human_decision_fingerprint_before": human_before,
            "human_decision_fingerprint_after": human_after})
        records = journal.recover()
        mlflow_ids = []
        try:
            import mlflow
            mlflow_ids = _recover_mlflow_traces(mlflow=mlflow,
                experiment_id=mlflow_preflight["experiment_id"],
                resolution_run_id=str(result["run"].resolution_run_id))
        except Exception:
            pass
        journal.append({"event": "trace_summary", "timestamp": time.time(),
            "resolution_trace_id": result["run"].trace_id, "mlflow_trace_ids": mlflow_ids,
            "mlflow_configured": bool(config.MLFLOW_TRACKING_URI),
            "mlflow_preflight": mlflow_preflight,
            "correlation_status": "RECOVERED" if mlflow_ids else "NOT_RECOVERED"})
        recovered = journal.recover()
        derived = derive_report(recovered, inject_error=args.inject_report_error)
        final = {"classification": "PASS" if result["run"].status == "COMPLETED" and before == after
            else "PARTIAL", "investigation_id": harness_id, "mode": args.mode,
            "dataset": "unified_fraud_v1_2", "experiment": experiment, "cut": args.cut,
            "target_case": args.target_case, "target_cases": selected_case_list,
            "ledger_reservation": ledger_reservation,
            "ledger_settlement": ledger_settlement,
            "case_count": result["run"].eligible_cases, "resolution_run_id": result["run"].resolution_run_id,
            "status": result["run"].status, "planner_status": result.get("planner_status"),
            "budget": result.get("budget"), "shadow_mode": result["run"].shadow_mode,
            "recommendation_distribution": dict(Counter(item.action for item in result["recommendations"])),
            "recommendation_origin_distribution": dict(Counter(item.recommendation_origin
                for item in result["recommendations"])), "operational_invariance": before == after,
            "human_decisions_unchanged": human_before == human_after,
            "journal_path": str(journal.path.relative_to(ROOT)) if journal.path.is_relative_to(ROOT)
                else str(journal.path), "journal_event_count": len(recovered),
            "derived_journal_summary": derived, "module_sha256": hashes,
            "api_key_present": bool(os.getenv("OPENROUTER_API_KEY")) if args.mode == "live" else None,
            "labels_read": False}
        write_json_atomic(args.output_dir / f"resolution_{args.mode}_{harness_id}_run.json", final)
        return 0 if final["classification"] == "PASS" else 2
    except BaseException as exc:
        # Persist a sanitized failure event before attempting any report serialization.
        try:
            journal.append({"event": "harness_failure", "timestamp": time.time(),
                "operational_run_id": run_id, "exception_type": type(exc).__name__,
                "message_code": str(exc)[:120] if type(exc).__name__ in {"TypeError", "ValueError"} else None,
                "evidence_recoverable": bool(journal.recover())})
        except Exception:
            pass
        if args.mode == "live" and ledger_reservation is not None:
            try:
                observed = journal.recover()
                emitted = [item for item in observed if item.get("event") == "http_request_emitted"]
                settlement = ledger.reconcile(harness_id, actual_cost=None,
                    http_requests=len(emitted), completed=False)
                journal.append({"event": "experimental_budget_reconciled_after_failure",
                    "timestamp": time.time(), **settlement})
            except Exception:
                # An unresolved reservation remains charged in the ledger by design.
                pass
        raise
    finally:
        risk_model.score_transacciones = original_score


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("offline", "live"), default="offline")
    parser.add_argument("--confirm-live", action="store_true")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--database", type=Path, default=None, help="isolated SQLite path; defaults to a fresh temporary file")
    parser.add_argument("--cut", choices=(27, 95), type=int, default=27)
    parser.add_argument("--target-case", type=str, default=None)
    parser.add_argument("--target-cases", nargs="+", type=str, default=None,
        help="explicitly selected case aliases; live validation requires exactly three")
    parser.add_argument("--experiment", choices=("A", "B", "C", "offline"), default=None)
    parser.add_argument("--cost-ledger", type=Path, default=None)
    parser.add_argument("--cost-ledger-seed", type=Path, default=None,
        help="migrate a prior nested report ledger into a new runtime ledger without resetting its entries")
    parser.add_argument("--live-budget-cap-usd", type=float, default=None,
        help="required isolated per-run and ledger cap for bounded live validation; maximum USD 0.05")
    parser.add_argument("--live-cumulative-budget-cap-usd", type=float, default=None,
        help="cumulative ledger cap; seeded reservations are preserved and cap must cover them")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "informes")
    parser.add_argument("--inject-report-error", action="store_true",
        help="offline retention regression: raise after evidence capture and verify journal recovery")
    args = parser.parse_args()
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
