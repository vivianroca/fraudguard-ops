"""Additive, privacy-minimized audit store for read-only Investigator MCP sessions."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, Float, ForeignKey, Integer, MetaData, String, Table, Text
from sqlalchemy import create_engine, insert, update, select as sa_select, text

INVESTIGATOR_METADATA = MetaData()
investigations = Table(
    "investigations", INVESTIGATOR_METADATA,
    Column("investigation_id", String(32), primary_key=True),
    Column("analyst_ref", String(32), nullable=False),
    Column("case_scope_ref", String(32), nullable=False),
    Column("case_alias", String(32), nullable=False),
    Column("status", String(24), nullable=False),
    Column("result_status", String(24)),
    Column("response_mode", String(32)),
    Column("started_at", String(40), nullable=False),
    Column("finished_at", String(40)),
    Column("latency_ms", Float),
    Column("llm_model", String(128)),
    Column("effective_model", String(128)),
    Column("provider", String(128)),
    Column("logical_calls", Integer, nullable=False, default=0),
    Column("http_requests", Integer, nullable=False, default=0),
    Column("tool_calls", Integer, nullable=False, default=0),
    Column("input_tokens", Integer),
    Column("output_tokens", Integer),
    Column("reasoning_tokens", Integer),
    Column("stop_reason", String(80)),
    Column("finish_reason", String(80)),
    Column("cost_usd", Float),
    Column("cost_reported_sum_usd", Float),
    Column("cost_complete", Boolean),
)

investigator_findings = Table(
    "investigator_findings", INVESTIGATOR_METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("investigation_id", String(32), ForeignKey("investigations.investigation_id"),
           nullable=False, index=True),
    Column("evidence_ref", String(64), nullable=False),
    Column("source", String(24), nullable=False),
    Column("summary", String(500), nullable=False),
    Column("facts_json", Text, nullable=False),
    Column("recorded_at", String(40), nullable=False),
)

investigator_tool_calls = Table(
    "investigator_tool_calls", INVESTIGATOR_METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("investigation_id", String(32), ForeignKey("investigations.investigation_id"), nullable=False,
           index=True),
    Column("requested_tool", String(80), nullable=False),
    Column("executed_tool", String(80)),
    Column("status", String(24), nullable=False),
    Column("reason", String(80)),
    Column("latency_ms", Float, nullable=False),
    Column("evidence_refs_json", Text, nullable=False),
    Column("recorded_at", String(40), nullable=False),
)

investigator_http_requests = Table(
    "investigator_http_requests", INVESTIGATOR_METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("investigation_id", String(32), ForeignKey("investigations.investigation_id"), nullable=False,
           index=True),
    Column("invocation_id", String(32), nullable=False),
    Column("model", String(128), nullable=False),
    Column("sequence", Integer, nullable=False),
    Column("started_at", String(40), nullable=False),
    Column("finished_at", String(40)),
    Column("status", String(24), nullable=False),
    Column("emitted", Boolean, nullable=False, default=False),
    Column("status_code", Integer),
    Column("latency_ms", Float),
    Column("error_type", String(80)),
    Column("input_tokens", Integer),
    Column("output_tokens", Integer),
    Column("reasoning_tokens", Integer),
    Column("cost_usd", Float),
    Column("effective_model", String(128)),
    Column("provider", String(128)),
    Column("finish_reason", String(80)),
)

investigator_budget_sessions = Table(
    "investigator_budget_sessions", INVESTIGATOR_METADATA,
    Column("session_id", String(80), primary_key=True),
    Column("budget_usd", Float, nullable=False),
    Column("spent_usd", Float, nullable=False, default=0),
    Column("reserved_usd", Float, nullable=False, default=0),
    Column("created_at", String(40), nullable=False),
    Column("updated_at", String(40), nullable=False),
)

investigator_budget_reservations = Table(
    "investigator_budget_reservations", INVESTIGATOR_METADATA,
    Column("investigation_id", String(32), primary_key=True),
    Column("session_id", String(80), ForeignKey("investigator_budget_sessions.session_id"),
           nullable=False, index=True),
    Column("reserved_usd", Float, nullable=False),
    Column("charged_usd", Float),
    Column("status", String(16), nullable=False),
    Column("created_at", String(40), nullable=False),
    Column("settled_at", String(40)),
)

investigator_budget_adjustments = Table(
    "investigator_budget_adjustments", INVESTIGATOR_METADATA,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("session_id", String(80), ForeignKey("investigator_budget_sessions.session_id"),
           nullable=False, index=True),
    Column("previous_budget_usd", Float, nullable=False),
    Column("new_budget_usd", Float, nullable=False),
    Column("spent_at_adjustment_usd", Float, nullable=False),
    Column("reserved_at_adjustment_usd", Float, nullable=False),
    Column("reason", String(160), nullable=False),
    Column("recorded_at", String(40), nullable=False),
)


def create_schema(engine) -> None:
    INVESTIGATOR_METADATA.create_all(engine, checkfirst=True)
    # Additive upgrades for an earlier isolated F14 schema; never alter operational tables.
    from sqlalchemy import inspect
    columns = {col["name"] for col in inspect(engine).get_columns("investigations")}
    additions = {"effective_model": "VARCHAR(128)", "provider": "VARCHAR(128)",
                 "reasoning_tokens": "INTEGER", "stop_reason": "VARCHAR(80)",
                 "finish_reason": "VARCHAR(80)", "response_mode": "VARCHAR(32)"}
    with engine.begin() as conn:
        for name, sql_type in additions.items():
            if name not in columns:
                conn.exec_driver_sql(f"ALTER TABLE investigations ADD COLUMN {name} {sql_type}")
        request_columns = {col["name"] for col in inspect(engine).get_columns("investigator_http_requests")}
        request_additions = {"input_tokens": "INTEGER", "output_tokens": "INTEGER",
            "reasoning_tokens": "INTEGER", "cost_usd": "FLOAT", "effective_model": "VARCHAR(128)",
            "provider": "VARCHAR(128)", "finish_reason": "VARCHAR(80)"}
        for name, sql_type in request_additions.items():
            if name not in request_columns:
                conn.exec_driver_sql(f"ALTER TABLE investigator_http_requests ADD COLUMN {name} {sql_type}")
        investigation_columns = {col["name"] for col in inspect(engine).get_columns("investigations")}
        for name, sql_type in {"cost_reported_sum_usd": "FLOAT", "cost_complete": "BOOLEAN"}.items():
            if name not in investigation_columns:
                conn.exec_driver_sql(f"ALTER TABLE investigations ADD COLUMN {name} {sql_type}")


def schema_available(engine) -> bool:
    from sqlalchemy import inspect
    names = set(inspect(engine).get_table_names())
    if not {"investigations", "investigator_tool_calls", "investigator_http_requests",
            "investigator_findings", "investigator_budget_sessions",
            "investigator_budget_reservations", "investigator_budget_adjustments"} <= names:
        return False
    columns = {col["name"] for col in inspect(engine).get_columns("investigations")}
    request_columns = {col["name"] for col in inspect(engine).get_columns("investigator_http_requests")}
    return ({"effective_model", "provider", "reasoning_tokens", "stop_reason", "finish_reason", "response_mode",
             "cost_reported_sum_usd", "cost_complete"} <= columns and
            {"input_tokens", "output_tokens", "reasoning_tokens", "cost_usd", "effective_model",
             "provider", "finish_reason"} <= request_columns)


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class InvestigatorAuditStore:
    def __init__(self, engine):
        self.engine = engine

    def get_or_increase_session_budget(self, session_id: str, budget_usd: float,
                                       reason: str = "authorized_budget_increase") -> dict:
        """Return persistent spend state, increasing a configured cap only with an audit row."""
        now = utcnow()
        with self.engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO investigator_budget_sessions "
                "(session_id,budget_usd,spent_usd,reserved_usd,created_at,updated_at) "
                "VALUES (:sid,:budget,0,0,:now,:now) ON CONFLICT (session_id) DO NOTHING"),
                {"sid": session_id, "budget": budget_usd, "now": now})
            row = conn.execute(sa_select(investigator_budget_sessions).where(
                investigator_budget_sessions.c.session_id == session_id).with_for_update()).mappings().one()
            previous = float(row["budget_usd"])
            if budget_usd < previous - 1e-9:
                raise ValueError("investigator_session_budget_cannot_shrink")
            if budget_usd > previous + 1e-9:
                conn.execute(insert(investigator_budget_adjustments).values(
                    session_id=session_id, previous_budget_usd=previous,
                    new_budget_usd=budget_usd, spent_at_adjustment_usd=float(row["spent_usd"]),
                    reserved_at_adjustment_usd=float(row["reserved_usd"]),
                    reason=reason[:160], recorded_at=now))
                conn.execute(update(investigator_budget_sessions).where(
                    investigator_budget_sessions.c.session_id == session_id).values(
                        budget_usd=budget_usd, updated_at=now))
                row = {**dict(row), "budget_usd": budget_usd}
            spent, reserved, total = (float(row["spent_usd"]), float(row["reserved_usd"]),
                                      float(row["budget_usd"]))
            return {"session_budget_usd": total, "session_spent_usd": spent,
                "session_reserved_usd": reserved,
                "session_remaining_usd": max(0.0, total - spent - reserved)}

    def reserve_session_budget(self, session_id: str, budget_usd: float,
                               investigation_id: str, amount_usd: float) -> dict:
        """Atomically reserve the full per-investigation cap from a persistent session ledger."""
        now = utcnow()
        with self.engine.begin() as conn:
            # Both PostgreSQL and SQLite support this conflict-safe initialization.
            conn.execute(text(
                "INSERT INTO investigator_budget_sessions "
                "(session_id,budget_usd,spent_usd,reserved_usd,created_at,updated_at) "
                "VALUES (:sid,:budget,0,0,:now,:now) ON CONFLICT (session_id) DO NOTHING"),
                {"sid": session_id, "budget": budget_usd, "now": now})
            row = conn.execute(sa_select(investigator_budget_sessions).where(
                investigator_budget_sessions.c.session_id == session_id).with_for_update()).mappings().one()
            previous_budget = float(row["budget_usd"])
            if budget_usd < previous_budget - 1e-9:
                raise ValueError("investigator_session_budget_cannot_shrink")
            if budget_usd > previous_budget + 1e-9:
                conn.execute(insert(investigator_budget_adjustments).values(
                    session_id=session_id, previous_budget_usd=previous_budget,
                    new_budget_usd=budget_usd, spent_at_adjustment_usd=float(row["spent_usd"]),
                    reserved_at_adjustment_usd=float(row["reserved_usd"]),
                    reason="authorized_high_capacity_increase_f16c4", recorded_at=now))
                conn.execute(update(investigator_budget_sessions).where(
                    investigator_budget_sessions.c.session_id == session_id).values(
                        budget_usd=budget_usd, updated_at=now))
                row = {**dict(row), "budget_usd": budget_usd}
            if float(row["spent_usd"]) + float(row["reserved_usd"]) + amount_usd > budget_usd + 1e-9:
                raise ValueError("investigator_session_budget_exhausted")
            active = conn.execute(sa_select(investigator_budget_reservations.c.investigation_id).where(
                investigator_budget_reservations.c.session_id == session_id,
                investigator_budget_reservations.c.status == "RESERVED").limit(1)).first()
            if active:
                raise ValueError("investigator_session_concurrency_limit")
            conn.execute(insert(investigator_budget_reservations).values(
                investigation_id=investigation_id, session_id=session_id,
                reserved_usd=amount_usd, charged_usd=None, status="RESERVED", created_at=now))
            reserved = float(row["reserved_usd"]) + amount_usd
            conn.execute(update(investigator_budget_sessions).where(
                investigator_budget_sessions.c.session_id == session_id).values(
                    reserved_usd=reserved, updated_at=now))
            return {"session_budget_usd": float(row["budget_usd"]),
                    "session_spent_usd": float(row["spent_usd"]),
                    "session_reserved_usd": reserved,
                    "session_remaining_usd": max(0.0, float(row["budget_usd"])
                        - float(row["spent_usd"]) - reserved)}

    def settle_session_budget(self, investigation_id: str, actual_usd: float | None,
                              emitted_requests: int) -> dict:
        """Unknown provider cost is charged at the reservation cap, never silently treated as zero."""
        now = utcnow()
        with self.engine.begin() as conn:
            reservation = conn.execute(sa_select(investigator_budget_reservations).where(
                investigator_budget_reservations.c.investigation_id == investigation_id
            ).with_for_update()).mappings().one()
            if reservation["status"] != "RESERVED":
                row = conn.execute(sa_select(investigator_budget_sessions).where(
                    investigator_budget_sessions.c.session_id == reservation["session_id"]
                )).mappings().one()
                return {"session_budget_usd": float(row["budget_usd"]),
                        "session_spent_usd": float(row["spent_usd"]),
                        "session_reserved_usd": float(row["reserved_usd"]),
                        "session_remaining_usd": max(0.0, float(row["budget_usd"])
                            - float(row["spent_usd"]) - float(row["reserved_usd"]))}
            reserved = float(reservation["reserved_usd"])
            # The reservation protects the full maximum while requests are in flight.
            # Once settled, charge verified provider cost and release the unused reserve.
            # Unknown cost after any emitted request is conservatively charged at the cap.
            charge = 0.0 if emitted_requests == 0 else (
                max(0.0, float(actual_usd)) if actual_usd is not None else reserved)
            session_id = reservation["session_id"]
            row = conn.execute(sa_select(investigator_budget_sessions).where(
                investigator_budget_sessions.c.session_id == session_id).with_for_update()).mappings().one()
            spent = float(row["spent_usd"]) + charge
            pending = max(0.0, float(row["reserved_usd"]) - reserved)
            conn.execute(update(investigator_budget_sessions).where(
                investigator_budget_sessions.c.session_id == session_id).values(
                    spent_usd=spent, reserved_usd=pending, updated_at=now))
            conn.execute(update(investigator_budget_reservations).where(
                investigator_budget_reservations.c.investigation_id == investigation_id).values(
                    charged_usd=charge, status="SETTLED", settled_at=now))
            return {"session_budget_usd": float(row["budget_usd"]),
                    "session_spent_usd": spent, "session_reserved_usd": pending,
                    "session_remaining_usd": max(0.0, float(row["budget_usd"]) - spent - pending)}

    def http_request_summary(self, investigation_id: str) -> tuple[int, float | None]:
        """Return emitted count and a complete cost sum only when every emitted request reports cost."""
        with self.engine.connect() as conn:
            rows = conn.execute(sa_select(investigator_http_requests.c.emitted,
                investigator_http_requests.c.cost_usd).where(
                    investigator_http_requests.c.investigation_id == investigation_id)).all()
        emitted = [row for row in rows if row[0]]
        if not emitted or any(row[1] is None for row in emitted):
            return len(emitted), None
        return len(emitted), sum(float(row[1]) for row in emitted)

    def begin(self, investigation_id: str, analyst_ref: str, case_scope_ref: str,
              case_alias: str, model: str | None) -> None:
        with self.engine.begin() as conn:
            conn.execute(insert(investigations).values(
                investigation_id=investigation_id, analyst_ref=analyst_ref,
                case_scope_ref=case_scope_ref, case_alias=case_alias, status="IN_PROGRESS",
                started_at=utcnow(), llm_model=model,
            ))

    def log_tool(self, investigation_id: str, requested: str, executed: str | None,
                 status: str, reason: str | None, latency_ms: float, evidence_refs: list[str]) -> None:
        safe_refs = [str(ref)[:64] for ref in evidence_refs[:20]]
        with self.engine.begin() as conn:
            conn.execute(insert(investigator_tool_calls).values(
                investigation_id=investigation_id, requested_tool=requested[:80],
                executed_tool=executed[:80] if executed else None, status=status[:24],
                reason=reason[:80] if reason else None, latency_ms=max(0, float(latency_ms)),
                evidence_refs_json=json.dumps(safe_refs), recorded_at=utcnow(),
            ))

    def persist_findings(self, investigation_id: str, findings: list[dict]) -> None:
        """Store locally rendered, source-typed, allowlisted facts only; never prompts/model prose."""
        rows = []
        for finding in findings[:20]:
            facts = finding.get("facts", {})
            safe_facts = {str(key)[:64]: value for key, value in facts.items()
                          if isinstance(value, (str, int, float, bool, type(None)))}
            rows.append({"investigation_id": investigation_id,
                "evidence_ref": str(finding["evidence_ref"])[:64],
                "source": str(finding["source"])[:24],
                "summary": str(finding["summary"])[:500],
                "facts_json": json.dumps(safe_facts, ensure_ascii=False, sort_keys=True),
                "recorded_at": utcnow()})
        if rows:
            with self.engine.begin() as conn:
                conn.execute(insert(investigator_findings), rows)

    def load_authorized_historical_findings(self, analyst_ref: str, case_scope_ref: str,
                                           evidence_refs: list[str]) -> dict[str, dict]:
        """Load only signed-history references persisted under this analyst and exact case scope."""
        requested = list(dict.fromkeys(ref for ref in evidence_refs
            if isinstance(ref, str) and 8 <= len(ref) <= 64))
        if not requested or len(requested) > 100:
            return {}
        allowed_sources = {"case", "fraud_dna", "fraud_network", "fraud_memory", "investigator_analytics"}
        query = (sa_select(investigator_findings.c.evidence_ref,
                           investigator_findings.c.source,
                           investigator_findings.c.summary,
                           investigator_findings.c.facts_json)
            .select_from(investigator_findings.join(investigations,
                investigator_findings.c.investigation_id == investigations.c.investigation_id))
            .where(investigations.c.analyst_ref == analyst_ref,
                   investigations.c.case_scope_ref == case_scope_ref,
                   investigator_findings.c.evidence_ref.in_(requested))
            .order_by(investigator_findings.c.recorded_at.desc())
            .limit(len(requested) * 4))
        recovered: dict[str, dict] = {}
        with self.engine.connect() as conn:
            rows = conn.execute(query).mappings().all()
        for row in rows:
            ref = row["evidence_ref"]
            if ref in recovered or row["source"] not in allowed_sources:
                continue
            try:
                facts = json.loads(row["facts_json"])
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(facts, dict) or not isinstance(row["summary"], str):
                continue
            safe_facts = {str(key)[:64]: value for key, value in facts.items()
                if isinstance(value, (str, int, float, bool, type(None)))}
            recovered[ref] = {"source": row["source"], "summary": row["summary"][:500],
                **safe_facts, "evidence_origin": "authorized_prior_turn"}
        return recovered

    def update_rendered_result(self, investigation_id: str, result_status: str,
                               response_mode: str) -> None:
        with self.engine.begin() as conn:
            conn.execute(update(investigations).where(
                investigations.c.investigation_id == investigation_id).values(
                    result_status=result_status[:24], response_mode=response_mode[:32]))

    # Adapter methods consumed by FraudGuard's hard-budgeted HTTPX transport.
    def begin_http_request(self, run_id: str, invocacion_id: str, agente: str,
                           modelo: str, secuencia: int) -> int:
        with self.engine.begin() as conn:
            result = conn.execute(insert(investigator_http_requests).values(
                investigation_id=run_id, invocation_id=invocacion_id, model=modelo,
                sequence=secuencia, started_at=utcnow(), status="RESERVED", emitted=False,
            ))
            return int(result.inserted_primary_key[0])

    def mark_http_request_emitted(self, row_id: int) -> None:
        with self.engine.begin() as conn:
            conn.execute(update(investigator_http_requests).where(
                investigator_http_requests.c.id == row_id).values(emitted=True, status="EMITTED"))

    def finish_http_request(self, row_id: int, status_code: int | None, latencia_ms: float,
                            tipo_error: str | None, emitted: bool = True) -> None:
        status = "COMPLETED" if status_code is not None else ("FAILED" if emitted else "BLOCKED")
        with self.engine.begin() as conn:
            conn.execute(update(investigator_http_requests).where(
                investigator_http_requests.c.id == row_id).values(
                    finished_at=utcnow(), status=status, status_code=status_code,
                    latency_ms=max(0, float(latencia_ms)),
                    error_type=tipo_error[:80] if tipo_error else None, emitted=emitted,
                ))

    def record_http_telemetry(self, investigation_id: str, sequence: int,
                              usage: dict) -> None:
        """Persist only allowlisted per-request metadata; missing provider values stay NULL."""
        with self.engine.begin() as conn:
            conn.execute(update(investigator_http_requests).where(
                investigator_http_requests.c.investigation_id == investigation_id,
                investigator_http_requests.c.sequence == sequence).values(
                    input_tokens=usage.get("input_tokens"), output_tokens=usage.get("output_tokens"),
                    reasoning_tokens=usage.get("reasoning_tokens"), cost_usd=usage.get("cost_usd"),
                    effective_model=(usage.get("effective_model") or "")[:128] or None,
                    provider=(usage.get("provider") or "")[:128] or None,
                    finish_reason=(usage.get("finish_reason") or "")[:80] or None))

    def finish(self, investigation_id: str, *, status: str, result_status: str,
               latency_ms: float, logical_calls: int, http_requests: int, tool_calls: int,
               input_tokens: int | None = None, output_tokens: int | None = None,
               cost_usd: float | None = None, reasoning_tokens: int | None = None,
               effective_model: str | None = None, provider: str | None = None,
               finish_reason: str | None = None, stop_reason: str | None = None,
               cost_reported_sum_usd: float | None = None,
               cost_complete: bool | None = None) -> None:
        with self.engine.begin() as conn:
            conn.execute(update(investigations).where(
                investigations.c.investigation_id == investigation_id).values(
                    status=status[:24], result_status=result_status[:24], finished_at=utcnow(),
                    latency_ms=max(0, float(latency_ms)), logical_calls=logical_calls,
                    http_requests=http_requests, tool_calls=tool_calls,
                    input_tokens=input_tokens, output_tokens=output_tokens, cost_usd=cost_usd,
                    reasoning_tokens=reasoning_tokens, effective_model=(effective_model or "")[:128] or None,
                    provider=(provider or "")[:128] or None, stop_reason=(stop_reason or "")[:80] or None,
                    finish_reason=(finish_reason or "")[:80] or None,
                    cost_reported_sum_usd=cost_reported_sum_usd,
                    cost_complete=cost_complete,
                ))


def make_engine(database_url: str):
    return create_engine(database_url, future=True, pool_pre_ping=True)
