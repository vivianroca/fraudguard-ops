#!/usr/bin/env python3
"""Validate the Investigator budget ledger in a disposable PostgreSQL schema, without LLM calls."""
from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.engine import make_url

from fraudguard import config
from fraudguard.investigator_store import (
    InvestigatorAuditStore,
    create_schema,
    make_engine,
    schema_available,
)


def main() -> int:
    base_engine = make_engine(config.DB_URL)
    schema = "f16c_budget_check_" + uuid.uuid4().hex[:16]
    test_engine = None
    try:
        with base_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        url = make_url(config.DB_URL)
        query = dict(url.query)
        query["options"] = f"-csearch_path={schema}"
        test_engine = make_engine(url.set(query=query))
        create_schema(test_engine)
        create_schema(test_engine)
        if not schema_available(test_engine):
            raise RuntimeError("isolated_schema_unavailable")

        store = InvestigatorAuditStore(test_engine)
        session_id = "f16c-postgres-check"
        investigation_id = uuid.uuid4().hex
        reserved = store.reserve_session_budget(session_id, 0.10, investigation_id, 0.02)
        settled = store.settle_session_budget(investigation_id, None, 0)
        if reserved["session_reserved_usd"] != 0.02:
            raise RuntimeError("reservation_mismatch")
        if settled["session_spent_usd"] != 0 or settled["session_reserved_usd"] != 0:
            raise RuntimeError("zero_http_settlement_mismatch")
        if settled["session_remaining_usd"] < 0.099999:
            raise RuntimeError("session_budget_changed")
        print("postgres_schema_idempotent=true")
        print("named_parameter_upsert=true")
        print("reserve_and_release_without_http=true")
        print("session_spend_usd=0.0")
        print("provider_requests=0")
        return 0
    finally:
        if test_engine is not None:
            test_engine.dispose()
        with base_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        base_engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
