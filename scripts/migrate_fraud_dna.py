#!/usr/bin/env python3
"""Apply the additive Fraud DNA schema to an explicitly selected isolated database.

Default behavior is a no-connection plan. Applying to SQLite requires --apply. PostgreSQL additionally
requires --allow-postgres; never point this command at an active product DB without an approved backup.
"""
from __future__ import annotations

import argparse
import os

from sqlalchemy.engine import make_url

from fraudguard.fraud_dna_store import create_schema, make_engine


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Create the two additive tables")
    parser.add_argument("--allow-postgres", action="store_true",
                        help="Explicitly permit a PostgreSQL target; use an isolated test database")
    args = parser.parse_args()
    url = os.getenv("FRAUDGUARD_DNA_MIGRATION_DB_URL", "").strip()
    if not args.apply:
        print("PLAN ONLY: migration creates fraud_dna_events and fraud_dna_profiles; no connection or DDL.")
        return 0
    if not url:
        parser.error("Set FRAUDGUARD_DNA_MIGRATION_DB_URL to an isolated test database before --apply.")
    parsed = make_url(url)
    if parsed.drivername.startswith("postgres") and not args.allow_postgres:
        parser.error("PostgreSQL requires --allow-postgres and must target an isolated test database.")
    if not parsed.drivername.startswith(("sqlite", "postgres")):
        parser.error("Supported migration targets are SQLite test DBs and explicitly allowed PostgreSQL.")
    engine = make_engine(url)
    try:
        create_schema(engine)
        print(f"Applied idempotent additive schema to {parsed.drivername}; no existing tables altered.")
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
