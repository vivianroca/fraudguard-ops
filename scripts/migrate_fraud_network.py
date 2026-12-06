#!/usr/bin/env python3
"""Create the additive Fraud Network snapshot table on an explicitly isolated database only."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from fraudguard.fraud_network_store import create_schema  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Apply to FRAUDGUARD_NETWORK_MIGRATION_DB_URL")
    args = parser.parse_args()
    url = os.getenv("FRAUDGUARD_NETWORK_MIGRATION_DB_URL", "").strip()
    if not args.apply:
        print("PLAN ONLY: creates fraud_network_snapshots; no connection and no DDL.")
        return
    if not url or not (url.startswith("sqlite:///") or url.startswith("postgresql://")
                       or url.startswith("postgresql+psycopg://")):
        parser.error("Set FRAUDGUARD_NETWORK_MIGRATION_DB_URL to an isolated SQLite/PostgreSQL database.")
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    from sqlalchemy import create_engine
    engine = create_engine(url, future=True, pool_pre_ping=True)
    try:
        create_schema(engine)
        create_schema(engine)  # idempotency check
        print("OK: additive schema created/verified; existing tables were not altered.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
