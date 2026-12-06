#!/usr/bin/env python3
"""Crea las tablas aditivas del Investigator solo con URL explícita de pruebas."""
from __future__ import annotations

import argparse
import os
import sys

from fraudguard.investigator_store import create_schema, make_engine, schema_available


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="aplica en la URL aislada configurada")
    args = parser.parse_args()
    url = os.getenv("FRAUDGUARD_INVESTIGATOR_MIGRATION_DB_URL", "")
    if not url:
        print("BLOCKED: define FRAUDGUARD_INVESTIGATOR_MIGRATION_DB_URL de una base aislada")
        return 2
    if url.startswith(("postgresql://", "postgres://")) and os.getenv("FRAUDGUARD_ALLOW_ISOLATED_POSTGRES_MIGRATION") != "1":
        print("BLOCKED: PostgreSQL exige confirmación local FRAUDGUARD_ALLOW_ISOLATED_POSTGRES_MIGRATION=1")
        return 2
    engine = make_engine(url)
    if not args.apply:
        print(f"DRY RUN: schema_present={schema_available(engine)}; no se aplicó ningún cambio")
        return 0
    create_schema(engine)
    print(f"APPLIED: schema_present={schema_available(engine)}")
    return 0 if schema_available(engine) else 1


if __name__ == "__main__":
    sys.exit(main())
