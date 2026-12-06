"""Migración aditiva de auditoría para el presupuesto HTTP F09-B2.

No reescribe ni elimina filas históricas. Ejecutar explícitamente durante un
despliegue autorizado, con FRAUDGUARD_LLM=off.
"""
from __future__ import annotations

from sqlalchemy import create_engine, text

from fraudguard import config
from fraudguard.audit import solicitudes_http_llm


def main() -> None:
    if not config.DB_URL.startswith(("postgresql://", "postgresql+psycopg://")):
        raise SystemExit("La migración F09-B2 requiere PostgreSQL; no se modificó la base de datos.")
    engine = create_engine(config.DB_URL, pool_pre_ping=True)
    solicitudes_http_llm.create(engine, checkfirst=True)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE llamadas_llm ADD COLUMN IF NOT EXISTS invocacion_id VARCHAR(32)"))
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_llamadas_llm_invocacion_id ON llamadas_llm (invocacion_id)"
        ))
    engine.dispose()
    print("F09-B2: auditoría HTTP aditiva lista; filas anteriores preservadas.")


if __name__ == "__main__":
    main()
