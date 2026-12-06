"""Migración aditiva F09-B para telemetría de inferencias LLM.

Sólo PostgreSQL. Agrega columnas nullable a llamadas_llm; no actualiza ni elimina históricos.
Uso en Compose: python scripts/migrate_f09b_openrouter.py
"""
from sqlalchemy import create_engine, text

from fraudguard import config


def main() -> None:
    if not config.DB_URL.startswith(("postgresql://", "postgresql+psycopg://", "postgresql+psycopg2://")):
        raise SystemExit("Esta migración requiere PostgreSQL; no se modificó ninguna base de datos.")
    engine = create_engine(config.DB_URL, pool_pre_ping=True)
    columns = {
        "proveedor": "VARCHAR(128)",
        "modelo_usado": "VARCHAR(128)",
        "reasoning_tokens": "INTEGER",
        "validez_estructural": "BOOLEAN",
        "validez_evidencia": "BOOLEAN",
        "request_id": "VARCHAR(128)",
        "costo_estimado_usd": "DOUBLE PRECISION",
    }
    with engine.begin() as conn:
        for name, sql_type in columns.items():
            conn.execute(text(f"ALTER TABLE llamadas_llm ADD COLUMN IF NOT EXISTS {name} {sql_type}"))
    print("F09-B schema migration: 7 nullable columns ready; existing rows preserved.")


if __name__ == "__main__":
    main()
