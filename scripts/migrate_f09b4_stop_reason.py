"""Migración aditiva F09-B4: permite etiquetas extensas de guardrails en stop_reason.

PostgreSQL cambia VARCHAR(32) a TEXT sin reescribir ni eliminar filas lógicas.
Ejecutar solo después de un respaldo schema-only, con FRAUDGUARD_LLM=off.
"""
from sqlalchemy import create_engine, text

from fraudguard import config


def main() -> None:
    if config.LLM_MODE != "off":
        raise SystemExit("F09-B4 requiere FRAUDGUARD_LLM=off; no se modificó la base de datos.")
    if not config.DB_URL.startswith(("postgresql://", "postgresql+psycopg://", "postgresql+psycopg2://")):
        raise SystemExit("F09-B4 requiere PostgreSQL; no se modificó ninguna base de datos.")
    engine = create_engine(config.DB_URL, pool_pre_ping=True)
    with engine.begin() as conn:
        actual = conn.execute(text(
            "SELECT data_type FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = 'llamadas_llm' "
            "AND column_name = 'stop_reason'"
        )).scalar_one_or_none()
        if actual is None:
            raise SystemExit("No existe llamadas_llm.stop_reason; la migración no puede continuar.")
        if actual != "text":
            conn.execute(text("ALTER TABLE llamadas_llm ALTER COLUMN stop_reason TYPE TEXT"))
    engine.dispose()
    print("F09-B4: llamadas_llm.stop_reason está en TEXT; datos históricos preservados.")


if __name__ == "__main__":
    main()
