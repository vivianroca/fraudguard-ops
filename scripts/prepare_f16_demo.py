#!/usr/bin/env python3
"""Create isolated local F16 demo credentials without printing them."""
from __future__ import annotations

import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / ".env.f16demo"


def main() -> None:
    if PATH.exists():
        print("F16 demo environment already exists; left unchanged.")
        return
    values = {
        "OPENROUTER_API_KEY": "",
        "FRAUDGUARD_MODELO": "deepseek/deepseek-v4.1-flash-1017",
        "FRAUDGUARD_MODELO_RESPALDO": "z-ai/glm-5.3-flash",
        "FRAUDGUARD_LLM": "off",
        "FRAUDGUARD_DB_USER": "fraudguard",
        "FRAUDGUARD_DB_PASSWORD": secrets.token_hex(32),
        "AIRFLOW_DB_USER": "airflow",
        "AIRFLOW_DB_PASSWORD": secrets.token_hex(32),
        "AIRFLOW_ADMIN_PASSWORD": secrets.token_urlsafe(32),
        "AIRFLOW_JWT_SECRET": secrets.token_hex(48),
        "FRAUDGUARD_HASH_SALT": secrets.token_hex(48),
        "FRAUDGUARD_API_TOKEN_ANALISTA": secrets.token_urlsafe(48),
        "FRAUDGUARD_API_TOKEN_ADMIN": secrets.token_urlsafe(48),
        "FRAUDGUARD_API_TOKEN_AIRFLOW": secrets.token_urlsafe(48),
        "FRAUDGUARD_API_ANALISTA_ID": "analista-demo",
        "FRAUDGUARD_API_ADMIN_ID": "administrador-demo",
        "MLFLOW_PORT": "15002",
        "FRAUDGUARD_API_PORT": "18001",
        "FRAUDGUARD_DNA_ENABLED": "on",
        "FRAUDGUARD_NETWORK_ENABLED": "on",
        "FRAUDGUARD_INVESTIGATOR_ENABLED": "off",
        "FRAUDGUARD_RAG_ENABLED": "on",
        "FRAUDGUARD_RAG_STRATEGY": "lexical",
        "FRAUDGUARD_RAG_DATABASE_URL": "",
    }
    PATH.write_text("# Local-only F16 isolated demo. Generated securely; never commit.\n" +
                    "".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8")
    PATH.chmod(0o600)
    print("Created .env.f16demo with local random credentials (values not displayed).")


if __name__ == "__main__":
    main()
