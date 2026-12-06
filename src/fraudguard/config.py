"""Configuración central: rutas, umbrales y parámetros del LLM.

Los valores de negocio (umbrales, pesos de reglas) viven en config/rules.json para que
el equipo los calibre sin tocar código.
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")

# Datos reales (IEEE-CIS, no versionados) en data/. FRAUDGUARD_DATA_DIR apunta a otra carpeta: la app
# usa demo/data/ (datos SINTÉTICOS de scripts/generar_demo.py) cuando no encuentra los datos reales.
REAL_DATA_DIR = ROOT / "data"
DEMO_DATA_DIR = ROOT / "demo" / "data"
DATA_DIR = Path(os.getenv("FRAUDGUARD_DATA_DIR") or REAL_DATA_DIR)
# Sin los datos de Kaggle procesados (p. ej. un integrante que recién clonó), se usa la demo sintética.
if not (DATA_DIR / "processed").is_dir() and os.getenv("FRAUDGUARD_DEMO_SI_FALTAN_DATOS", "1") == "1":
    DATA_DIR = DEMO_DATA_DIR
DEMO = DATA_DIR.resolve() == DEMO_DATA_DIR.resolve()
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
REPORTS_DIR = DATA_DIR / "reports"          # reportes de corte simulados (entradas del sistema)
GROUND_TRUTH_DIR = DATA_DIR / "ground_truth"  # etiquetas isFraud, nunca se envían a los agentes
LOGS_DIR = ROOT / "logs"
OUTPUTS_DIR = ROOT / "outputs"
RULES_PATH = ROOT / "config" / "rules.json"

# Base del producto: PostgreSQL en Docker (FRAUDGUARD_DB_URL); SQLite local si no se define.
AUDIT_DB = Path(os.getenv("FRAUDGUARD_AUDIT_DB", LOGS_DIR / "bitacora.sqlite"))
DB_URL = os.getenv("FRAUDGUARD_DB_URL") or f"sqlite:///{AUDIT_DB}"

# --- LLM: LangChain + OpenRouter (como en el Lab 3) ---
LLM_MODE = os.getenv("FRAUDGUARD_LLM", "auto").lower()   # auto | on | off
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")
LLM_MODEL = os.getenv("FRAUDGUARD_MODELO", "openai/gpt-6-luna")
# Otro proveedor si el principal falla, alcanza su límite de ritmo o entrega una salida inválida.
LLM_MODELO_RESPALDO = os.getenv("FRAUDGUARD_MODELO_RESPALDO", "anthropic/claude-haiku-5.5")
LLM_REASONING_EFFORT = os.getenv("FRAUDGUARD_LLM_REASONING_EFFORT", "").strip().lower()
if LLM_REASONING_EFFORT not in {"", "low", "medium", "high", "xhigh", "max", "minimal", "none"}:
    raise ValueError("FRAUDGUARD_LLM_REASONING_EFFORT no es válido")
# OpenRouter documenta `reasoning` para DeepSeek V4.1 Flash; el SDK LangChain acepta
# `reasoning.effort` como parámetro del request. Mantener el allowlist limitado al modelo verificado.
LLM_REASONING_EFFORT_MODELS = {"deepseek/deepseek-v4.1-flash-1017": frozenset({"low", "medium"})}
OPENROUTER_MAX_PROMPT_PRICE = float(os.getenv("FRAUDGUARD_OPENROUTER_MAX_PROMPT_PRICE", "0.15"))
OPENROUTER_MAX_COMPLETION_PRICE = float(os.getenv("FRAUDGUARD_OPENROUTER_MAX_COMPLETION_PRICE", "0.60"))
if min(OPENROUTER_MAX_PROMPT_PRICE, OPENROUTER_MAX_COMPLETION_PRICE) <= 0:
    raise ValueError("Los precios máximos de OpenRouter deben ser positivos")
# Timeout por intento. Los reintentos los hace LLMClient para que queden en la bitácora.
LLM_TIMEOUT_S = float(os.getenv("FRAUDGUARD_LLM_TIMEOUT_S", "45"))
LLM_MAX_RETRIES = int(os.getenv("FRAUDGUARD_LLM_MAX_RETRIES", "1"))
LLM_MAX_CALLS_PER_RUN = int(os.getenv("FRAUDGUARD_LLM_MAX_CALLS_PER_RUN", "6"))
LLM_MAX_HTTP_REQUESTS_PER_RUN = int(os.getenv("FRAUDGUARD_LLM_MAX_HTTP_REQUESTS_PER_RUN", "6"))
# This guardrail measures the combined UTF-8 byte length of prompt messages, not tokenizer tokens.
# Keep reading the historic variable as a fallback so existing deployments remain compatible.
LLM_MAX_INPUT_BYTES_UTF8 = int(os.getenv(
    "FRAUDGUARD_LLM_MAX_INPUT_BYTES_UTF8",
    os.getenv("FRAUDGUARD_LLM_MAX_INPUT_TOKENS", "10000"),
))
LLM_MAX_INPUT_TOKENS = LLM_MAX_INPUT_BYTES_UTF8  # deprecated Python alias for existing callers
LLM_MAX_OUTPUT_TOKENS = int(os.getenv("FRAUDGUARD_LLM_MAX_OUTPUT_TOKENS", "1200"))
LLM_MAX_CASES_PER_RUN = int(os.getenv("FRAUDGUARD_LLM_MAX_CASES_PER_RUN", "100"))
LLM_MAX_CONCURRENCY = int(os.getenv("FRAUDGUARD_LLM_MAX_CONCURRENCY", "4"))
LLM_TOTAL_TIMEOUT_S = float(os.getenv("FRAUDGUARD_LLM_TOTAL_TIMEOUT_S", "120"))
MAX_ROWS_PER_REPORT = int(os.getenv("FRAUDGUARD_MAX_ROWS_PER_REPORT", "10000"))
if min(LLM_MAX_CALLS_PER_RUN, LLM_MAX_HTTP_REQUESTS_PER_RUN, LLM_MAX_INPUT_BYTES_UTF8, LLM_MAX_OUTPUT_TOKENS,
       LLM_MAX_CASES_PER_RUN, LLM_MAX_CONCURRENCY, MAX_ROWS_PER_REPORT) < 1:
    raise ValueError("Los límites FRAUDGUARD_* deben ser enteros positivos")
if LLM_MAX_RETRIES < 0 or LLM_TIMEOUT_S <= 0 or LLM_TOTAL_TIMEOUT_S <= 0:
    raise ValueError("Retries no puede ser negativo y los plazos deben ser positivos")
# Método de salida estructurada. function_calling fuerza la herramienta (tool_choice) y funciona en la
# mayoría; algunos modelos no aceptan tool_choice forzado (Claude Sonnet 5.5 vía OpenRouter responde
# 400) y usan json_schema (response_format). Se puede forzar con FRAUDGUARD_SO_METODO.
METODO_SO_POR_MODELO = {
    "anthropic/claude-sonnet-5.5": "json_schema",
    "upstage/solar-mini-4-5": "json_schema",
    "deepseek/deepseek-v4.1-flash-1017": "json_schema",
}


def metodo_salida_estructurada(modelo: str) -> str:
    return os.getenv("FRAUDGUARD_SO_METODO") or METODO_SO_POR_MODELO.get(modelo, "function_calling")


def reasoning_params(modelo: str) -> dict | None:
    """Aplica effort solo a modelos cuyo soporte está verificado para el despliegue."""
    if not LLM_REASONING_EFFORT or modelo != LLM_MODEL:
        return None
    supported = LLM_REASONING_EFFORT_MODELS.get(modelo, frozenset())
    if LLM_REASONING_EFFORT not in supported:
        raise ValueError(f"Reasoning effort no verificado para el modelo configurado: {modelo}")
    return {"effort": LLM_REASONING_EFFORT}

# --- MLflow ---
MLFLOW_TRACKING_URI = os.getenv("MLFLOW_TRACKING_URI", "")
MLFLOW_EXPERIMENTO = os.getenv("FRAUDGUARD_MLFLOW_EXPERIMENTO", "fraudguard-agentes")
MODELO_REGISTRADO = os.getenv("FRAUDGUARD_MODELO_REGISTRADO", "fraudguard-riesgo")
ALIAS_CAMPEON = "campeon"

# Clave local para seudonimización HMAC. En producción debe configurarse antes de preparar datos.
HASH_SALT = os.getenv("FRAUDGUARD_HASH_SALT", "")

CORTES = ("09:00", "12:00", "16:00")

CATEGORIAS = (
    "Sin Anomalía (Falso Positivo)",
    "Requiere Seguimiento Menor",
    "Posible Fraude Confirmado",
)
CAT_FP, CAT_SEGUIMIENTO, CAT_FRAUDE = CATEGORIAS


@lru_cache(maxsize=1)
def rules() -> dict:
    with open(RULES_PATH, encoding="utf-8") as f:
        return json.load(f)


def llm_enabled() -> bool:
    if LLM_MODE == "off":
        return False
    return LLM_MODE == "on" or bool(OPENROUTER_API_KEY)
