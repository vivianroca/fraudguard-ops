"""Configuración central: rutas, umbrales y parámetros del LLM.

Los valores de negocio (umbrales, pesos de reglas) viven en config/rules.json para que
el equipo los calibre sin tocar código.
"""
from __future__ import annotations

import json
import os
import re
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

# Fraud DNA is an optional shadow analysis. It is deliberately independent of fraud rules/HITL and
# remains off unless a complete, explicitly-provenanced event stream is configured.
DNA_ENABLED = os.getenv("FRAUDGUARD_DNA_ENABLED", "off").strip().lower() in {"1", "true", "on", "yes"}
DNA_EVENTS_PATH = os.getenv("FRAUDGUARD_DNA_EVENTS_PATH", "").strip()
DNA_MANIFEST_PATH = os.getenv("FRAUDGUARD_DNA_MANIFEST_PATH", "").strip()
DNA_INPUT_TIMEZONE = os.getenv("FRAUDGUARD_DNA_INPUT_TIMEZONE", "America/Guatemala").strip()
DNA_MIN_OBSERVATIONS = int(os.getenv("FRAUDGUARD_DNA_MIN_OBSERVATIONS", "20"))
DNA_MIN_HISTORY_DAYS = int(os.getenv("FRAUDGUARD_DNA_MIN_HISTORY_DAYS", "30"))
DNA_STALE_AFTER_DAYS = int(os.getenv("FRAUDGUARD_DNA_STALE_AFTER_DAYS", "30"))
DNA_WINDOW_MIN_OBSERVATIONS = int(os.getenv("FRAUDGUARD_DNA_WINDOW_MIN_OBSERVATIONS", "5"))
DNA_MIN_SOURCE_COVERAGE_DAYS = int(os.getenv("FRAUDGUARD_DNA_MIN_SOURCE_COVERAGE_DAYS", "120"))
if min(DNA_MIN_OBSERVATIONS, DNA_MIN_HISTORY_DAYS, DNA_STALE_AFTER_DAYS,
       DNA_WINDOW_MIN_OBSERVATIONS, DNA_MIN_SOURCE_COVERAGE_DAYS) < 1:
    raise ValueError("Los límites técnicos FRAUDGUARD_DNA_* deben ser positivos")

# Fraud Network remains an optional experiment and never participates in operational decisions.
NETWORK_ENABLED = os.getenv("FRAUDGUARD_NETWORK_ENABLED", "off").strip().lower() in {"1", "true", "on", "yes"}
NETWORK_MAX_NODES = int(os.getenv("FRAUDGUARD_NETWORK_MAX_NODES", "1000"))
NETWORK_MAX_EDGES = int(os.getenv("FRAUDGUARD_NETWORK_MAX_EDGES", "3000"))
NETWORK_MAX_DEPTH = int(os.getenv("FRAUDGUARD_NETWORK_MAX_DEPTH", "2"))
NETWORK_MAX_RUNTIME_SECONDS = float(os.getenv("FRAUDGUARD_NETWORK_MAX_RUNTIME_SECONDS", "2"))
NETWORK_MAX_RESPONSE_BYTES = int(os.getenv("FRAUDGUARD_NETWORK_MAX_RESPONSE_BYTES", "1048576"))
if min(NETWORK_MAX_NODES, NETWORK_MAX_EDGES, NETWORK_MAX_DEPTH, NETWORK_MAX_RESPONSE_BYTES) < 1 \
        or NETWORK_MAX_RUNTIME_SECONDS <= 0 or NETWORK_MAX_DEPTH > 2:
    raise ValueError("Los límites FRAUDGUARD_NETWORK_* deben ser positivos y depth no puede exceder 2")

# Investigator is an independent MCP/LLM experiment; it never reuses operational model settings.
INVESTIGATOR_ENABLED = os.getenv("FRAUDGUARD_INVESTIGATOR_ENABLED", "off").strip().lower() in {
    "1", "true", "on", "yes"}
INVESTIGATOR_MODEL = os.getenv("FRAUDGUARD_INVESTIGATOR_MODEL", "deepseek/deepseek-v4.1-flash-1017").strip()
INVESTIGATOR_MAX_LOGICAL_CALLS = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_LOGICAL_CALLS", "15"))
INVESTIGATOR_MAX_HTTP_REQUESTS = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_HTTP_REQUESTS", "15"))
INVESTIGATOR_MAX_TOOL_CALLS = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_TOOL_CALLS", "12"))
INVESTIGATOR_MAX_ITERATIONS = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_ITERATIONS", "15"))
INVESTIGATOR_MAX_CONCURRENCY = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_CONCURRENCY", "1"))
INVESTIGATOR_MAX_RETRIES = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_RETRIES", "0"))
INVESTIGATOR_DEADLINE_SECONDS = float(os.getenv("FRAUDGUARD_INVESTIGATOR_DEADLINE_SECONDS", "180"))
INVESTIGATOR_MAX_OUTPUT_TOKENS = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_OUTPUT_TOKENS", "8000"))
INVESTIGATOR_MAX_INPUT_BYTES_UTF8 = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_INPUT_BYTES_UTF8", "64000"))
INVESTIGATOR_MAX_RESULT_BYTES = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_RESULT_BYTES", "8192"))
INVESTIGATOR_MAX_COMPARE_CASES = int(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_COMPARE_CASES", "20"))
INVESTIGATOR_MAX_COST_USD = float(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_COST_USD", "0.25"))
INVESTIGATOR_SESSION_ID = os.getenv("FRAUDGUARD_INVESTIGATOR_SESSION_ID", "default").strip()[:80]
INVESTIGATOR_SESSION_BUDGET_USD = float(os.getenv("FRAUDGUARD_INVESTIGATOR_SESSION_BUDGET_USD", "10.00"))
INVESTIGATOR_MAX_COST_PER_RUN_USD = float(os.getenv("FRAUDGUARD_INVESTIGATOR_MAX_COST_PER_RUN_USD", "0.25"))
if (min(INVESTIGATOR_MAX_LOGICAL_CALLS, INVESTIGATOR_MAX_HTTP_REQUESTS,
        INVESTIGATOR_MAX_TOOL_CALLS, INVESTIGATOR_MAX_ITERATIONS,
        INVESTIGATOR_MAX_CONCURRENCY, INVESTIGATOR_MAX_OUTPUT_TOKENS,
        INVESTIGATOR_MAX_INPUT_BYTES_UTF8, INVESTIGATOR_MAX_RESULT_BYTES) < 1
        or INVESTIGATOR_MAX_LOGICAL_CALLS > 15 or INVESTIGATOR_MAX_HTTP_REQUESTS > 15
        or INVESTIGATOR_MAX_TOOL_CALLS > 12 or INVESTIGATOR_MAX_ITERATIONS > 15
        or not 2 <= INVESTIGATOR_MAX_COMPARE_CASES <= 20
        or INVESTIGATOR_MAX_CONCURRENCY != 1 or INVESTIGATOR_MAX_RETRIES != 0
        or INVESTIGATOR_DEADLINE_SECONDS <= 0 or INVESTIGATOR_MAX_COST_USD <= 0
        or INVESTIGATOR_MAX_COST_PER_RUN_USD > 0.25 or INVESTIGATOR_SESSION_BUDGET_USD > 10.00
        or INVESTIGATOR_SESSION_BUDGET_USD <= 0 or INVESTIGATOR_MAX_COST_PER_RUN_USD <= 0
        or not INVESTIGATOR_SESSION_ID):
    raise ValueError("Límites de Investigator fuera del máximo experimental permitido")

# Fraud Memory is read-only document retrieval; never participates in operational decisions.
RAG_ENABLED = os.getenv("FRAUDGUARD_RAG_ENABLED", "off").strip().lower() in {"1", "true", "on", "yes"}
RAG_DATABASE_URL = os.getenv("FRAUDGUARD_RAG_DATABASE_URL", "").strip()
RAG_EMBEDDING_MODEL = os.getenv("FRAUDGUARD_RAG_EMBEDDING_MODEL", "intfloat/multilingual-e5-small").strip()
RAG_STRATEGY = os.getenv("FRAUDGUARD_RAG_STRATEGY", "lexical").strip().lower()
RAG_MODEL_CACHE = os.getenv("FRAUDGUARD_RAG_MODEL_CACHE", "").strip()
RAG_TOP_K = int(os.getenv("FRAUDGUARD_RAG_TOP_K", "5"))
RAG_MAX_RESULTS = int(os.getenv("FRAUDGUARD_RAG_MAX_RESULTS", "5"))
RAG_MIN_SEMANTIC_SCORE = float(os.getenv("FRAUDGUARD_RAG_MIN_SEMANTIC_SCORE", "0.42"))
RAG_MIN_LEXICAL_SCORE = float(os.getenv("FRAUDGUARD_RAG_MIN_LEXICAL_SCORE", "0.20"))
RAG_MAX_RESPONSE_BYTES = int(os.getenv("FRAUDGUARD_RAG_MAX_RESPONSE_BYTES", "8192"))
RAG_ALLOWED_SOURCES = tuple(item.strip() for item in
    os.getenv("FRAUDGUARD_RAG_ALLOWED_SOURCES", "config/rules.json,knowledge/fraud_memory").split(",")
    if item.strip())
if (RAG_STRATEGY not in {"lexical", "hybrid"}
        or not 1 <= RAG_TOP_K <= 8 or not 1 <= RAG_MAX_RESULTS <= 8
        or RAG_MIN_SEMANTIC_SCORE < 0 or RAG_MIN_SEMANTIC_SCORE > 1
        or RAG_MIN_LEXICAL_SCORE < 0 or RAG_MIN_LEXICAL_SCORE > 1
        or RAG_MAX_RESPONSE_BYTES < 1024):
    raise ValueError("Límites FRAUDGUARD_RAG_* inválidos")

# Fraud Resolution is a separate experimental workload. Shadow Mode is intentionally not
# configurable: there is no supported switch to make recommendations operational in this phase.
RESOLUTION_ENABLED = os.getenv("FRAUDGUARD_RESOLUTION_ENABLED", "off").strip().lower() in {
    "1", "true", "on", "yes"}
RESOLUTION_SHADOW_MODE = True
RESOLUTION_MAX_CASES_PER_RUN = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_CASES_PER_RUN", "200"))
RESOLUTION_MAX_EVIDENCE_PER_RECOMMENDATION = int(
    os.getenv("FRAUDGUARD_RESOLUTION_MAX_EVIDENCE_PER_RECOMMENDATION", "24"))
RESOLUTION_MAX_INPUT_BYTES_UTF8 = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_INPUT_BYTES_UTF8", "131072"))
RESOLUTION_MAX_RESULT_BYTES = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_RESULT_BYTES", "8192"))
# Experimental autonomous Resolution limits. Shadow Mode and all authorization, evidence,
# transport and policy gates remain mandatory. The separate cumulative ledger is enforced by
# the controlled experimental runner; these are ceilings for a single Resolution Run.
RESOLUTION_EXPERIMENT_CUMULATIVE_BUDGET_USD = float(os.getenv(
    "FRAUDGUARD_RESOLUTION_EXPERIMENT_CUMULATIVE_BUDGET_USD", "1.00"))
RESOLUTION_MAX_LOGICAL_CALLS = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_LOGICAL_CALLS", "60"))
RESOLUTION_MAX_HTTP_REQUESTS = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_HTTP_REQUESTS", "60"))
RESOLUTION_MAX_TOOL_CALLS = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_TOOL_CALLS", "100"))
RESOLUTION_MAX_ITERATIONS = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_ITERATIONS", "50"))
RESOLUTION_MAX_CONCURRENCY = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_CONCURRENCY", "1"))
RESOLUTION_MAX_OUTPUT_TOKENS = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_OUTPUT_TOKENS", "16000"))
RESOLUTION_MAX_COST_USD = float(os.getenv("FRAUDGUARD_RESOLUTION_MAX_COST_USD", "0.20"))
RESOLUTION_DEADLINE_SECONDS = float(os.getenv("FRAUDGUARD_RESOLUTION_DEADLINE_SECONDS", "900"))
RESOLUTION_FINAL_SYNTHESIS_RESERVE_SECONDS = float(os.getenv(
    "FRAUDGUARD_RESOLUTION_FINAL_SYNTHESIS_RESERVE_SECONDS", "30"))
RESOLUTION_MAX_MCP_CONTEXT_BYTES = int(os.getenv(
    "FRAUDGUARD_RESOLUTION_MAX_MCP_CONTEXT_BYTES", "65536"))
RESOLUTION_HTTP_429_RETRIES = int(os.getenv("FRAUDGUARD_RESOLUTION_HTTP_429_RETRIES", "2"))
RESOLUTION_PARALLEL_TOOL_CALLS = os.getenv(
    "FRAUDGUARD_RESOLUTION_PARALLEL_TOOL_CALLS", "on").strip().lower() in {"1", "true", "yes", "on"}
RESOLUTION_POLICY_VERSION = os.getenv("FRAUDGUARD_RESOLUTION_POLICY_VERSION",
                                      "resolution-policy-v3.2-independent-assessment").strip()
RESOLUTION_CONFIG_VERSION = os.getenv("FRAUDGUARD_RESOLUTION_CONFIG_VERSION", "resolution-config-v1").strip()
RESOLUTION_DNA_MAX_AGE_DAYS = int(os.getenv("FRAUDGUARD_RESOLUTION_DNA_MAX_AGE_DAYS", "30"))
if (not 1 <= RESOLUTION_MAX_CASES_PER_RUN <= 500
        or not 1 <= RESOLUTION_MAX_EVIDENCE_PER_RECOMMENDATION <= 24
        or not 1024 <= RESOLUTION_MAX_INPUT_BYTES_UTF8 <= 131072
        or not 1024 <= RESOLUTION_MAX_RESULT_BYTES <= 8192
        or not 1 <= RESOLUTION_MAX_LOGICAL_CALLS <= 200
        or not 1 <= RESOLUTION_MAX_HTTP_REQUESTS <= 200
        or not 1 <= RESOLUTION_MAX_TOOL_CALLS <= 300
        or not 1 <= RESOLUTION_MAX_ITERATIONS <= 200
        or RESOLUTION_MAX_CONCURRENCY != 1
        or not 1 <= RESOLUTION_MAX_OUTPUT_TOKENS <= 16000
        or not 0 < RESOLUTION_MAX_COST_USD <= 1.00
        or not 0 < RESOLUTION_EXPERIMENT_CUMULATIVE_BUDGET_USD <= 1.00
        or not 0 < RESOLUTION_DEADLINE_SECONDS <= 3600
        or not 5 <= RESOLUTION_FINAL_SYNTHESIS_RESERVE_SECONDS < RESOLUTION_DEADLINE_SECONDS
        or not 1024 <= RESOLUTION_MAX_MCP_CONTEXT_BYTES <= 65536
        or not 0 <= RESOLUTION_HTTP_429_RETRIES <= 2
        or not 1 <= RESOLUTION_DNA_MAX_AGE_DAYS <= 180
        or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", RESOLUTION_POLICY_VERSION)
        or not RESOLUTION_CONFIG_VERSION):
    raise ValueError("Límites FRAUDGUARD_RESOLUTION_* fuera de los máximos de seguridad")

# Deprecated compatibility setting. Generative Resolution is gated by admin authorization
# and configured OpenRouter credentials; this flag no longer disables that mode.
RESOLUTION_LLM_ENABLED = os.getenv("FRAUDGUARD_RESOLUTION_LLM_ENABLED", "off").strip().lower() in {
    "1", "true", "yes", "on"}
RESOLUTION_POLICY_PROFILE = os.getenv("FRAUDGUARD_RESOLUTION_POLICY_PROFILE", "BALANCED").strip().upper()
if RESOLUTION_POLICY_PROFILE not in {"STRICT", "BALANCED", "FLEXIBLE", "CUSTOM"}:
    raise ValueError("FRAUDGUARD_RESOLUTION_POLICY_PROFILE inválido")
RESOLUTION_MODEL = os.getenv("FRAUDGUARD_RESOLUTION_MODEL",
                             "deepseek/deepseek-v4.1-flash-1017").strip()
RESOLUTION_MAX_CASES_PER_LLM_BATCH = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_CASES_PER_LLM_BATCH", "6"))
RESOLUTION_GENERATIVE_SELECTION_MODE = os.getenv(
    "FRAUDGUARD_RESOLUTION_GENERATIVE_SELECTION_MODE", "LIMITED").strip().upper()
RESOLUTION_MAX_SELECTED_CASES = int(os.getenv("FRAUDGUARD_RESOLUTION_MAX_SELECTED_CASES", "30"))
if (not RESOLUTION_MODEL or not 1 <= RESOLUTION_MAX_CASES_PER_LLM_BATCH <= 12
        or RESOLUTION_GENERATIVE_SELECTION_MODE not in {"LIMITED", "ALL_ELIGIBLE"}
        or not 1 <= RESOLUTION_MAX_SELECTED_CASES <= 200
        or RESOLUTION_MAX_CASES_PER_LLM_BATCH * RESOLUTION_MAX_HTTP_REQUESTS > 2400):
    raise ValueError("Límites/modelo FRAUDGUARD_RESOLUTION fuera de los máximos de seguridad")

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
