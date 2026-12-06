"""Fixtures de la suite QA (iteración 1).

Todo lo de esta carpeta es aditivo: no modifica código de src/, ni config/rules.json, ni las pruebas
existentes. Las corridas de la demo se hacen en otro proceso porque `fraudguard.config` fija rutas al
importarse (mismo patrón que tests/test_demo.py y tests/test_api.py).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest

from fraudguard import config
from fraudguard.audit import AuditLog

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "demo" / "data"

# Corre los 15 cortes de la demo en modo determinista y devuelve un registro por caso, con el tipo
# oculto del generador (normal / pico_legitimo / fraude). El tipo NUNCA llega a los agentes: se
# reconstruye aparte con la misma semilla de scripts/generar_demo.py, sólo para medir.
SCRIPT_DEMO = r"""
import importlib.util, json, sys
import numpy as np, pandas as pd
from fraudguard import config
from fraudguard.audit import AuditLog
from fraudguard.orchestrator import run_pipeline

spec = importlib.util.spec_from_file_location("generar_demo", sys.argv[1])
gd = importlib.util.module_from_spec(spec); spec.loader.exec_module(gd)
tipos = gd._clientes(np.random.default_rng(gd.SEMILLA)).set_index("cliente_id")["tipo"]

idx = pd.read_csv(config.REPORTS_DIR / "_indice_reportes.csv")
n_cortes = int(sys.argv[3])
audit = AuditLog(sys.argv[2])
casos, cortes = [], []
for r in idx.head(n_cortes).itertuples():
    res = run_pipeline(r.archivo, (config.REPORTS_DIR / r.archivo).read_bytes(), corte_declarado=r.corte,
                       use_llm=False, audit=audit, id_provenance="demo_legacy_v0", origen="qa")
    aud = {c.cliente_id: c for c in res.auditoria.casos}
    for d in res.clasificacion.dictamenes:
        casos.append({"archivo": r.archivo, "cliente_id": d.cliente_id, "categoria": d.categoria,
                      "fuente": d.fuente, "escalado": d.escalado_humano, "reglas": d.reglas_activadas,
                      "sin_historial": aud[d.cliente_id].sin_historial,
                      "score_modelo": aud[d.cliente_id].metricas.score_modelo_max,
                      "tipo": str(tipos.get(d.cliente_id, "desconocido"))})
    cortes.append({"archivo": r.archivo, "run_id": res.run_id, "latencia_s": res.latencia_s,
                   "n_casos": len(res.clasificacion.dictamenes),
                   "conteo": res.informe.conteo_por_categoria, "dictamen": res.informe.dictamen_reporte,
                   "llm": res.llm_habilitado, "markdown": res.informe.markdown})
print(json.dumps({"demo": config.DEMO, "casos": casos, "cortes": cortes}))
"""


def correr_demo(tmp_dir: Path, n_cortes: int = 15) -> dict:
    env = {**os.environ, "FRAUDGUARD_DATA_DIR": str(DEMO), "PYTHONPATH": str(ROOT / "src"),
           "FRAUDGUARD_AUDIT_DB": str(tmp_dir / "qa_demo.sqlite"), "FRAUDGUARD_LLM": "off"}
    for k in ("FRAUDGUARD_DB_URL", "MLFLOW_TRACKING_URI", "OPENROUTER_API_KEY"):
        env.pop(k, None)
    out = subprocess.run([sys.executable, "-c", SCRIPT_DEMO, str(ROOT / "scripts" / "generar_demo.py"),
                          str(tmp_dir / "qa_bitacora.sqlite"), str(n_cortes)],
                         env=env, capture_output=True, text=True, check=True, cwd=ROOT)
    return json.loads(out.stdout.strip().splitlines()[-1])


@pytest.fixture(scope="session")
def semana_demo(tmp_path_factory) -> dict:
    """Una sola corrida de la semana demo, compartida por las pruebas de KPIs e invariantes."""
    res = correr_demo(tmp_path_factory.mktemp("semana_demo"))
    res["df"] = pd.DataFrame(res["casos"])
    return res


from qa_helpers import CLI_HIST  # noqa: E402  (fixtures de perfiles usan el mismo ID)


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "qa.sqlite")


@pytest.fixture
def perfiles():
    return pd.DataFrame([
        {"cliente_id": CLI_HIST, "dias_activos": 60, "tx_diarias_media": 3.0, "tx_diarias_std": 1.0,
         "tx_total": 180, "monto_medio": 50.0, "monto_std": 10.0, "monto_max": 90.0},
    ]).set_index("cliente_id")


@pytest.fixture
def listas():
    return {"clientes": set(), "tarjetas": set(), "dispositivos": set(), "dominios_email_riesgo": set()}


@pytest.fixture
def sal_hmac(monkeypatch):
    """Sal fija sólo para la prueba (no toca el .env ni otras pruebas)."""
    monkeypatch.setattr(config, "HASH_SALT", "qa-sal-fija-solo-para-pruebas-0123456789abcdef")
