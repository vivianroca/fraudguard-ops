"""Helpers compartidos de la suite QA (nombre único para no chocar con otros conftest)."""
from __future__ import annotations

import io

import pandas as pd

# Mismo formato de filas que tests/test_pipeline.py
CLI_HIST, CLI_NUEVO = "1" * 16, "9" * 16


def tx(i, cliente, monto=50.0, minuto=0, corte="09:00", id_alerta="ALR-QA-0900", **extra):
    fila = {"id_alerta": id_alerta, "corte": corte, "transaction_id": i,
            "fecha_hora": f"2018-04-02 08:{minuto:02d}:00", "cliente_id": cliente, "tarjeta_id": "d" * 16,
            "monto": monto, "producto": "W", "tipo_tarjeta": "debit", "red_tarjeta": "visa",
            "dominio_email": "gmail.com", "tipo_dispositivo": None, "dispositivo_id": None}
    fila.update(extra)
    return fila


def csv_bytes(rows: list[dict]) -> bytes:
    buf = io.StringIO()
    pd.DataFrame(rows).to_csv(buf, index=False)
    return buf.getvalue().encode()
