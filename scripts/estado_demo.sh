#!/usr/bin/env bash
# Muestra salud, corridas de Airflow y últimos cortes sin exponer tokens en el host.
#   ./scripts/estado_demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."
API=${API:-http://127.0.0.1:8001}

echo "== Salud de la API"
curl -fsS "$API/health" | python3 -m json.tool

echo; echo "== Últimas corridas del DAG fraudguard_cortes"
docker compose exec -T airflow-scheduler airflow dags list-runs fraudguard_cortes -o plain 2>/dev/null | head -6 || true

echo; echo "== Últimos cortes procesados"
docker compose exec -T api python -c '
import os, sys, urllib.request
req = urllib.request.Request(
    "http://127.0.0.1:8000" + sys.argv[1],
    headers={"Authorization": "Bearer " + os.environ["FRAUDGUARD_API_TOKEN_ANALISTA"]},
)
with urllib.request.urlopen(req, timeout=10) as response:
    sys.stdout.buffer.write(response.read())
' '/alertas?limite=5' | python3 -c '
import json, sys
for a in json.load(sys.stdin):
    print("{:<26} {:<8} {:<11} {:6.1f}s  {:<30} {}".format(a["archivo"], a["origen"] or "", a["estado"],
          a["latencia_s"] or 0, a["dictamen_reporte"] or "", a["conteo_por_categoria"] or a["error"]))
'
