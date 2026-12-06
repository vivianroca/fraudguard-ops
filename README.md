# FraudGuard Ops

**Prototipo de triaje multiagente de alertas de fraude.** Proyecto final de Product Development
(Universidad Galileo, 2026).

Cada día, a las 09:00, 12:00 y 16:00, la plataforma de monitoreo de una institución financiera deja un
reporte de corte con los clientes que superaron umbrales de volumen transaccional: unos 23 casos por
reporte, en su mayoría falsos positivos. Hoy un analista los revisa uno por uno. FraudGuard Ops los
procesa solo, resuelve los casos claros con reglas y un modelo de riesgo, usa un LLM únicamente en la
zona gris, y le entrega al analista una lista priorizada. Las decisiones del analista quedan como
etiquetas para medir y mejorar el sistema.

```
 bandeja de cortes ──► Airflow (09:00 · 12:00 · 16:00, L-V) ──► FastAPI  POST /cortes/siguiente
                                                                   │
        ┌──────────────────────────── 4 agentes ───────────────────┴──────────────────────────────┐
        │ 1 Ingesta y segmentación ─► 2 Auditor de reglas e historial ─► 3 Clasificador ─► 4 Sintetizador │
        │   Pydantic · SHA-256          Z-scores · listas · modelo de       umbrales + LLM     informe +  │
        │   (rechaza CSV inválidos)     riesgo (MLflow @campeon)            en zona gris       resumen LLM│
        └─────────────────────────────────────────────────────────────────────────────────────────┘
                      │                                       │
            PostgreSQL: ejecuciones, casos,          MLflow: trazas de cada corte y cada llamada
            llamadas al LLM, decisiones del          al LLM, Model Registry del modelo de riesgo,
            analista (etiquetas)                     KPIs diarios (DAG fraudguard_monitoreo_diario)
```

| Herramienta | Por qué está (y no por estar) |
|---|---|
| **FastAPI** | Contrato del producto: cortes, alertas, casos, revisión del analista, métricas, salud |
| **Docker Compose** | Todo el producto con un comando: API, PostgreSQL, MLflow y Airflow |
| **Airflow** | Hay procesos periódicos reales: 3 cortes por día y el registro diario de KPIs |
| **MLflow** | Model Registry (la API sirve siempre `fraudguard-riesgo@campeon`), trazas de los agentes y del LLM, KPIs |
| **LangChain + OpenRouter** | Salida estructurada (Pydantic) para dictámenes y resumen, con modelo de respaldo de otro proveedor |
| **Git** | Versiones del código y de las reglas (`config/rules.json`) |

Decisiones y alternativas: [`DECISIONES.md`](DECISIONES.md).

## Reproducir localmente

Requisitos: Git, Docker Desktop con Compose v2 y aproximadamente 5 GB de RAM disponibles. Los puertos
locales predeterminados son API `8001`, MLflow `5002`, Airflow `8080` y PostgreSQL `5433`; todos se
publican en loopback. Se pueden cambiar `FRAUDGUARD_API_PORT` y `MLFLOW_PORT` en `.env`.

```bash
git clone https://github.com/vivianroca/fraudguard-ops.git
cd fraudguard-ops
git switch dev
cp .env.example .env
```

Antes de iniciar, sustituye en `.env` todos los valores `cambiar-*` y los campos vacíos de credenciales
locales por secretos aleatorios únicos (32 bytes como mínimo para salt HMAC y tokens bearer). No uses
credenciales compartidas ni publiques `.env`. La clave `OPENROUTER_API_KEY` puede quedar vacía y
`FRAUDGUARD_LLM=off` mantiene el funcionamiento determinista. No se necesita una clave LLM para la demo.

Valida la configuración y arranca el entorno:

```bash
docker compose config --quiet
docker compose up -d --build
curl -fsS http://127.0.0.1:8001/health
```

- API y documentación interactiva: http://127.0.0.1:8001/docs
- MLflow: http://127.0.0.1:5002
- Airflow: http://127.0.0.1:8080 (usuario `admin`; contraseña local `AIRFLOW_ADMIN_PASSWORD`)
- PostgreSQL: `127.0.0.1:5433` (no se publica en interfaces de red externas)

La API requiere bearer token para sus rutas protegidas. En Swagger, pulsa **Authorize** y utiliza el
token local de analista o administrador de `.env`; no compartas ese valor. Airflow usa internamente
`FRAUDGUARD_API_TOKEN_AIRFLOW`.

En un entorno Airflow nuevo los DAGs se crean pausados por defecto para impedir ejecuciones
programadas inesperadas. Actívalos explícitamente desde Airflow solo cuando se quiera procesar datos.
El servicio `bootstrap` registra el modelo de riesgo en MLflow y lo promueve a `@campeon` si todavía
no existe.

### Datos

- **Sin datos de Kaggle:** la API usa la demo sintética versionada en `demo/data/` (15 cortes ficticios,
  perfiles y scores precalculados). Sirve para reproducir el flujo con etiquetas y entidades sintéticas;
  sus resultados no demuestran rendimiento predictivo en datos reales.
- **Con IEEE-CIS (Kaggle):** descargar `train_transaction.csv.zip` y `train_identity.csv.zip` de
  https://www.kaggle.com/competitions/ieee-fraud-detection/data y preparar los datos:

  ```bash
  python3 -m venv .venv && .venv/bin/pip install -r docker/api/requirements.txt
  .venv/bin/python scripts/extract_data.py ~/Downloads/train_transaction.csv.zip ~/Downloads/train_identity.csv.zip
  PYTHONPATH=src .venv/bin/python -m fraudguard.data_prep      # ~3 min, ~4 GB RAM
  ```

  Esto genera `data/processed/` (base histórica, listas, modelo), `data/reports/` (131 cortes simulados)
  y `data/ground_truth/`. Los datos no se versionan, por la licencia de la competencia.

### LLM (opcional)

El modo inicial recomendado es `FRAUDGUARD_LLM=off`: las decisiones se resuelven por reglas/modelo
local cuando corresponde y la zona gris se escala a revisión humana; la narrativa usa la plantilla
determinista. Para una prueba autorizada se configura una clave individual en `OPENROUTER_API_KEY` y
se habilita explícitamente `FRAUDGUARD_LLM`. Los modelos, límites, ZDR y demás guardrails se configuran
mediante variables documentadas en `.env.example`. `/health` informa si el sistema está degradado.

## Demo

Los DAGs de una instalación nueva se crean pausados. Para procesar la demo sintética, activa
`fraudguard_cortes` deliberadamente y dispara una ejecución manual:

```bash
docker compose exec airflow-scheduler airflow dags unpause fraudguard_cortes
docker compose exec airflow-scheduler airflow dags trigger fraudguard_cortes -c '{"n_cortes": 3}'
./scripts/estado_demo.sh
```

`estado_demo.sh` consulta salud, corridas y últimos cortes. Para explorar alertas, informes, historial,
métricas o registrar una revisión, abre `http://127.0.0.1:8001/docs`, pulsa **Authorize** e introduce
un token de analista o administrador de tu `.env`. La identidad se deriva del bearer token; el payload
de revisión no admite elegir el nombre del analista. Al terminar una demo manual, vuelve a pausar el
DAG:

```bash
docker compose exec airflow-scheduler airflow dags pause fraudguard_cortes
```

## Endpoints

| Método | Ruta | Qué hace |
|---|---|---|
| GET | `/health` | Base, MLflow, LLM y versión del modelo de riesgo; `degradado` con motivos |
| GET | `/bandeja` | Cortes que dejó la plataforma de monitoreo y si ya se procesaron |
| POST | `/cortes/siguiente` | Procesa el siguiente corte pendiente (lo llama Airflow) |
| POST | `/cortes/bandeja/{archivo}` | Procesa un corte específico de la bandeja |
| POST | `/cortes` | Sube un CSV de corte y lo procesa (422 si el archivo es inválido) |
| GET | `/alertas`, `/alertas/{run_id}` | Cortes procesados; detalle con casos priorizados |
| GET | `/alertas/{run_id}/informe` | Informe ejecutivo en Markdown |
| GET | `/clientes/{cliente_id}/casos` | Historial del cliente en todos los cortes, con decisiones del analista |
| POST | `/alertas/{run_id}/revision` | Revisión del analista (etiquetas) |
| GET | `/metricas` · POST `/metricas/registrar` | KPIs; foto de los KPIs en MLflow |
| POST | `/modelo/recargar` | Vuelve a leer el campeón del Model Registry |

Todas las rutas salvo `/health` requieren autenticación. Las rutas administrativas, de Airflow y de
analista aplican roles distintos; consulta `src/fraudguard/api.py` y `src/fraudguard/auth.py` para el
mapa exacto de permisos.

## Pruebas

```bash
docker compose build api
docker run --rm --network none --tmpfs /app/informes:rw,nosuid,nodev,size=16m \
  -v "$PWD/docker-compose.yaml:/app/docker-compose.yaml:ro" -v "$PWD/dags:/app/dags:ro" \
  -e FRAUDGUARD_LLM=off -e OPENROUTER_API_KEY= \
  -e FRAUDGUARD_HASH_SALT=git02-tests-only-hmac-salt-do-not-reuse-0001 \
  fraudguard-ops/api:1.0.0 \
  python -m pytest -q -p no:cacheprovider
```

Las pruebas deterministas usan datos sintéticos, proveedor LLM simulado y SQLite temporal. La prueba
PostgreSQL real requiere habilitación explícita mediante `FRAUDGUARD_TEST_POSTGRES=1` y una base de
prueba; no se ejecuta por defecto. El benchmark con proveedor LLM real es experimental y no forma
parte de la regresión local.

## Estructura

```
src/fraudguard/
  agents/          4 agentes con contrato Pydantic y herramientas permitidas
  orchestrator.py  Ingesta → Auditor → Clasificador → Sintetizador (con spans de MLflow)
  llm.py           LangChain + OpenRouter: salida estructurada, reintentos, respaldo, límite duro
  risk_model.py    modelo de riesgo: campeón de MLflow → copia local → modelo de data_prep
  audit.py         base del producto (SQLAlchemy: PostgreSQL / SQLite)
  observabilidad.py trazas en MLflow que nunca bloquean la API
  api.py           FastAPI
dags/              fraudguard_cortes (3 cortes/día) y fraudguard_monitoreo_diario
config/rules.json  umbrales y pesos de reglas (calibrables sin tocar código)
scripts/           registrar_modelo.py, evaluate.py, data_prep auxiliares, estado_demo.sh
```

