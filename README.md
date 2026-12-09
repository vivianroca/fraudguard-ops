# FraudGuard Ops

**Plataforma académica para analizar alertas de fraude con evidencia trazable, automatización acotada y revisión humana.** Reúne el pipeline operativo original de cuatro agentes con espacios de investigación y Resolution que separan las señales verificadas, la asistencia generativa y las decisiones autorizadas.

> **Academic Release Candidate:** `v1.0.0-rc.1` · rama `main` · [Repositorio](https://github.com/vivianroca/fraudguard-ops)

FraudGuard Ops procesa cortes de alertas, organiza casos para analistas y permite investigar patrones usando evidencia del mismo Operational Run. Las reglas y métricas permanecen deterministas. Un LLM puede apoyar tareas delimitadas cuando se habilita y autoriza expresamente; no sustituye el control de alcance, las validaciones ni la revisión humana.

Desarrollado en la **Maestría en Ciencia de Datos de Universidad Galileo**, para el curso **Data Science at Work**, como proyecto de Product Development (2026). El historial Git conserva las atribuciones originales de cada commit. La autorización de publicación del equipo no otorga una licencia abierta al código; consulta [PUBLICATION_PERMISSION.md](docs/PUBLICATION_PERMISSION.md).

## Índice

- [Evolución y arquitectura](#evolución-y-arquitectura)
- [Espacios de trabajo](#espacios-de-trabajo)
- [Estado de las funcionalidades](#estado-de-las-funcionalidades)
- [Ejecución determinista y generativa](#ejecución-determinista-y-generativa)
- [Datos](#datos)
- [Seguridad y gobernanza](#seguridad-y-gobernanza)
- [Resultados y alcance de la evidencia](#resultados-y-alcance-de-la-evidencia)
- [Quick Start](#quick-start)
- [Stack tecnológico](#stack-tecnológico)
- [Estructura y documentación](#estructura-y-documentación)
- [Limitaciones y trabajo pendiente](#limitaciones-y-trabajo-pendiente)
- [Autoría, atribuciones y derechos](#autoría-atribuciones-y-derechos)

## Evolución y arquitectura

La arquitectura inicial organizaba el procesamiento de cortes en cuatro agentes operativos: Ingesta, Auditor, Clasificador y Sintetizador. La evolución actual conserva ese flujo y añade dos espacios analíticos con propósitos distintos: **Investigator**, copilot de solo lectura; y **Resolution Agent**, que genera recomendaciones experimentales en Shadow Mode. Fraud DNA, Network Intelligence y Fraud Memory agregan perspectivas complementarias, cada una con sus propios datos, lineage y límites.

```mermaid
flowchart LR
  subgraph Operational[Pipeline operativo]
    Source[CSV / bandeja de cortes] --> Airflow[Airflow]
    Airflow --> API[FastAPI]
    API --> Ingesta[1 · Ingesta y validación]
    Ingesta --> Auditor[2 · Auditor de reglas e historial]
    Auditor --> Clasificador[3 · Clasificador]
    Clasificador --> Sintetizador[4 · Sintetizador de informe]
  end

  subgraph Analytics[Investigación y recomendación]
    UI[React workspace] --> Investigator[Investigator · read-only]
    Investigator --> Planner[Planner]
    Planner --> MCP[MCP server · herramientas autorizadas]
    MCP --> Evidence[Fuentes y evidencia con scope]
    Evidence --> Synthesizer[Synthesizer · síntesis y validación]
    Synthesizer --> Investigator

    UI --> Resolution[Resolution Agent · Shadow Mode]
    Resolution --> Policy[Política y baseline deterministas]
    Resolution --> RPlanner[Planner generativo opcional]
    RPlanner --> REvidence[Recuperación de evidencia por caso]
    REvidence --> RValidate[Synthesizer · schema y evidencia]
    RValidate --> Resolution
    UI --> Copilot[Resolution Copilot]
    Copilot --> Investigator
  end

  subgraph Enrichment[Perspectivas experimentales]
    Events[Eventos sintéticos / históricos compatibles] --> DNA[Fraud DNA]
    Events --> Network[Network Intelligence]
    KB[Fraud Memory · corpus documental] --> RAG[RAG local]
  end

  Ingesta --> PG[(PostgreSQL · ejecuciones y casos)]
  Auditor --> PG
  Clasificador --> PG
  Sintetizador --> PG
  Resolution --> PG
  RValidate --> PG
  Investigator --> PG
  DNA --> PG
  Network --> PG
  RAG --> PG
  Human[Analista · Human Review] --> UI
  Human --> PG
  PG --> Audit[Auditoría y ledgers]
  PG --> Governance[AI Governance]
  API -. trazas y métricas .-> MLflow[MLflow]
  Bootstrap[Bootstrap del modelo] --> MLflow
```

El flujo de Investigator es **Planner → herramientas MCP → síntesis/validación**. Las herramientas son de lectura y el backend valida ejecución, aliases, rol y scope. Resolution reutiliza políticas y recuperación de evidencia propias; sus resultados no cambian categorías, prioridades ni cierres operativos. Airflow programa llamadas a la API en lugar de importar la lógica de negocio.

## Espacios de trabajo

El frontend React reúne estos espacios:

| Workspace | Propósito |
|---|---|
| **Overview** | Salud del entorno, métricas y ejecuciones operativas. |
| **Alert Management** | Casos operativos y flujos existentes de revisión autorizada. |
| **Fraud DNA** | Perfiles longitudinales y señales de comportamiento con lineage/as-of. |
| **Fraud Network** | Relaciones y snapshots de red; análisis experimental independiente. |
| **Investigator** | Filtros, análisis, selección explícita, evidencia MCP y chat de solo lectura. |
| **Fraud Resolution** | Recommendation Explorer, métricas, simulación de políticas y grupos A/B. Incluye Human Review experimental y Resolution Copilot. |
| **Fraud Memory** | Búsqueda documental RAG; similitud documental no equivale a riesgo de fraude. |
| **Audit & Monitoring** | Auditoría, estado de servicios y acceso a FastAPI Docs. |
| **AI Governance** | Telemetría y costos persistidos, distinguiendo importes confirmados de exposición desconocida. |
| **Configuration** | Configuración efectiva/versionada, límites y administración autorizada. |

Investigator exporta los turnos disponibles en la sesión actual como HTML autónomo. El archivo puede abrirse offline; no reconstruye conversaciones que no estén disponibles o persistidas.

## Estado de las funcionalidades

| Estado | Componentes | Alcance comprobado |
|---|---|---|
| **Operativo** | Pipeline original de Ingesta, Auditor, Clasificador y Sintetizador; API, PostgreSQL y orquestación Airflow. | La ruta determinista procesa datos y reglas disponibles. Los DAGs nuevos nacen pausados. |
| **Experimental, con guardrails** | Fraud Investigator, Fraud Resolution, Human Review, Fraud DNA, Fraud Network, Fraud Memory y capacidades generativas. | Investigator es de solo lectura. Resolution opera en Shadow Mode; Human Review registra feedback experimental y no cambia Alert Management. DNA/Network/RAG no son dictámenes de fraude. |
| **Gobernanza disponible** | AI Governance y Configuration. | Consultan telemetría persistida y aplican cambios administrativos versionados dentro de límites backend; desconocidos, reservas y costos confirmados mantienen estados separados. |
| **Pendiente o limitado** | Artefacto HGB entrenado, proveedor LLM live, transcript histórico completo y validación en todas las arquitecturas. | El HGB no se redistribuye; la demo usa scores fixture. El modo generativo requiere credenciales propias y no se valida durante el Quick Start. La exportación incluye solo turnos disponibles. |

El modo **determinista** funciona sin credenciales de proveedor y es el predeterminado en una instalación nueva. El modo **generativo** requiere que el administrador configure explícitamente OpenRouter y habilite `FRAUDGUARD_LLM`; iniciar sesión o abrir la aplicación no genera solicitudes.

## Ejecución determinista y generativa

| Modo | Qué hace | Qué no implica |
|---|---|---|
| **Determinista** | Ejecuta validaciones, reglas, métricas, política y plantillas con los datos disponibles. Es la ruta predeterminada y no requiere una API key externa. | No convierte scores sintéticos en predicciones de un modelo HGB. |
| **Generativo** | Si está habilitado, autorizado y dentro de los límites, permite usar un LLM para tareas delimitadas. Resolution selecciona casos elegibles explícitamente y los procesa en batches secuenciales con presupuesto global por run. | No se inicia por cargar la página ni por cambiar filtros; no ejecuta decisiones operativas. “Accepted” en telemetría es estado de validación de una propuesta, no aceptación humana ni precisión predictiva. |

El modo generativo del pipeline operativo, Investigator y Resolution se configura con controles independientes. En particular, Investigator requiere una pregunta explícita; Resolution requiere iniciar un run. Las ejecuciones Resolution permanecen en **Shadow Mode**. Human Review registra feedback experimental append-only sin aplicarlo a Alert Management.

## Datos

| Fuente | Uso y límites |
|---|---|
| **IEEE-CIS / Fraud Detection** | Dataset original de la competencia Kaggle, útil para preparación histórica y entrenamiento/evaluación local. No se redistribuye en este repositorio por sus condiciones de uso. El campo `isFraud` no forma parte de las entradas operativas de los agentes. |
| **Fixtures sintéticos del demo** | Datos versionados para reproducir el flujo sin descargar Kaggle ni usar información de clientes reales. |
| **Unified Synthetic v1.2** | `data/synthetic/unified_fraud_v1_2/`: seed `20261207`, source `unified-fraud-20261207`, lineage y manifiestos con hashes, 600 días de eventos y cortes de 27, 95 y 200 casos. La incorporación a PostgreSQL del demo es un paso explícito, separado del arranque de Compose. |
| **Scores transaccionales sintéticos** | Valores precalculados incluidos para reproducir la demo. No son resultados de inferencia del HistGradientBoosting (HGB) preentrenado. |
| **Patrones y relaciones** | El generador crea escenarios conductuales sintéticos, cambios de frecuencia/monto y entidades con relaciones compartidas. Fraud DNA y Network Intelligence los analizan como fuentes experimentales con namespace y temporalidad propios; snapshots incompatibles no se mezclan. |
| **Ground truth** | `evaluation_reserved/ground_truth.csv` contiene etiquetas exclusivamente sintéticas. Está separado del runtime: no se envía a prompts, recomendaciones ni herramientas MCP operacionales. La validación experimental debe realizarse después de congelar los resultados que se evaluarán. |

El generador rehúsa sobrescribir un directorio de salida no vacío. Consulta [la guía del dataset](data/synthetic/unified_fraud_v1_2/README.md) y el importador `scripts/incorporate_unified_demo.py`. La instalación no requiere Kaggle.

## Seguridad y gobernanza

- **Guardrails backend:** autenticación, roles, validación de scope, límites de respuesta y presupuesto no dependen de controles visuales ni prompts.
- **Roles:** analista y administrador tienen permisos distintos; identidad de auditoría deriva del bearer autenticado.
- **Evidence-first:** findings y respuestas conservan referencias verificables. Datos ausentes, evidencia insuficiente, problemas de herramienta y restricciones de alcance se distinguen; ausencia de evidencia no equivale a ausencia de fraude.
- **Shadow Mode:** Resolution no cierra alertas ni modifica decisiones operativas. Sus recomendaciones y Human Review permanecen en persistencia experimental separada.
- **Human-in-the-loop:** el feedback humano requiere selección explícita y confirmación; lotes inválidos no se persisten parcialmente. Los registros experimentales son append-only.
- **Presupuesto y recursos:** límites globales por run/investigación, reservas, conciliación, idempotencia y deadline. Costos confirmados y exposición desconocida se presentan por separado.
- **Trazabilidad:** lineage/as-of, configuración efectiva, versiones y eventos técnicos sanitizados se asocian a ejecuciones. MLflow y telemetría no deben impedir el procesamiento operativo.
- **Autonomía controlada:** un LLM puede seleccionar herramientas permitidas en Investigator, pero no alterar reglas, scores, casos fuera de scope ni decisiones humanas. La selección visual no amplía el alcance autorizado.
- **Secretos locales:** los scripts crean credenciales locales que no deben publicarse. `.env`, `.env.f16demo`, tokens y claves OpenRouter están excluidos de Git.

## Resultados y alcance de la evidencia

Los números siguientes provienen de pruebas e informes documentados en [`docs/evidence/f16_release_candidate_evidence.md`](docs/evidence/f16_release_candidate_evidence.md). Indican cobertura de ejecución o aceptación técnica; **no son medidas de precisión sobre fraude real**.

- **Aceptación F16 histórica:** 181 pruebas aprobadas, 0 fallidas y 1 omitida; además, una validación PostgreSQL aislada aprobada. La suite offline posterior de la Release Candidate registró 496 aprobadas, 8 omitidas y 2 xfailed.
- **Multibatch determinista:** particionamiento de poblaciones 27/95/200 en 5/16/34 batches con batch size 6, sin alias duplicados.
- **Ejecución generativa sintética de 95 casos:** se seleccionaron 30, se completaron 12 y 18 seleccionados quedaron incompletos; 65 elegibles estaban intencionalmente fuera del alcance `LIMITED`. El run terminó `PARTIAL`. No es cobertura completa ni un resultado de precisión.
- **Investigator y exportación:** pruebas offline de continuidad/contexto, evidencia y exportación HTML con fixtures/mocks; la prueba no certifica disponibilidad del proveedor ni calidad generativa live.
- **PostgreSQL y dataset:** migración aislada y lineage de los cortes unificados verificados según la evidencia publicada. La instalación limpia y sus límites están descritos en release notes.

Se diferencian cuatro conceptos: cobertura de casos, aceptación de una propuesta por validación automática, aceptación de pruebas y revisión humana. Ninguno debe leerse como sinónimo de precisión predictiva.

## Quick Start

### Demo recomendada: frontend y modo determinista

Requisitos: Git, Docker Engine/Desktop con Docker Compose v2 y Python 3 para crear credenciales locales. No se requiere Node.js en el host. El demo usa el proyecto y volúmenes `fraudguard-f16-demo`; sus puertos se publican en loopback. La primera instalación necesita conexión para descargar imágenes Docker y el modelo local de embeddings fijado por revisión; no necesita Kaggle ni una API key LLM. El mínimo de RAM y disco no se ha medido para esta RC; reserva espacio para imágenes, volúmenes y el modelo descargado.

```bash
git clone https://github.com/vivianroca/fraudguard-ops.git
cd fraudguard-ops
git switch main
python3 scripts/prepare_environment.py
python3 scripts/prepare_f16_demo.py
docker compose -p fraudguard-f16-demo --env-file .env.f16demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml config --quiet
docker compose -p fraudguard-f16-demo --env-file .env.f16demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml up -d --build
```

El primer script crea el `.env` requerido por el Compose base; el segundo crea las credenciales aisladas de la demo en `.env.f16demo`. Ambos generan secretos locales aleatorios. La configuración del demo deja `FRAUDGUARD_LLM=off` y `OPENROUTER_API_KEY` vacía; el arranque determinista no requiere un proveedor LLM. Compose inicializa las bases aisladas, migraciones, fixtures e índice local de Fraud Memory. El artefacto HGB preentrenado no está incluido: los scores de esta demo son valores sintéticos precalculados. Abre:

- Frontend: <http://127.0.0.1:5173>
- FastAPI Docs: <http://127.0.0.1:18001/docs>
- Airflow: <http://127.0.0.1:18080>
- MLflow: <http://127.0.0.1:15002>
- PostgreSQL demo: `127.0.0.1:15433`

Airflow usa el usuario `admin`; su contraseña única se genera en `.env.f16demo`. Los DAGs nacen pausados. Comprueba los servicios después del arranque:

```bash
docker compose -p fraudguard-f16-demo --env-file .env.f16demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml ps
curl --fail http://127.0.0.1:18001/health
curl --fail http://127.0.0.1:18001/docs
curl --fail http://127.0.0.1:5173/
curl --fail http://127.0.0.1:15002/health
curl --fail http://127.0.0.1:18080/api/v2/monitor/health
docker compose -p fraudguard-f16-demo --env-file .env.f16demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml exec -T db \
  pg_isready -U fraudguard -d fraudguard
```

Un HTTP 200 de `/health` confirma salud/configuración de la API, pero no disponibilidad del proveedor LLM.

Inicia sesión con el token de analista o administrador de `.env.f16demo`; el script no imprime las credenciales. Para validar el dataset y, si quieres poblar una base demo nueva, importar los tres Operational Runs unificados, ejecuta:

```bash
docker compose -p fraudguard-f16-demo --env-file .env.f16demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml \
  exec -T api python scripts/validate_unified_synthetic_dataset.py \
  --dataset /datos/synthetic/unified_fraud_v1_2 --quality-only \
  --quality-out /tmp/unified-fraud-v1-2-quality.json
docker compose -p fraudguard-f16-demo --env-file .env.f16demo \
  -f docker-compose.yaml -f docker-compose.f16-demo.yaml \
  exec -T api python scripts/incorporate_unified_demo.py \
  --dataset /datos/synthetic/unified_fraud_v1_2 --apply
```

La importación procesa los cortes con los agentes deterministas; repeticiones reconocen cortes ya incorporados. No requiere LLM ni abre `evaluation_reserved/ground_truth.csv`. Para pausar contenedores usa `stop`; para eliminar contenedores y red conservando volúmenes, usa `down` sin `-v`. No uses `down -v` si quieres conservar datos. La guía detallada está en [docs/frontend.md](docs/frontend.md).

### Habilitar OpenRouter explícitamente (opcional)

1. Crea una clave personal en OpenRouter y edita el `.env.f16demo` local: asigna `OPENROUTER_API_KEY` y cambia `FRAUDGUARD_LLM=on`.
2. Recrea únicamente el API para que lea esa configuración:

   ```bash
   docker compose -p fraudguard-f16-demo --env-file .env.f16demo \
     -f docker-compose.yaml -f docker-compose.f16-demo.yaml \
     up -d --no-deps api
   ```

Esto habilita capacidades según los flags, roles y límites configurados; **no inicia inferencias automáticamente**. Una pregunta enviada por Investigator o el inicio explícito de un Resolution generativo sí puede consumir presupuesto. Mantén el secreto fuera del navegador y del repositorio. `/health` informa la configuración, no confirma disponibilidad del proveedor.

### API base sin frontend

El Compose base es una alternativa para API, PostgreSQL, Airflow y MLflow sin frontend ni fixtures aislados. `scripts/prepare_environment.py` genera `.env` con secretos aleatorios y LLM apagado; valida con `docker compose --env-file .env config --quiet` y arranca con `docker compose --env-file .env up -d --build`. Sus puertos son API/Swagger `8001`, MLflow `5002`, Airflow `8080` y PostgreSQL `5433`. Para la experiencia académica completa, usa el Quick Start F16 anterior, que aísla los volúmenes del Compose base.

## Stack tecnológico

| Capa | Tecnologías |
|---|---|
| Backend/API | Python, FastAPI, Pydantic, SQLAlchemy |
| Persistencia | PostgreSQL para el producto y Airflow; SQLite en pruebas aisladas |
| Interfaz | React, TypeScript, Vite, TanStack Query, Recharts |
| Orquestación | Apache Airflow y Docker Compose |
| Modelos y observabilidad | HistGradientBoosting/HGB (requiere artefacto/datos aparte), MLflow |
| Asistencia generativa | LangChain, OpenRouter y MCP local, detrás de límites y autorización |
| Validación | pytest, fixtures sintéticos y pruebas de navegador con Playwright |

Las dependencias están fijadas en [`docker/api/requirements.txt`](docker/api/requirements.txt) y [`frontend/package-lock.json`](frontend/package-lock.json).

## Estructura y documentación

```text
src/fraudguard/       lógica de negocio, agentes, API, Investigator y Resolution
frontend/             aplicación React y workspaces
config/               reglas y configuración declarativa
dags/                 DAGs de Airflow
data/synthetic/       dataset unificado y manifiestos sintéticos
demo/data/            fixtures de demostración determinista
knowledge/            corpus de Fraud Memory
scripts/              setup, generación, importación y validación
tests/                pruebas de contratos, políticas, persistencia y seguridad
docs/                 guías, decisiones, evidencia curada y release notes
```

- [DECISIONES.md](DECISIONES.md): decisiones técnicas y contexto histórico.
- [docs/frontend.md](docs/frontend.md): entorno frontend aislado y datos de demo.
- [docs/frontend_api_contracts.md](docs/frontend_api_contracts.md): contratos de interfaz/API.
- [docs/investigator_copilot.md](docs/investigator_copilot.md): scope, herramientas MCP, contexto y límites de Investigator.
- [docs/resolution_workspace.md](docs/resolution_workspace.md) y [docs/resolution_analytics.md](docs/resolution_analytics.md): Resolution, filtros, métricas y Human Review.
- [docs/fraud_memory.md](docs/fraud_memory.md): corpus, indexación y retrieval.
- [docs/f16-final-operations.md](docs/f16-final-operations.md): Human Review, AI Governance y Configuration.
- [docs/evidence/f16_release_candidate_evidence.md](docs/evidence/f16_release_candidate_evidence.md): resultados verificables y limitaciones.
- [docs/release-notes/v1.0.0-rc.1.md](docs/release-notes/v1.0.0-rc.1.md): alcance de esta RC.
- [AGENTS.md](AGENTS.md) y [CLAUDE.md](CLAUDE.md): instrucciones reproducibles para agentes de desarrollo.
- [Revisión de licencias de terceros](docs/THIRD_PARTY_LICENSE_REVIEW.md): avisos y dependencias.

## Limitaciones y trabajo pendiente

- El artefacto HGB preentrenado no está incluido. Los scores de la demostración unificada son fixtures sintéticos, no salidas del HGB.
- Los datos sintéticos permiten probar contratos y flujos; no demuestran desempeño sobre fraude real ni reemplazan validación con datos autorizados.
- Los runs generativos pueden terminar `PARTIAL` por presupuesto, deadline o límites del run. El procesamiento multibatch mantiene esos límites globales.
- Fraud DNA, Network Intelligence y Fraud Memory son análisis experimentales; no equivalen a dictámenes ni probabilidad de fraude. La disponibilidad depende de compatibilidad temporal y lineage.
- La exportación HTML solo incluye los turnos disponibles en la sesión; el historial de texto completo no siempre se persiste.
- No se verificó disponibilidad live de OpenRouter en la instalación limpia; el modo determinista no requiere ese proveedor.
- La instalación limpia de esta RC se validó en macOS ARM64; AMD64 no tuvo una validación limpia independiente.
- El bundle frontend supera la advertencia de tamaño de 500 kB de Vite.
- El repositorio no incluye una licencia abierta del código. Revisa los derechos y licencias de terceros antes de redistribuir componentes.

Oportunidades de mejora incluyen incorporar artefactos de modelo redistribuibles con licencia compatible, ampliar la persistencia de conversaciones y optimizar la división del bundle. No forman parte del alcance de esta RC.

## Autoría, atribuciones y derechos

FraudGuard Ops es un proyecto académico de Product Development, Universidad Galileo, 2026, desarrollado por un equipo de cuatro integrantes. Se preservan el historial Git y las atribuciones de autor existentes; la autoría colectiva no reasigna contribuciones individuales. Según el registro de publicación, no se atribuye por inferencia una identidad Git al cuarto integrante.

El equipo autorizó la publicación académica del repositorio. **No se concede una licencia abierta ni se añade MIT u otra licencia al código del proyecto.** Las dependencias conservan sus licencias upstream. Consulta [la autorización de publicación](docs/PUBLICATION_PERMISSION.md) y la [revisión de licencias de terceros](docs/THIRD_PARTY_LICENSE_REVIEW.md) antes de reutilizar o redistribuir.
