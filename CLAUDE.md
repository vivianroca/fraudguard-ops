# Contexto para agentes de programación

FraudGuard Ops es un proyecto académico de equipo. El repositorio personal y rama de entrega están
documentados en README.md. No modificar `fraudguard_multiagent` ni alterar autoría/historial.

## Reglas

- La lógica de negocio vive en `src/fraudguard`; API valida contratos y Airflow orquesta solicitudes.
- El LLM no calcula métricas ni recibe etiquetas reservadas. Investigator es read-only y MCP valida
  alcance en backend. Resolution opera en Shadow Mode con autorización humana.
- No cambiar políticas, datos, credenciales ni budgets efectivos sin instrucción explícita.
- No incluir `.env`, secretos, informes locales, bases, dumps o conversaciones sin sanitizar.
- Mantener lockfiles y versiones fijadas.

## Instalar desde cero

La demo React aislada es la instalación académica recomendada. Requisitos: Git, Docker Compose v2 y
Python 3 para generar credenciales; Node no es necesario en el host.

```sh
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

El generador usa secretos aleatorios con permisos `0600`, no muestra sus valores y deja
`FRAUDGUARD_LLM=off` con clave OpenRouter vacía. Arranque y carga de datos, comprobaciones de salud,
URLs y parada segura están documentados en README.md y docs/frontend.md. Servicios: UI 5173, FastAPI
18001, Airflow 18080, MLflow 15002, PostgreSQL 15433. Los DAGs inician pausados. La primera construcción
descarga imágenes y el modelo local de embeddings; no requiere Kaggle ni una API key LLM.

Para la API base sin frontend, `python3 scripts/prepare_environment.py` genera `.env` independiente.
Valida y arranca con `docker compose --env-file .env config --quiet` y
`docker compose --env-file .env up -d --build`; usa API 8001, Airflow 8080, MLflow 5002 y PostgreSQL
5433. No mezclar sus volúmenes con `fraudguard-f16-demo`.

La carga de `data/synthetic/unified_fraud_v1_2` es opcional. Validar el dataset y ejecutar el
importador determinista solo cuando se solicite poblar la DB. No abrir `evaluation_reserved/ground_truth.csv`
durante la preparación ni habilitar DAGs automáticamente.

## Validación y operación segura

- Backend tests: imagen Docker sin red, `FRAUDGUARD_LLM=off`, key vacía, credenciales de prueba y
  almacenamiento/database temporales. Frontend: `cd frontend && npm ci && npm run build`.
- Para generative mode, la persona dueña configura su propia clave OpenRouter y cambia explícitamente
  `FRAUDGUARD_LLM=on`, recreando solo el API. Se requieren rol autorizado, límites y presupuesto. Nunca
  hacer inferencias como parte de tests o documentación.
- Los scores de la demo sintética son fixtures; HGB entrenado requiere el histórico IEEE-CIS preparado
  conforme a licencia, que no se distribuye con esta RC.
- Detener con `docker compose stop`. No usar `down -v`, prune ni eliminar volúmenes ajenos.
- No activar DAGs, emitir inferencias externas ni publicar cambios sin autorización explícita.
