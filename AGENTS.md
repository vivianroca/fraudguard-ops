# FraudGuard Ops — instrucciones para agentes

Proyecto de Product Development en equipo. El código vive en este repositorio; no modificar el
repositorio de origen `fraudguard_multiagent`. Consultar `README.md`, `DECISIONES.md` y los documentos
de `docs/` antes de cambiar contratos o comportamiento.

## Límites del producto

- La lógica de negocio vive en `src/fraudguard`; FastAPI valida solicitudes y traduce errores, y los
  DAGs de Airflow orquestan llamadas a la API.
- Los cuatro agentes operativos son Ingesta, Auditor, Clasificador y Sintetizador. El LLM no calcula
  métricas ni recibe `isFraud`; el Clasificador solo lo consulta cuando la política actual escala un
  caso gris. `FRAUDGUARD_LLM=off` es el modo seguro predeterminado.
- Investigator es un copilot analítico de solo lectura, independiente de esos cuatro agentes. Sus
  herramientas MCP no pueden cambiar reglas, scores, categorías ni decisiones humanas.
- Fraud DNA y Fraud Network son análisis experimentales separados del dictamen operativo. Fraud
  Memory es recuperación documental; similitud y anomalía no equivalen a probabilidad de fraude.
- Referencias, permisos, límites de transporte y validación deben comprobarse en backend; no confiar
  en el prompt ni en controles de interfaz como barreras de seguridad.
- MLflow y la observabilidad no deben tumbar la API. Los fallos de auditoría previos al envío LLM sí
  deben impedir una solicitud sin presupuesto/auditoría.
- No incluir prompts privados, payloads sensibles, secretos, `.env`, bases locales ni datos de
  Kaggle/IEEE-CIS en Git. Los valores locales se configuran desde `.env.example`.
- Mantener versiones fijadas en `docker/api/requirements.txt` y `frontend/package-lock.json`.

## Entorno local

La instalación académica recomendada está en `README.md` y `docs/frontend.md`: usa `fraudguard-f16-demo`,
`.env.f16demo`, puertos 5173/18001/18080/15002/15433 y volúmenes propios. El Compose base es una
alternativa independiente con `.env`, API 8001, Airflow 8080, MLflow 5002 y PostgreSQL 5433. No mezclar
sus proyectos ni reutilizar sus credenciales. Nunca detener, recrear ni eliminar volúmenes de otro proyecto.

## Arranque reproducible desde cero

- Clonar `https://github.com/vivianroca/fraudguard-ops.git`, cambiar a `main` y ejecutar ambos
  generadores de credenciales: `python3 scripts/prepare_environment.py` crea el `.env` requerido por
  el Compose base y `python3 scripts/prepare_f16_demo.py` crea las credenciales aisladas del demo
  académico. Los valores son aleatorios, tienen permisos `0600`, el modo LLM queda apagado y el
  script del demo no sobrescribe `.env.f16demo` existente.
- Validar y arrancar con los comandos exactos de `README.md`; no usar el Compose base para iniciar la UI.
  La primera instalación descarga imágenes y el modelo local de embeddings, pero no requiere Kaggle ni
  credenciales OpenRouter.
- Para la base sin UI, generar `.env` con `python3 scripts/prepare_environment.py`; validar y levantar con
  `docker compose --env-file .env config --quiet` y `docker compose --env-file .env up -d --build`.
- Verificar `/health`, Swagger, frontend, MLflow, Airflow y PostgreSQL según `README.md`. Los DAGs
  nuevos deben permanecer pausados.
- La carga de Unified Synthetic v1.2 es opcional y explícita. Ejecutar primero el validador de calidad
  con `--quality-only --quality-out /tmp/unified-fraud-v1-2-quality.json` y luego el importador
  `scripts/incorporate_unified_demo.py --apply` según README. El importador escribe únicamente en el DB
  configurado, utiliza resolución determinista y no abre `evaluation_reserved/ground_truth.csv`.
- Para habilitar OpenRouter, la persona dueña configura una clave en el archivo local, cambia
  `FRAUDGUARD_LLM=on` y recrea solo el API. Nunca leer ni copiar secretos a informes. No emitir inferencias
  sin autorización explícita para una prueba live.
- El `bootstrap` registra HGB solo si hay un modelo entrenado preparado. La demo usa scores fixture;
  no presentarlos como predicciones del HistGradientBoosting.
- Backend: contenedor Docker sin red, `FRAUDGUARD_LLM=off`, key vacía, secretos sintéticos y DB temporal.
  Frontend: `cd frontend && npm ci && npm run build`.

## Comprobaciones offline

- Backend: ejecutar pytest dentro de una imagen sin red, con `FRAUDGUARD_LLM=off`, clave API vacía,
  secretos sintéticos exclusivos de prueba y límites de presupuesto explícitos para tests.
- Frontend: `cd frontend && npm ci && npm run build`.
- No usar el `.env` de una demo existente durante la validación de instalación limpia. Asignar otro
  nombre de proyecto Compose, puertos libres y volúmenes nuevos; verificar que la clave LLM esté vacía.
- Revisar `git diff --check`, el estado de la rama y los archivos antes de añadirlos.
- No ejecutar llamadas reales de LLM, activar DAGs ni publicar cambios sin autorización explícita.
- Los tests pueden generar benchmarks. Dirigir sus informes a almacenamiento temporal y conservar
  intactos los benchmarks históricos.

## Cambios y evidencia

- No cambiar umbrales, reglas, etiquetas ni decisiones HITL durante tareas de interfaz, seguridad,
  documentación o reproducibilidad.
- Documentar resultados fallidos, parciales y limitaciones; no convertirlos en éxitos por mocks.
- Mantener `informes/` local e ignorada. Los documentos académicos publicables se curan en `docs/`.
- No hacer commits, push, merge, migraciones a bases activas ni cambios de visibilidad salvo que la
  instrucción de la fase los autorice explícitamente. Excluir `.env*` (salvo `.env.example`), `informes/`,
  dumps, transcripciones sin sanitizar y material sensible de Git.
