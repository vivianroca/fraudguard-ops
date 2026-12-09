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

La guía reproducible y los puertos están en `README.md`. El entorno completo usa Docker Compose; el
demo frontend aislado usa `docs/frontend.md` y `docker-compose.f16-demo.yaml`. El demo está separado
por nombre de proyecto y volúmenes. Nunca detener, recrear ni eliminar volúmenes de otros proyectos.

## Arranque reproducible desde cero

- Seguir `README.md` en la rama `main`; generar `.env` con `python3 scripts/prepare_environment.py`.
- El generador crea secretos aleatorios con permisos `0600`, deja `FRAUDGUARD_LLM=off` y no sobrescribe
  archivos existentes. Mantener `.env` sin seguimiento.
- Para la demo frontend aislada, seguir `docs/frontend.md` y ejecutar
  `python3 scripts/prepare_f16_demo.py`; usa su propio Compose y volúmenes.
- Validar el dataset unificado con el comando de README bajo `--network none`. No abrir
  `evaluation_reserved/ground_truth.csv` hasta cerrar las recomendaciones.
- `bootstrap` registra HGB solo si existe un modelo entrenado preparado. La demo sintética usa scores
  fixture; no presentarlos como predicciones de HistGradientBoosting.
- Backend: contenedor Docker sin red, `FRAUDGUARD_LLM=off`, key vacía, secretos sintéticos y DB temporal.
  Frontend: `cd frontend && npm ci && npm run build`.

## Comprobaciones offline

- Backend: ejecutar pytest dentro de una imagen sin red, con `FRAUDGUARD_LLM=off`, clave API vacía,
  secretos sintéticos exclusivos de prueba y límites de presupuesto explícitos para tests.
- Frontend: `cd frontend && npm ci && npm run build`.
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
