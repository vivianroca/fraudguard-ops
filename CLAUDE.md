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

1. Clonar `main` y ejecutar `python3 scripts/prepare_environment.py`; crea `.env` con secretos únicos,
   permisos `0600`, modo LLM apagado y sin sobrescribir un archivo existente.
2. Ejecutar `docker compose config --quiet` y `docker compose up -d --build`.
3. Verificar `http://127.0.0.1:8001/health`, Swagger `http://127.0.0.1:8001/docs`, MLflow en 5002 y
   Airflow en 8080. Los DAGs inician pausados.
4. Para la UI separada, seguir `docs/frontend.md`, crear `.env.f16demo` con
   `python3 scripts/prepare_f16_demo.py` y usar proyecto Compose `fraudguard-f16-demo`.
5. El dataset `data/synthetic/unified_fraud_v1_2` se valida con `scripts/validate_unified_synthetic_dataset.py`
   según README. No abrir ground truth antes de cerrar la evaluación.

## Validación y operación segura

- Backend tests: Docker con `--network none`, `FRAUDGUARD_LLM=off`, key vacía, credenciales de prueba y
  almacenamiento/database temporales. Frontend: `cd frontend && npm ci && npm run build`.
- Para generative mode, el usuario configura su clave OpenRouter y cambia explícitamente
  `FRAUDGUARD_LLM=on`; se requiere actor autorizado, límites y presupuesto. Las pruebas no lo habilitan.
- Los scores de la demo sintética son fixtures; HGB entrenado requiere el histórico IEEE-CIS preparado
  conforme a licencia, que no se distribuye con esta RC.
- Detener con `docker compose stop`. No usar `down -v`, prune ni eliminar volúmenes ajenos.
- No activar DAGs, emitir inferencias externas ni publicar cambios sin autorización explícita.
