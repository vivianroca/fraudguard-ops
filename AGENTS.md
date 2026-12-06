# Contexto para agentes de programación

FraudGuard Ops: proyecto final de Product Development (en equipo). Basado en ~/fraudguard_multiagent
(que NO se modifica: es otra entrega). Ver README.md y DECISIONES.md.

## Reglas
- La lógica vive en src/fraudguard; api.py sólo valida y traduce errores; los DAGs sólo llaman a la API.
- El LLM nunca calcula métricas ni ve isFraud; sólo dictamina la zona gris (llm.py es el único que lo llama).
- MLflow y el LLM nunca deben tumbar la API (observabilidad.py, modo determinista).
- Datos de Kaggle y .env nunca al repositorio.
- Versiones fijas en docker/api/requirements.txt (scikit-learn debe coincidir con el que entrenó el modelo).

## Comandos
- Levantar: docker compose up -d --build · Salud: curl localhost:8000/health
- Pruebas: docker compose run --rm --no-deps -v "$PWD:/app" api python -m pytest -q
- Demo: docker compose exec airflow-scheduler airflow dags trigger fraudguard_cortes -c "{\"n_cortes\": 3}"; ./scripts/estado_demo.sh
