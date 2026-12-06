# Checklist de contenido para el futuro PDF académico

Guía para que el equipo redacte la documentación. No es un documento académico ni sustituye una
revisión de fuentes. Los informes históricos describen fases distintas; citar fecha, tamaño de muestra,
modo de prueba y limitaciones junto a cada resultado.

## Contenido y fuentes

| Tema | Estado | Fuente de implementación/diseño | Evidencia disponible | Resultados verificables | Pendiente / limitaciones |
|---|---|---|---|---|---|
| Problema, objetivos y alcance | Implementado como prototipo | `README.md`, `DECISIONES.md`, `docs/evidence/architecture_current.md` | F01 y arquitectura actual | Flujo de triaje de cortes; cuatro agentes y revisión humana | Evitar describir el prototipo como producción. Actualizar contexto del problema con fuentes académicas externas verificables. |
| Arquitectura y despliegue | Implementado; configuración reproducible documentada | `docker-compose.yaml`, `docker/api/Dockerfile`, `src/fraudguard/api.py`, `src/fraudguard/orchestrator.py` | F02–F06, F09-A, F11-B | API, PostgreSQL, MLflow y Airflow; servicios publicados en loopback; DAGs nuevos pausados | La configuración de infraestructura requiere credenciales locales. No se verificó aquí un clon independiente ni un arranque limpio completo. |
| Agentes y contratos | Implementados | `src/fraudguard/agents/`, `src/fraudguard/schemas.py`, `src/fraudguard/orchestrator.py` | F05, F08-C, F09-D, F11-B | Ingesta, Auditor, Clasificador y Sintetizador; contratos Pydantic y orden de pipeline | Separar sugerencia LLM, política determinista, dictamen final y estado HITL. |
| Datos y modelo supervisado | Implementado con modo demo sintético | `demo/data/`, `scripts/generar_demo.py`, `scripts/extract_data.py`, `src/fraudguard/risk_model.py`, `src/fraudguard/data_prep.py` | F05, F12-A | Demo: 15 cortes y scores precalculados; F12-A reporta 649 perfiles, 2.915 transacciones sintéticas y 5 días | No hay dataset IEEE-CIS local en F12-A; no afirmar entrenamiento/inferencia real del modelo usando demo. Etiquetas latentes del generador no equivalen a ground truth evaluable. |
| Auditor, reglas y algoritmos | Implementados | `config/rules.json`, `src/fraudguard/audit.py`, `src/fraudguard/data_prep.py`, `src/fraudguard/risk_model.py` | F05 y F12-A | Z-scores R04/R05, historial insuficiente R07, ráfagas R10, reglas R08/R09 y R11/R12 según reporte | Documentar versión exacta de reglas/umbrales desde el código; aclarar scores precalculados de demo vs modelo entrenado. No llamar probabilidad al score de anomalía. |
| Seguridad de API e infraestructura | Implementada y sometida a pruebas deterministas | `src/fraudguard/auth.py`, `src/fraudguard/api.py`, `docker-compose.yaml`, `.gitignore` | F07, F08-B, F09-A, `security_f08b.json` | Roles analista/admin/Airflow, bearer auth, bind local, HMAC y pruebas de acceso | TLS/proxy/firewall para despliegue compartido, escaneo CVE/SBOM y revisión de retención son trabajo adicional. |
| Guardrails de LLM y privacidad | Implementados; límites evaluados por mocks | `src/fraudguard/llm.py`, `src/fraudguard/transport.py`, `src/fraudguard/schemas.py`, `src/fraudguard/observabilidad.py` | F07, F08-A/B/C; baseline y benchmarks de transporte/persistencia | Campos estructurados, correspondencia de casos, catálogo de evidencia, HITL/fallback, presupuestos, privacidad y redacción según pruebas reportadas | Los mocks no demuestran resistencia a prompt injection/alucinación de un modelo real. Fallos internos del proveedor no son totalmente observables. |
| Integración OpenRouter | Implementada y validada de forma controlada | `src/fraudguard/llm.py`, `src/fraudguard/transport.py`, `.env.example` | F09-B2–B5, F09-C/D, F11-B | DeepSeek principal en validaciones previas; request budget probado; F11-B aceptó 2 requests sintéticos, uno por Clasificador y Sintetizador | F09-B3 falló en estructura/persistencia y se preservó. Finish reason y proveedor efectivo no siempre se expusieron. LLM persistente debe mantenerse apagado salvo prueba autorizada. |
| Metodología y regresión | Implementada para escenarios deterministas y pilotos controlados | `tests/`, `tests/security/`, `pyproject.toml`, `docker/api/requirements.txt` | F08-A/C, F09-B2/B4, F10, F11-B | F08-C reportó 36 pruebas funcionales y 35 controles deterministas aprobados; F10 hizo 21 requests reales sintéticos | Los conteos cambian por fase/suite. Registrar comando, commit, entorno y skips del resultado actual de GIT-02. No sumar suites distintas como una única tasa. |
| Benchmark comparativo | Ejecutado, exploratorio | `docs/evidence/llm_comparative_benchmark.json`, `llm_comparative_results.csv`, `llm_model_scorecard.csv` | F10 | Scores exploratorios: GLM 95.79, DeepSeek 95.46, Qwen 94.37; 7 escenarios por modelo, tres candidatos | Muestra pequeña y parámetros efectivos de reasoning distintos; no hay superioridad estadística. Se mantiene decisión operativa DeepSeek/GLM por continuidad y validaciones previas. |
| Aceptación end-to-end | Validada en un caso sintético | `docs/evidence/end_to_end_acceptance_v2.json` | F11-B | Flujo completo; dos requests HTTP reales; resultado final `Requiere Seguimiento Menor`, HITL true; persistencia y traza correlacionadas | Un caso no estima calidad general. No se registró una decisión humana; solo quedó en bandeja de revisión. |
| Selección operativa | Decisión provisional documentada | `docs/evidence/model_selection_decision.md`, `.env.example` | F10, F11, F11-B | DeepSeek principal, GLM respaldo, Qwen challenger; GLM score exploratorio mayor | No describir Champion/Challenger exploratorios como ganador estadístico o despliegue recomendado de forma definitiva. |
| Fraud DNA | Diseñado; no implementado | `docs/evidence/fraud_dna_design.md`, `fraud_dna_feature_catalog.csv`, `src/fraudguard/audit.py` | F12-A y `fraud_dna_data_inventory.json` | Inventario de disponibilidad y propuesta MVP de perfiles robustos `as_of` en shadow mode | Bloqueado para validación operacional por falta de eventos completos/IEEE-CIS autorizado. No hay perfiles, tablas ni scores DNA implementados. |
| Grafos, MCP y RAG | Pendientes | Puntos de extensión en `docs/evidence/architecture_current.md` | Sin resultados experimentales | Ninguna funcionalidad implementada o validada | No presentarlos como capacidades del sistema; requieren fases y evaluación propias. |

## Verificaciones que deben quedar resueltas antes de redactar

- [ ] Registrar el commit/versión del código que se describe y asegurar que cada captura/resultado corresponde a esa versión.
- [ ] Ejecutar una reproducción desde clon limpio en una máquina distinta, con `.env` nuevo, sin acceso a credenciales del equipo autor. Documentar sistema operativo, arquitectura y versiones Docker/Compose.
- [ ] Ejecutar y archivar la suite funcional y de seguridad determinista del commit final; anotar fallos, skips y si hubo red.
- [ ] Confirmar que las pruebas descritas usan fixtures sintéticos y no datos reales; no adjuntar el dataset IEEE-CIS.
- [ ] Separar resultados de mocks, inferencias reales con modelo, fallback y política determinista. Reportar los casos fallidos junto a los exitosos.
- [ ] Confirmar con el equipo qué salida de OpenRouter es publicable bajo sus términos; los benchmarks incluidos no contienen prompts completos ni credenciales, pero requieren revisión académica final.
- [ ] Añadir citas bibliográficas primarias para OWASP Top 10 for LLM, NIST AI 600-1, documentación técnica y literatura sobre detección de anomalías. Las citas no están preparadas en esta entrega.
- [ ] Acordar si el PDF describe solo el prototipo o incluye un plan futuro de Fraud DNA; mantener esa sección claramente como diseño.

## Límites que deben declararse

- La demo es sintética y sesgada a casos alertados; no es evidencia de desempeño en transacciones reales.
- El benchmark F10 es pequeño, exploratorio y no permite inferencia estadística.
- La aprobación de controles simulados no prueba resistencia absoluta del LLM.
- Una aceptación E2E en un caso valida integración técnica, no precisión ni robustez general.
- Fraud DNA, grafos, MCP y RAG no están implementados. Las ventanas 7/30/90/180 días no se pueden validar con la cobertura demo descrita en F12-A.
- Resultados operativos históricos reflejan el entorno del 2026-12-05; comprobar servicios y configuraciones actuales antes de afirmar estado presente.
