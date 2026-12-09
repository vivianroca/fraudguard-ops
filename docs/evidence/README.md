# Evidencia del proyecto FraudGuard Ops

Esta carpeta contiene copias curadas de informes experimentales locales de `informes/`. Los originales
permanecen intactos en esa carpeta, que sigue ignorada por Git. La evidencia se conserva tal como fue
reportada, incluidos resultados fallidos, bloqueos y límites; no es una certificación independiente.

## Inventario por fase

| Fase | Archivos | Contenido |
|---|---|---|
| F01 | `diagnostico_fraudguard_ops.txt` | Diagnóstico inicial, objetivo, arquitectura, tecnologías, datos y plan local. |
| F02–F03 | `diagnostico_f02.txt`, `diagnostico_f03.txt` | Compatibilidad del entorno, variables, puertos y configuración local. La configuración/credenciales locales no se incluyen. |
| F04–F06 | `diagnostico_f04.txt`, `diagnostico_f05.txt`, `diagnostico_f06.txt` | Levantamiento, pruebas funcionales iniciales, agentes, persistencia, Airflow, MLflow y validación de la versión base. |
| F07 | `diagnostico_f07.txt` | Auditoría AI Security, riesgos por agente y controles inicialmente ausentes. |
| F08-A | `diagnostico_f08a.txt`, `security_baseline.json` | Línea base adversarial determinista, fixtures y controles iniciales. |
| F08-B | `diagnostico_f08b.txt`, `security_f08b.json` | Autenticación/roles, privacidad, HMAC, logging e infraestructura local. |
| F08-C | `diagnostico_f08c.txt`, `security_f08c.json` | Structured output, evidencia, prompt boundaries, presupuesto y seguridad de salida. Incluye resultados y escenarios no evaluados. |
| F09-A | `diagnostico_f09a.txt` | Validación de despliegue seguro e integración. |
| F09-B | `diagnostico_f09b.txt`, `openrouter_model_candidates.json`, `openrouter_smoke_test.json` | Selección inicial, compatibilidad y smoke test original, incluidos fallos. |
| F09-B2 | `diagnostico_f09b2.txt`, `security_transport_benchmark.json` | Causa raíz y pruebas de retries, requests HTTP, presupuesto y deadline con transporte simulado. |
| F09-B3/B4/B5 | `diagnostico_f09b3.txt`, `diagnostico_f09b4.txt`, `diagnostico_f09b5.txt`; `openrouter_smoke_test_v2.json`, `openrouter_smoke_test_v3.json`, `security_persistence_benchmark.json` | Migración de auditoría, persistencia/fallback y dos intentos controlados del Clasificador, uno fallido y otro exitoso. Cada fase conserva su resultado. |
| F09-C | `diagnostico_f09c.txt`, `live_llm_security_benchmark.json` | Diseño/ejecución del benchmark adversarial. Distingue controles de entrada, resultados del modelo y escenarios bloqueados/no evaluados. |
| F09-D | `diagnostico_f09d.txt`, `synthesizer_smoke_test.json`, `reporte_sintetico_f09d.md` | Una inferencia de Sintetizador, validación de evidencia y reporte determinista; límites de proveedor/finish reason. |
| F10 | `diagnostico_f10.txt`, `llm_comparative_benchmark.json`, `llm_comparative_results.csv`, `llm_model_scorecard.csv` | Benchmark exploratorio de tres modelos, cinco escenarios de clasificación y dos de síntesis por candidato. Incluye score, métricas y resultados discordantes. |
| F11/F11-B | `diagnostico_f11.txt`, `diagnostico_f11b.txt`, `end_to_end_acceptance.json`, `end_to_end_acceptance_v2.json`, `model_selection_decision.md`, `architecture_current.md` | Aceptación inicial bloqueada y aceptación posterior completada; arquitectura y decisión provisional de modelos. |
| F12-A | `diagnostico_f12a.txt`, `fraud_dna_data_inventory.json`, `fraud_dna_design.md`, `fraud_dna_feature_catalog.csv` | Inventario, diseño y catálogo de Fraud DNA. F12-A es exploración/diseño, no implementación. |
| F16 final | `f16_release_candidate_evidence.md` | Aceptación integrada, Resolution multibatch, memoria analítica, presupuesto, exportación HTML y correcciones UI. Distingue ejecución live de mocks y conserva limitaciones. |

## Interpretación

- F08-C informó 35 controles deterministas aprobados, ninguno fallido y un control semántico que requería
  LLM real y quedó no evaluado en esa fase. Los mocks no prueban resistencia intrínseca del modelo.
- F09-B3 registró una inferencia con salida estructurada inválida y bloqueo de persistencia; F09-B5
  posteriormente validó una sola inferencia del Clasificador. F09-D validó una inferencia del Sintetizador.
- F10 utilizó una muestra sintética pequeña: GLM obtuvo el mayor score exploratorio agregado, pero la
  diferencia no es estadísticamente concluyente ni sustituyó la configuración operativa de DeepSeek.
- F11 inicialmente bloqueó la aceptación generativa por diagnóstico de clave; F11-B documenta la
  aceptación posterior con dos solicitudes reales sintéticas y con HITL preservado.
- F12-A no crea perfiles DNA ni valida poder predictivo: el IEEE-CIS no estaba local y la demo solo
  ofrece cortes sintéticos incompletos y perfiles agregados.
- Los reportes son evidencia histórica de las fases, fechada 2026-12-05. No se deben presentar sus
  estados operativos como estado actual del entorno sin una comprobación nueva.

## Exclusiones de esta copia

Se excluyeron `.env`, tokens, configuraciones personales, snapshots SQL locales, dumps, datasets y
`diagnostico_git01.txt` (contiene la ruta absoluta del equipo). No se copió la carpeta `informes/`
completa. Los artefactos de F09-D incluidos aquí contienen únicamente el caso sintético documentado.
