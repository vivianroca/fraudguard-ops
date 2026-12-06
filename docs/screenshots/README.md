# Inventario de capturas para la entrega académica

No se generaron capturas en GIT-03. Esta carpeta no contiene imágenes ficticias. Guardar aquí solo
capturas reales de una ejecución controlada, identificadas por fecha, commit, servicio y escenario; no
incluir `.env`, bearer tokens, IDs persistentes ni datos personales. Redactar secretos sin ocultar el
resultado o el contexto técnico que se pretende evidenciar.

| ID | Evidencia solicitada | Estado | Interfaz disponible | Propósito y evidencia a mostrar |
|---|---|---|---|---|
| SS01 | Pantalla principal de FraudGuard | **No aplicable: no hay frontend/dashboard propio** | FastAPI Swagger/OpenAPI en `/docs` | No fabricar una pantalla principal. Si el equipo acepta documentar la interfaz operativa disponible, capturar Swagger con rutas y autorización sin tokens visibles, explicando que es documentación interactiva y no dashboard. |
| SS02 | Carga de transacciones | **Pendiente** | Swagger `/docs`, endpoint `POST /cortes` con carga CSV | Mostrar carga de un CSV sintético, nombre ficticio y respuesta de recepción. Eliminar cualquier token y no mostrar datos fuera del fixture aprobado. |
| SS03 | Resultado del procesamiento | **Pendiente** | Swagger `/docs`, respuestas de API para corte/run | Mostrar run sintético completado, estado, resumen de agentes y conteos; asociar la respuesta con su ID de ejecución experimental y no presentar un fallback como salida generativa. |
| SS04 | Detalle de alerta y evidencia | **Pendiente** | Swagger `/docs`, endpoint GET `/alertas/{run_id}` | Mostrar categoría, flags HITL y referencias de evidencia verificables de un caso sintético. Ocultar tokens y sustituir identificadores de demo si no son necesarios para explicar el resultado. |
| SS05 | Bandeja de revisión humana (HITL) | **Pendiente; no existe pantalla de bandeja dedicada** | API protegida: Swagger `/docs`, GET `/alertas` y endpoints de revisión | Capturar la respuesta JSON que muestra casos escalados/pedientes y anotar que la bandeja es endpoint/API, no una UI independiente. No realizar una decisión sobre datos históricos para obtener la captura. |
| SS06 | Informe ejecutivo generado | **Pendiente** | Swagger `/docs`, GET `/alertas/{run_id}/informe` | Mostrar Markdown renderizado o respuesta nativa de un reporte sintético, junto con la referencia de evidencia; preservar si la narrativa es plantilla determinista. |
| SS07 | Airflow con ejecución exitosa | **Pendiente** | UI web Airflow en `127.0.0.1:8080` | Capturar DAG, estado exitoso, fecha/hora y ejecución controlada. Ambos DAGs están configurados para creación pausada; no habilitar sin aprobación operativa y fixture seguro. Ocultar usuario/token. |
| SS08 | MLflow con trazabilidad de agentes | **Pendiente** | UI web MLflow en `127.0.0.1:5002` | Mostrar experimento/traza con spans de Ingesta, Auditor, Clasificador y Sintetizador correlacionados con el run. No mostrar prompts, respuestas crudas, credenciales ni payloads sensibles. |
| SS09 | Extracto real, completo y legible de bitácora | **Pendiente** | Logs del run sintético en API/Airflow y bitácora de auditoría | Exportar una corrida completa, ordenada y legible desde inicio hasta fin; conservar timestamps y eventos relevantes. Redactar credenciales/PII, sin eliminar fallos o reintentos que cambien la interpretación. Los resúmenes de `docs/evidence/diagnostico_f04.txt` y F11-B no sustituyen el extracto completo. |

## Registro de captura cuando se obtenga

Para cada archivo de imagen, añadir debajo de la tabla o en un índice complementario: ID SS, ruta, fecha,
commit, servicio, escenario sintético, resultado visible, relación con el requisito de la entrega y
redacciones aplicadas. Si una captura no se obtiene, conservar su estado pendiente/no aplicable y explicar
el bloqueo; no reconstruir la interfaz con herramientas gráficas.
