# F16 final: Human Review, AI Governance y Configuration

## Human Review de Resolution

`POST /resolution/runs/{resolution_run_id}/reviews` registra feedback experimental `ACCEPT`, `MODIFY` o `REJECT` sobre recomendaciones de una ejecución completada en Shadow Mode. El actor procede del bearer autenticado. El lote admite hasta 50 casos explícitos, es atómico e idempotente por `request_id`; una recomendación solo admite un feedback. `MODIFY` requiere una acción distinta y motivo; `REJECT` requiere motivo.

Los registros viven en `resolution_human_review_requests` y `resolution_human_reviews`, tablas aditivas aisladas del ledger operativo. Resolution no escribe decisiones de `Alert Management`, no cierra casos y no aprueba casos omitidos. El historial se consulta en `GET /resolution/runs/{resolution_run_id}/reviews`. La API valida pertenencia al run y al snapshot persistido. Las tablas nuevas se crean al iniciar la API cuando Resolution está habilitado.

## AI Governance

`GET /governance/summary` ofrece agregados deterministas de `investigations`, `investigator_tool_calls`, `investigator_budget_sessions` y feedback experimental. `GET /governance/traces` pagina metadatos de investigaciones; omite alias de casos, prompts, argumentos, evidencia detallada y razonamiento privado. Ambos endpoints son de administrador y aceptan período (`24h`, `7d`, `30d`, `all`), modelo efectivo y estado. Las métricas de ledger de presupuesto son totales actuales de sesión, no valores filtrados por período. El costo contabiliza únicamente filas marcadas completas; los desconocidos no se estiman. `reasoning` se muestra separado y puede ser subconjunto de output.

No se derivan métricas de precisión predictiva. Los spans por etapa, costos desglosados por agente/proveedor, trazas MLflow enlazables y el vínculo de investigación con `operational_run_id` no están disponibles en las tablas consultadas. El módulo declara la fuente y esas limitaciones; no usa informes experimentales como telemetría activa.

## Configuration

`GET /configuration/effective`, preview, apply e historial están restringidos a administradores. Los cambios versionados afectan nuevas ejecuciones y no exponen credenciales. Resolution separa `generative_selection_mode` (`LIMITED` o `ALL_ELIGIBLE`), `max_selected_cases` y `max_cases_per_batch`; los valores activos no cambian al desplegar código. Los máximos administrativos para Resolution son 200 llamadas lógicas, 200 solicitudes HTTP, 300 herramientas MCP, 200 iteraciones, 3,600 segundos y USD 1.00 de reserva por run. Output tokens, contextos, precios, defaults y configuración efectiva se mantienen separados y sin cambios. Versiones históricas sin los dos campos nuevos se leen como `LIMITED` con el máximo igual al batch size histórico. `ALL_CASES` no se ofrece porque enviaría casos que no cumplen la política actual de escalamiento selectivo. Los flags globales del proceso siguen requiriendo su mecanismo existente y no se activan desde estos controles.

Los límites globales de llamadas, costo y deadline son por Resolution Run y se comparten entre batches. Un run en modo `LIMITED` puede completarse aunque queden casos elegibles intencionalmente fuera de alcance; los casos seleccionados que no terminen se cuentan aparte y hacen que el estado refleje la ejecución incompleta.

## Pruebas offline

Las pruebas focalizadas usan SQLite en memoria o fixtures, `FRAUDGUARD_LLM=off`, clave vacía y red Docker deshabilitada. No llaman a proveedores de modelos ni alteran datos activos. La compilación frontend se ejecuta con `npm run build`; el frontend no define un script `test` independiente.
