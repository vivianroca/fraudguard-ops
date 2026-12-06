# FraudGuard Ops — Arquitectura actual (F11)

## Flujo y responsabilidades

```text
CSV sintético o de corte
  → FastAPI / autenticación
  → Ingesta y seudonimización HMAC
  → Auditor (historial, listas, reglas y score local)
  → Clasificador (reglas → LLM opcional para zona gris → política HITL)
  → Sintetizador (selección de evidencia opcional → plantilla determinista)
  → PostgreSQL (ejecuciones, casos, llamadas, decisiones, solicitudes HTTP)
  → MLflow (trazas y métricas allowlist)
  → API /bandeja, /alertas y endpoints de revisión
```

Airflow mantiene los DAGs `fraudguard_cortes` y `fraudguard_monitoreo_diario` pausados durante F11. El scheduler consume la API mediante su credencial de servicio cuando se habilita una ejecución.

## Componentes y contratos

| Componente | Responsabilidad y contrato |
|---|---|
| `src/fraudguard/api.py` | FastAPI valida solicitudes, autentica roles, ofrece carga/procesamiento de cortes, alertas y bandeja HITL. La lógica del pipeline se delega al orquestador. |
| `auth.py` | Tokens bearer locales diferenciados por analista, administrador y servicio Airflow; permisos por endpoint. |
| `agents/ingesta.py` | `IngestaInput → IngestaOutput`: valida CSV, columnas y límites; elimina PII y aplica HMAC-SHA256 a identificadores de origen según procedencia. |
| `agents/auditor.py` | `IngestaOutput → AuditorOutput`: busca perfiles/listas, produce métricas y hallazgos deterministas; el LLM no ve etiquetas reales. |
| `agents/clasificador.py` | `AuditorOutput → ClasificadorOutput`: resuelve reglas claras; para zona gris pide `LoteDictamenesLLM`, valida correspondencia/evidencia y aplica la política HITL determinista. |
| `agents/sintetizador.py` | `SintetizadorInput → InformeEjecutivo`: agrega categorías y evidencia; el modelo solo selecciona referencias, la narrativa y cifras se renderizan por plantilla. No cambia el dictamen del Clasificador. |
| `llm.py` + `transport.py` | Adaptador LangChain/OpenRouter, validación Pydantic, presupuestos lógicos/HTTP compartidos por ejecución, deadline, timeout y auditoría fail-closed previa al envío. No habilita herramientas al modelo. |
| `orchestrator.py` | Ejecuta los cuatro agentes en orden, crea el run y persiste resultado/estado final; informa errores de persistencia sin declarar HITL exitoso si no se guardó. |
| `audit.py` | Esquema SQLAlchemy para PostgreSQL (SQLite en pruebas), pasos, solicitudes HTTP, invocaciones LLM, ejecuciones, casos y decisiones humanas; redacción y allowlists. |
| `observabilidad.py` | Spans MLflow explícitos con metadatos permitidos, sin prompts ni respuestas crudas; falla de forma aislada. |
| `risk_model.py` | Lee el modelo local/registrado o los scores precalculados de demo; no es un LLM. |
| `dags/fraudguard_cortes.py` | Automatiza llamadas autenticadas a la API; no contiene lógica de fraude. |

## Persistencia y estados

PostgreSQL guarda ejecuciones y estado final, casos anonimizados, métricas/evidencias, dictámenes y señal HITL, decisiones de analista, llamadas lógicas y solicitudes HTTP separadas. MLflow conserva trazas/mediciones de ejecución y llamadas, no es la fuente transaccional de decisiones. Las respuestas del LLM y prompts completos no se persisten como telemetría. El reporte es Markdown nativo derivado de la plantilla y queda guardado en `ejecuciones.informe_markdown`.

La bandeja de revisión se obtiene de ejecuciones/casos escalados en FastAPI; un analista autenticado registra una decisión humana. El sistema no bloquea transacciones ni sustituye la decisión humana.

## Seguridad y límites de confianza

- Entradas CSV son datos no confiables; columnas válidas y controles de tamaño se aplican antes del pipeline. La procedencia explícita determina si se aplica HMAC y evita rehash accidental.
- Clasificador y Sintetizador consumen campos/catálogos permitidos; la salida se valida contra Pydantic estricto y evidencia local. El texto visible se genera en código.
- PostgreSQL, API, MLflow, Airflow y OpenRouter son límites de confianza separados. Los puertos publicados del stack se enlazan a localhost; la comunicación entre contenedores usa red privada de Compose.
- Tokens de API y secreto HMAC vienen de variables locales. No registrar ni compartir sus valores. DAGs pausados y `FRAUDGUARD_LLM=off` al terminar F11.
- El transporte reserva presupuesto antes de emitir cada request y deshabilita retries/redirects automáticos del cliente. Los límites internos de facturación/retención del proveedor no son observables desde la aplicación.

## Extensiones futuras (puntos de integración, no implementadas)

- **Fraud DNA:** añadir características de comportamiento versionadas en la etapa de Auditor, como un contrato determinista de evidencia por caso; conservar separación entre dato calculado y etiqueta.
- **Grafos:** derivar un servicio/paquete de relaciones entre identificadores seudónimos desde eventos existentes. Aplicar límites de cardinalidad, permisos y evidencia referenciable antes de integrarlo en Auditor.
- **MCP:** encapsular cada herramienta futura detrás de un adaptador explícito con esquema, permisos mínimos, autorización del servidor y registro auditable. No exponer herramientas ejecutables directamente al LLM.
- **RAG:** integrar recuperación como componente de solo lectura con documentos versionados, procedencia y citas verificables. El resultado recuperado se trata como entrada no confiable; se valida antes de llegar al prompt y las citas deben resolver a documentos reales.

Estas extensiones no existen en la versión F11 y no forman parte de este cambio.
