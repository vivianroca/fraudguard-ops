# F11 — Decisión operativa provisional de modelos

## Selección

| Rol | Modelo | Configuración |
|---|---|---|
| Principal | `deepseek/deepseek-v4.1-flash-1017` | `reasoning.effort=medium`; máximo 2.000 tokens de salida |
| Respaldo | `z-ai/glm-5.3-flash` | Solo para el flujo normal de respaldo; su uso consume el mismo presupuesto compartido |
| Challenger experimental | `qwen/qwen4-35b-a3b` | No se promueve a producción sin una muestra mayor y homogénea |

GLM obtuvo el mayor score exploratorio de F10 (92,96; DeepSeek 92,28; Qwen 89,79 en el Clasificador). Se conserva DeepSeek como principal por continuidad operativa y las validaciones previas F09-B5/F09-D. La muestra de cinco casos grises para Clasificador y dos escenarios de Sintetizador no permite declarar superioridad estadística.

El scorecard de F10 permanece intacto. La comparación no fue perfectamente homogénea: medium se verificó y aplicó a DeepSeek, mientras GLM/Qwen no recibieron ese parámetro bajo la configuración registrada en F10.

## Lectura de CL03 y CL05

**CL03 — múltiples señales.** La expectativa preregistrada fue `Posible Fraude Confirmado`, con R04 y referencias `EV-C0001-METRICAS` / `EV-C0001-R04`. El peso activo de R04 es 0,15 y el umbral determinista de fraude es 0,60. Por sí sola, la evidencia indica anomalía de volumen, pero queda por debajo del umbral de fraude; además, la categoría de fraude requiere una combinación fuerte de señales. Es una explicación plausible de que los tres modelos sugirieran `Requiere Seguimiento Menor`. El benchmark no cambia retrospectivamente etiqueta, prompt, regla ni umbral: conserva la discrepancia como resultado metodológico que requiere revisar la definición del fixture en un benchmark futuro.

**CL05 — mitigantes.** La etiqueta/categoría preregistrada fue falso positivo y HITL=false. Qwen sugirió esa categoría con confianza 0,82, pero la política vigente requiere al menos 0,85; la política determinista escaló el caso a seguimiento humano. Esto incumple la expectativa fija del fixture, pero cumple la fórmula de HITL de producción. F10 conserva ambas métricas y el resultado original.

## Configuración reproducible

En `.env`, mantener la clave solo local y configurar:

```dotenv
FRAUDGUARD_MODELO=deepseek/deepseek-v4.1-flash-1017
FRAUDGUARD_MODELO_RESPALDO=z-ai/glm-5.3-flash
FRAUDGUARD_LLM_REASONING_EFFORT=medium
FRAUDGUARD_LLM_MAX_OUTPUT_TOKENS=2000
FRAUDGUARD_LLM_MAX_RETRIES=0
FRAUDGUARD_LLM_MAX_CONCURRENCY=1
FRAUDGUARD_LLM_TIMEOUT_S=30
FRAUDGUARD_LLM_TOTAL_TIMEOUT_S=45
FRAUDGUARD_LLM_MAX_INPUT_BYTES_UTF8=2000
FRAUDGUARD_LLM_MAX_CALLS_PER_RUN=2
FRAUDGUARD_LLM_MAX_HTTP_REQUESTS_PER_RUN=2
```

`FRAUDGUARD_LLM=off` sigue siendo el modo por defecto en el ejemplo. Para una aceptación con dos componentes reales, el proceso experimental debe desactivar el modelo de respaldo solo en ese proceso; no se debe debilitar el presupuesto compartido. Se conservan ZDR, `data_collection=deny`, `require_parameters=true`, `allow_fallbacks=false` y los topes de precio de entrada/salida configurados.

El guardrail de entrada cuenta la suma de bytes UTF-8 de los mensajes, no tokens del tokenizer. `FRAUDGUARD_LLM_MAX_INPUT_BYTES_UTF8` es el nombre explícito nuevo; la configuración sigue aceptando `FRAUDGUARD_LLM_MAX_INPUT_TOKENS` como alias de entorno legado. `LLM_MAX_INPUT_TOKENS` también se conserva como alias Python temporal.

## Evidencia F11

El fixture sintético de preflight produjo prompts de 1.927 bytes (Clasificador) y 947 bytes (Sintetizador), ambos debajo de 2.000 bytes; los esquemas Pydantic JSON serializados midieron 1.164 y 789 bytes. El límite de precio de OpenRouter (USD 0,15/M entrada y USD 0,60/M salida), suponiendo de forma conservadora 2.000 tokens para cada lado de cada llamada, acota dos solicitudes a USD 0,003. La clave no está configurada en el entorno desplegado, por lo que F11 no emitió inferencias y no presenta estos tamaños como mediciones de un prompt realmente enviado.

No se atribuye causalmente ninguna diferencia de calidad a un único parámetro ni se declara que un modelo sea estadísticamente superior.
