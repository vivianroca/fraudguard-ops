# Informe Ejecutivo — f09b3-synthetic-case
**Corte:** 09:00 · **Dictamen del reporte:** Requiere Seguimiento Menor

| Categoría | Casos |
|---|---|
| Sin Anomalía (Falso Positivo) | 0 |
| Requiere Seguimiento Menor | 1 |
| Posible Fraude Confirmado | 0 |

## Resumen (referencias seleccionadas por LLM; texto renderizado por plantilla determinista)
La alerta f09b3-synthetic-case \(corte 09:00\) contiene 1 casos: 0 con posible fraude, 1 que requieren seguimiento y 0 descartados como falsos positivos\. El caso prioritario es el cliente F09B3SYNTHETIC0001 \(Requiere Seguimiento Menor, score 0\.44, 2 tx por 900\.00; reglas R02\)\.

Evidencia seleccionada y renderizada por plantilla: Caso 1: 2 transacciones, monto 900\.00, score de reglas 0\.44 \(ref EV-C0001-METRICAS\)\. Caso 1: hallazgo verificado R02 \(ref EV-C0001-R02\)\.

## Evidencia de casos que requieren acción
| Cliente | Categoría | Conf. | Segmento | Tx | Monto total | Reglas | Tx IDs (muestra) | Motivo |
|---|---|---|---|---|---|---|---|---|
| `F09B3SYNTHETIC0001` | Requiere Seguimiento Menor | 55% | Medio | 2 | 900.00 | R02 | 501, 502 | Confianza &lt; 85%\. LLM sugirió &\#x27;Requiere Seguimiento Menor&\#x27; \(55%\); se validaron las referencias del catálogo local |

> FraudGuard no ejecuta bloqueos: el analista revisa y emite la decisión final.
