# Estado de FraudGuard Ops antes de F16-FINAL

Este documento resume el estado visible en el checkpoint previo a F16-FINAL. F16-FINAL no ha
comenzado. Fraud Resolution continúa siendo experimental y en Shadow Mode; las recomendaciones
no modifican categorías, scores, prioridades, decisiones HITL ni decisiones del analista. Las
comprobaciones de este estado no autorizan inferencias reales ni la activación de DAGs.

## Capacidades incluidas

- Investigator mantiene consultas analíticas de solo lectura, con selección de casos, comparación,
  contexto de Fraud Resolution y continuidad autenticada. Los límites y el contrato están en
  [Investigator Copilot](investigator_copilot.md).
- Fraud Resolution ofrece recomendaciones persistidas en Shadow Mode, análisis exploratorio,
  comparación de grupos, simulación determinista de políticas, impacto generativo y Copilot. La
  guía del workspace está en [Fraud Resolution Workspace](resolution_workspace.md); los contratos
  están en [Fraud Resolution Analytics](resolution_analytics.md).
- Los switches del agente y de su LLM permanecen apagados en `.env.example`. El demo aislado puede
  habilitar el módulo experimental, pero mantiene apagada su ejecución generativa.
- Datasets de `data/synthetic/` son sintéticos y están versionados con sus manifiestos. La evidencia
  experimental curada se conserva bajo `docs/evidence/`; los informes locales completos siguen
  fuera de Git.

## Bugs conocidos y limitaciones

- En la validación de F16-J4, el Copilot se verificó con respuestas sintéticas interceptadas; no se
  validó calidad generativa en ese workspace. El run de navegador tuvo 27 casos y no acredita
  escalabilidad a poblaciones mayores. Ver [workspace](resolution_workspace.md) y capturas bajo
  `docs/screenshots/resolution/`.
- El workspace no incluye drag-and-drop para reordenar tarjetas. Permite mostrar/ocultar,
  minimizar y maximizar paneles.
- El origen exacto del truncamiento histórico de una respuesta sigue sin determinarse. La
  recuperación visual se validó con fixtures; hace falta una traza sanitizada a través de proveedor,
  parser, API y DOM si vuelve a ocurrir.
- La compilación frontend registrada durante F16-J4 conserva una advertencia por tamaño del bundle.
  No se registró fallo funcional asociado.
- Los diagnósticos históricos documentan correcciones de errores reproducidos en esa fase; sus
  resultados no sustituyen una validación nueva para cada combinación de filtro, rol y tamaño de
  población.

## Pendiente

- Iniciar y cerrar F16-FINAL con su alcance, validaciones y evidencia propios.
- Validar en navegador poblaciones superiores a 27 casos, combinaciones adicionales de filtros y
  roles administrativos.
- Si se requiere evidencia generativa, validarla en un entorno autorizado y con presupuesto,
  auditoría y secretos de prueba; las capturas sintéticas no acreditan ese comportamiento.
- Capturar diagnóstico de extremo a extremo si reaparece el truncamiento histórico.
- Resolver si se necesita reorganización drag-and-drop y revisar el tamaño del bundle según los
  criterios de F16-FINAL.

Los informes locales pueden contener rutas y trazas del entorno. No se publican como conjunto; solo
se conserva evidencia curada y sanitizada en `docs/evidence/` y los artefactos visuales revisados.
