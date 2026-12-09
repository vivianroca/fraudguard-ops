# Evidencia F16 para Academic Release Candidate

Fecha de consolidación: 2026-12-09. Esta síntesis resume los informes de aceptación F16 conservados
localmente; los informes de trabajo bajo `informes/` no se publican. Los mocks no se describen como
ejecuciones reales y los resultados sintéticos no se extrapolan a fraude real.

## Componentes implementados

- **Investigator Analytical Workspace:** filtros y análisis deterministas, selección vertical, evidencia
  MCP de solo lectura y Analytical Context Memory tipada, persistida, firmada y limitada por alcance.
  La compactación de findings conserva referencias verificables. Hay exportación HTML offline de los
  turnos disponibles en la sesión; el backend no conserva el transcript de texto completo.
- **FraudGuard Resolution:** recomendaciones deterministas, Shadow Mode, Human Review, Recommendation
  Explorer, filtros por origen/estado y lotes secuenciales con presupuesto, deadline y contadores
  globales por run. Configuration versiona el modo de selección, máximos, batch size y budgets que el
  contrato actual soporta; AI Governance separa métricas persistidas y exposición desconocida.
- **Explicaciones legibles:** códigos de regla y limitación se conservan con descripciones de catálogo;
  los códigos desconocidos no reciben definiciones inventadas. La ausencia o incompatibilidad de
  evidencia no se presenta como prueba de ausencia de fraude.

## Resultados verificables

- **Aceptación integrada F16:** 181 pruebas aprobadas, 0 fallidas, 1 omitida, en contenedor sin red,
  modo LLM apagado y credenciales sintéticas. PostgreSQL 16.10 aislado tuvo una prueba adicional
  aprobada. Este conteo es el de esa corrida histórica, no el conteo de la suite actual de RC.
- **Resolution multibatch:** pruebas deterministas particionaron 27, 95 y 200 alias con batch size 6 en
  5, 16 y 34 batches, respectivamente, sin alias duplicados. Un run live de 95 casos tuvo 30
  seleccionados, 12 casos generativos completados y 18 seleccionados no completamente investigados;
  los otros 65 elegibles quedaron intencionalmente fuera del alcance LIMITED. Terminó PARTIAL con
  USD 0.00935709 confirmados y USD 0.0370545 de exposición desconocida conservada. No representa
  cobertura total ni aceptación correcta de los 95 casos.
- **Memoria analítica:** seis pruebas dedicadas cubrieron scope, grupos, firmas, concurrencia y
  persistencia. Una corrida histórica de regresión combinada reportó fallos de fixtures/expectativas;
  no se ocultan ni se atribuyen a una prueba aprobada.
- **Human Review:** los contratos dirigidos validan actor autenticado, atomicidad, duplicados y estados;
  las decisiones son experimentales append-only y no ejecutan mutaciones operativas en Shadow Mode.
- **Budget Management y Governance:** pruebas de almacenamiento/configuración y conciliación verifican
  consumo confirmado, reservas y exposición de costo desconocido como conceptos separados. Los caps
  globales por run no se reinician por batch.
- **Exportación HTML:** seis pruebas backend dirigidas y siete pruebas frontend de catálogo/exportación
  aprobadas. Chromium verificó botones y descargas en ambos espacios con API sintética; HTML offline
  realizó cero solicitudes de red. La autorización de la ruta API y la auditoría append-only tienen
  pruebas backend. No se exportó una conversación real durante esta aceptación.
- **UI final:** build frontend y validación Chromium con API simulada pasaron; Admin/Analyst, estado del
  LLM, Recommendation Detail, scroll/expansión de chat y Export HTML se comprobaron. La instancia demo
  reportó API health 200; OpenRouter no fue sondeado.
- **Dataset:** `unified_fraud_v1_2` se genera con seed `20261207`, 600 días, y cortes Small/Medium/Large
  de 27/95/200 casos. Ground truth permanece en `evaluation_reserved/`; no entra a recomendaciones,
  prompts ni herramientas operacionales. Los hashes están en los manifiestos.
- **Seguridad:** la autorización de publicación del equipo y el análisis histórico de secretos están
  documentados en los archivos de publicación. El escaneo del historial de la RC no halló secretos;
  las credenciales locales `.env` están ignoradas y excluidas. Las pruebas offline no realizan llamadas
  a OpenRouter.

## Interpretación y límites

- Cobertura de casos, resultados “accepted” de una propuesta generativa, aceptación de tests, precisión
  predictiva y revisión humana son métricas distintas. No se afirma precisión sobre fraude real.
- El procesamiento live multibatch citado quedó PARTIAL: no completó todos los casos seleccionados.
- La demo sintética incluye scores fixtures; **no incluye un modelo HGB preentrenado**. El artefacto HGB
  requiere preparar datos IEEE-CIS conforme a su licencia, que no se redistribuyen.
- No se ejecutaron inferencias para la RC. Los indicadores “LLM enabled” informan configuración; no
  certifican disponibilidad de proveedor.
- Hay límites históricos de validación del frontend/API y del transcript de exportación. La exportación
  cubre los mensajes disponibles en la sesión del navegador y no reconstruye turnos ausentes.
- El bundle frontend supera el umbral de advertencia de 500 kB, aunque el build termina correctamente.
