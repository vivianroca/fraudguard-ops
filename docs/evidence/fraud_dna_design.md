# Fraud DNA — diseño técnico F12-A

## Decisión y alcance

Fraud DNA debe ser un perfil conductual **por entidad y a una fecha de referencia**, calculado desde eventos anteriores. Debe devolver métricas comparables, calidad/cobertura del perfil y desviaciones trazables. No debe producir una probabilidad de fraude ni cambiar el dictamen, los umbrales o las reglas de FraudGuard.

La propuesta es viable como diseño, pero **no es viable entrenar o validar perfiles reales con el conjunto local actual**. Solo existe la demo sintética; sus perfiles ya están agregados y sus reportes contienen una semana seleccionada por alertas. Para una evaluación defendible hace falta un stream histórico completo o, para un POC de laboratorio, generar eventos sintéticos longitudinales completos.

## Qué existe y qué sería nuevo

El Auditor ya aporta varios elementos que se parecen a perfilamiento y deben reutilizarse:

- `perfiles_clientes.parquet` contiene `dias_activos`, media/desviación de transacciones diarias, total de transacciones, media/desviación/máximo de monto y última fecha.
- R04 compara cantidad de transacciones del corte con la media/desviación diaria histórica; R05 compara el monto máximo del corte con media/desviación y ratio al monto medio.
- R07 marca menos de dos días activos como historial insuficiente. R08 cuenta tarjetas distintas en el corte; R09 mide share de producto de riesgo; R10 busca tres o más transacciones dentro de diez minutos.
- La Ingesta segmenta por monto/producto y volumen. El Auditor calcula z-scores, ratios, conteos, mix de producto, cardinalidades y score del modelo supervisado.
- Los cortes actuales son ventanas operacionales (09:00, 12:00 y 16:00), no ventanas móviles de perfil de 7/30/90/180 días.

Lo nuevo sería conservar una historia temporal por entidad, producir perfiles con `as_of` verificable, calcular distribuciones robustas y comparar ventanas recientes con ventanas anteriores. Llamar Fraud DNA a R04/R05 sin añadir estos elementos sería renombrar funcionalidades actuales y no aportaría innovación.

## Datos que habilitan el diseño

La demo local tiene 649 perfiles sintéticos agregados, 2.915 transacciones en 15 reportes fechados en cinco días y 467 entidades en esos reportes. 335 entidades de reportes coinciden con un perfil agregado; 132 no. Los archivos de reportes solo contienen casos que pasaron el filtro de alerta, por lo que no representan el flujo completo ni la distribución normal de transacciones. Los perfiles tienen una sola fila por entidad y una `ultima_fecha` común; `dias_activos` es un total, no un calendario de eventos.

Consecuencias para las ventanas pedidas:

| Ventana | Demo local | IEEE-CIS si se incorpora en el futuro |
|---|---|---|
| 7 días | No construible con perfiles agregados; los cinco días de reportes son incompletos y seleccionados por alerta. | En principio derivable del CSV transaccional para eventos con suficiente historia previa; cobertura no comprobada porque los archivos no están locales. |
| 30 días | No construible. | En principio derivable si la entidad conserva enlace estable y el evento tiene al menos 30 días de pasado observable. |
| 90 días | No construible. | En principio derivable para eventos tardíos del segmento histórico de 120 días; no para todo evento, y requiere verificar datos reales. |
| 180 días | No construible; ningún perfil demo reporta 180 días activos. | No cabe en el segmento histórico actual definido como `day < 120`; requeriría cambiar el diseño temporal y volver a preregistrar la evaluación. |

No usar los conteos sintéticos de días activos como prueba de cobertura temporal exacta. La tabla CSV de perfiles no conserva días individuales ni montos/eventos para calcular mediana, MAD, IQR, EWMA o cambios por categoría.

## Variables de origen

En el flujo transaccional real esperado, `data_prep.py` lee `train_transaction.csv` y `train_identity.csv`, une por `TransactionID` y construye `cliente_id` como aproximación `card1 + addr1 + (day - D1)`. En el código actual, los IDs de producción se seudonimizan con HMAC-SHA256 usando el secreto local; la función histórica tiene documentación que dice SHA-256, pero su implementación usa HMAC. La demo, en cambio, usa un prefijo SHA-256 de 16 caracteres y `demo_legacy_v0`; es un identificador reproducible de fixture, no una garantía HMAC de producción.

Los 221 campos de HistGradientBoosting (206 numéricos y 15 categóricos) son el conjunto de entrenamiento del modelo supervisado, no un conjunto de eventos disponible para Fraud DNA en la demo. Se agrupan como monto, card1/card2/card3/card5, addr1/addr2/dist1, C1-C14, D1-D15, V12-V137, V279-V321, ProductCD, card4/card6, P/R_emaildomain, DeviceType y M1-M9. `isFraud` es la etiqueta de entrenamiento/evaluación, no una variable de entrada. La demo no tiene el modelo entrenado: usa `scores_transacciones.parquet` con 2.915 scores sintéticos precalculados.

En los reportes sintéticos existen monto, timestamp, categoría `producto`, tipo/red de tarjeta, región, distancia, dominio de email, tipo e ID de dispositivo, e IDs de tarjeta/cliente. No hay identificador de comercio/MCC; `producto` es una categoría gruesa. En 1.914 de 2.915 filas falta `dispositivo_id`, aunque `tipo_dispositivo` figura en todas; esa discrepancia respecto al generador actual requiere revisar la versión/procedencia del fixture antes de usar la relación como señal. `distancia` falta en 1.181 filas. Los agregados de perfiles no conservan mix de productos, tarjetas, dispositivos, redes ni secuencias temporales.

## Algoritmos candidatos

| Método | Ventajas | Riesgos/requisitos | Decisión para MVP |
|---|---|---|---|
| Mediana + MAD | Robusta a colas y valores extremos; explicable por entidad; útil en monto. | MAD puede ser cero con montos repetidos; requiere mínimo de observaciones y fallback explícito. | **Primera opción** por feature y ventana, junto con n y antigüedad. |
| IQR | Robusto y simple para rangos y novedades. | Menos sensible a cambios extremos; requiere guardar cuantiles o eventos. | **Complemento/fallback** cuando MAD no tenga escala útil. |
| Robust Z-Score | Expresa desviación relativa: `0.6745 × (x − mediana) / MAD`. | No definir si MAD/IQR son cero; no convertirlo en probabilidad; mínimo de muestra se preregistra. | **Primera señal cuantitativa** en shadow mode. |
| EWMA | Detecta cambios graduales y prioriza recencia. | Depende del orden, inicialización y factor de suavizado; puede adaptarse a una anomalía persistente. | Posponer hasta validar baseline univariado y elegir alpha con split temporal. |
| Isolation Forest | Puede encontrar combinaciones no lineales sin etiquetas. | Necesita eventos representativos; menos explicable; contaminación y deriva afectan el ranking. | Challenger posterior, no MVP. |
| Distancia multivariada | Resume desviación conjunta en features escaladas. | Variables categóricas mixtas, dimensión y covarianza inestable; exige regularización. | Posponer. |
| Clustering conductual | Puede descubrir segmentos de referencia. | Reentrenamiento, asignación de nuevos clientes y deriva; no es perfil individual por sí solo. | Posponer hasta tener población/eventos completos. |

El MVP debe entregar desviaciones por feature y calidad del perfil. Si se requiere un `score_anomalia`, mantenerlo en campo separado, documentar fórmula y calibrar su ranking en validación temporal. Ninguno de esos scores es una probabilidad de fraude. No se propone un score compuesto ni umbral de decisión en F12-A.

## Estado de perfil y clientes nuevos

Cada entidad tendrá estado `NEW`, `INSUFFICIENT`, `ACTIVE` o `STALE`. Para ventanas insuficientes se devuelven `n_observations`, `first_event_at`, `last_event_at`, cobertura real y motivo; no se devuelve robust-z ficticio ni score 0 que pudiera confundirse con riesgo bajo. La falta de historial no se trata como anomalía de fraude. FraudGuard conserva R07/HITL como política actual.

Los mínimos de observaciones, antigüedad, tratamiento de períodos sin actividad y tolerancia a faltantes deben fijarse antes del backtest, usando solo el conjunto de desarrollo. F12-A no establece números ni umbrales nuevos.

## Contratos propuestos

### Entrada

`FraudDnaInput` debe incluir referencias técnicas (`run_id`, `case_ref`), entidad HMAC con versión de clave, timestamp del evento evaluado, atributos de evento permitidos y el snapshot elegible inmediatamente anterior. No debe aceptar `isFraud`, decisión de analista, prompts ni identificadores de origen en claro. El procesamiento batch ordena por event-time; eventos con timestamp empatado se evalúan contra un snapshot anterior al grupo o con desempate estable para evitar fuga entre filas.

### Salida

`FraudDnaOutput` estricto: versión de perfil/feature, `as_of`, estado de perfil, ventanas evaluables, n y cobertura, estadísticas baseline, valores observados, desviaciones robustas, señales con origen de dato y referencias técnicas. Todas las cifras son finitas; cardinalidad y longitud acotadas. El output no contiene categoría de fraude ni recomendación de bloqueo.

### Referencias de evidencia

El catálogo local debe crear referencias estables por caso/ventana/feature y mantener la validación por pertenencia exacta al caso. Una opción compatible con la gramática actual `EV-C####-R##` es reservar IDs de evidencia `R13` en adelante para hallazgos DNA, tipados con `source=fraud_dna` y peso de regla neutro. Antes de usar esos IDs debe existir un registro/catálogo de evidencia autorizado. No se debe presentar un hallazgo DNA como regla activa ni permitir que sea citado como regla de fraude por el Clasificador. El Sintetizador solo puede seleccionar la referencia; el código renderiza la cifra desde el catálogo validado.

En la primera integración, conservar Fraud DNA en un campo paralelo de `CasoAuditado`; no agregarlo a `reglas_activadas`, no pasarlo al prompt del Clasificador y no modificar score, umbral, categoría ni HITL. Exponerlo en detalle/auditoría como evidencia en sombra. Una fase posterior puede evaluar su visibilidad para analistas sin hacerla decisoria.

## Persistencia y versionado

PostgreSQL es suficiente para el MVP. Hoy no existe tabla de eventos o snapshots de perfil; las tablas `casos` solo persisten métricas del caso y hallazgos del corte.

1. **Prerequisito de datos:** una fuente completa de transacciones o agregados suficientes, no solo cortes alertados. Si el origen no puede proporcionar eventos históricos, bloquear perfiles individuales longitudinales.
2. **Eventos mínimos (`fraud_dna_events`):** id de evento seudónimo/deduplicación, `entity_hmac`, `event_time`, monto, categorías permitidas, device/card HMAC cuando existan, procedencia y versión de clave. No guardar PAN, nombre, correo completo ni IDs de origen en claro. Definir retención y borrado antes del despliegue.
3. **Snapshots inmutables (`fraud_dna_profiles`):** entity HMAC, window, `as_of`, inicio/fin observados, n, cobertura, estadísticas/mezclas, `profile_schema_version`, `feature_code_version`, `source_version`, `hmac_key_version`, `built_at` y estado. Índice por entidad+as_of+ventana+versión. Una reconstrucción produce otra versión; no reescribe evidencia usada por una ejecución previa.
4. Actualización incremental por Airflow/API interna con credencial de servicio y DAG inicialmente pausado. Reutilizar la infraestructura Compose existente; no agregar vector DB, grafo o servicio nuevo para el MVP.

La rotación de `FRAUDGUARD_HASH_SALT` cambia los identificadores HMAC. La versión de clave y el procedimiento de migración/alias deben acordarse antes de usar snapshots históricos; no mezclar demo SHA truncado con HMAC como si compartieran namespace.

## Integración técnica

1. Crear `src/fraudguard/fraud_dna.py` como cálculo determinista puro sobre eventos/snapshot, sin dependencias de LLM.
2. Invocarlo desde Auditor después de Ingesta y consulta de historia, en modo sombra. Mantener intactos R01-R12 y sus pesos/umbrales.
3. Añadir contrato Pydantic paralelo y evidencia del DNA a `AuditorOutput`/detalle. Actualizar el catálogo de evidencia del Sintetizador con validación local y render determinista. El LLM, si más adelante se habilita, solo selecciona referencias.
4. Persistir métricas y versión en PostgreSQL; registrar en MLflow solo conteos, estado, versión, features aggregate allowlisted, latencia y guardrails. No enviar eventos individuales o identificadores al LLM.
5. Reutilizar Airflow para refrescar/reconstruir snapshots mediante API; ningún DAG se activa hasta que la prueba temporal apruebe.

## Metodología de evaluación

- **Gate de datos:** comprobar historia completa, frecuencia de eventos y estabilidad HMAC. Cortes alertados solos no son suficientes para perfilar comportamiento normal.
- **As-of:** para cada evento/corte evaluado usar exclusivamente eventos con event-time anterior; congelar el snapshot y su versión. No usar etiquetas, decisiones futuras ni columnas posteriores al instante evaluado.
- **Split:** entrenamiento/calibración y evaluación por tiempo, nunca random por filas. Evaluar más de un período y controlar la maduración de las etiquetas.
- **Baseline:** correr el Auditor actual R01-R12 y modelo supervisado sin cambios. Comparar con las mismas entradas agregando Fraud DNA en shadow mode.
- **Con etiquetas reales autorizadas:** precision-recall y recall/precision a capacidad fija de revisión, incremental recall y falsas alertas adicionales, segmentadas por estado de perfil. El score de anomalía no se calibra como probabilidad sin un estudio separado.
- **Sin etiquetas:** cobertura de perfiles, estabilidad del ranking en ventanas, tasa de perfiles insuficientes, reproducibilidad, auditoría de evidencia y revisión humana ciega de una muestra. Estas medidas no acreditan poder predictivo.
- **Datos sintéticos:** crear clientes nuevos, actividad normal, picos legítimos, cambio gradual, burst y valores faltantes conocidos, con expected deviations deterministas. Sirven para probar matemática, orden temporal, leakage y controles; no para afirmar precisión sobre fraude real.
- **Leakage:** verificar que eliminar todas las etiquetas de la entrada no cambia perfiles; testear cortes `as_of` con transacciones futuras alteradas y exigir resultados idénticos para el pasado.

## Decisión F12-B

Prioridad cero: resolver la ausencia de historia completa y fijar contrato/procedencia antes de construir perfiles. En paralelo se puede preparar fixtures sintéticos longitudinales exclusivamente para pruebas técnicas. Después, implementar robust statistics en shadow mode y validar temporalmente. No promover scores, umbrales o cambios de política hasta tener datos reales autorizados, resultados reproducibles y aprobación metodológica.
