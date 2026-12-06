# Checklist para la entrega académica Data Science at Work

Guía de producción y verificación del PDF; no es el PDF ni una redacción académica terminada. Límite
indicado para la entrega: **12 páginas más anexos**. No crear Quarto ni PDF en esta fase.

## Estados de evidencia

- **Disponible:** existe evidencia verificable en los archivos citados.
- **Parcial:** existe una prueba técnica limitada, sintética o incompleta; no satisface por sí sola el requerimiento académico.
- **Pendiente:** falta evidencia suficiente; no presentarlo como resultado concluido.
- **No aplicable:** la pantalla o funcionalidad mencionada no existe como interfaz dedicada; explicar la alternativa disponible.

## Secciones obligatorias del PDF

| # | Sección obligatoria | Evidencia disponible | Pendiente para completar | Estado |
|---:|---|---|---|---|
| 1 | Resumen ejecutivo | `docs/evidence/architecture_current.md`; diagnóstico F12-A | Sintetizar problema, alcance, resultado cuantitativo y limitaciones una vez que exista medición de impacto. No afirmar producción ni mejora no medida. | Parcial |
| 2 | Tarea y línea base | `README.md`, `DECISIONES.md`, `docs/evidence/diagnostico_fraudguard_ops.txt`, `docs/evidence/diagnostico_f05.txt` | Incorporar la propuesta académica original y la línea base contra la que se medirá el impacto. No confundir el scorecard de modelos F10 con la línea base de impacto de la solución. | Parcial |
| 3 | Arquitectura final | `docs/evidence/architecture_current.md`; `docker-compose.yaml`; `src/fraudguard/agents/`, `api.py`, `orchestrator.py`, `audit.py`, `llm.py` | Confirmar hash/versión que se documentará y reproducir el despliegue desde clon limpio en otra máquina. | Disponible con reproducción externa pendiente |
| 4 | Evidencia de los requerimientos | `docs/evidence/README.md`, diagnósticos F01–F12-A y `docs/screenshots/README.md` | Obtener las capturas y el extracto íntegro de bitácora enumerados abajo; asociar cada evidencia con el requerimiento académico específico. | Parcial |
| 5 | Impacto medido | F10: benchmark de siete escenarios sintéticos por modelo; F11-B: un flujo E2E sintético | Ejecutar medición preregistrada de al menos 10 ejecuciones con datos reales autorizados o un conjunto de ejecuciones reales del sistema; comparar numéricamente con la línea base y reportar incertidumbre. | Pendiente |
| 6 | Plan de adopción | `docs/evidence/architecture_current.md`, README e informes de seguridad/despliegue | Definir responsables, etapas, criterios de aprobación, monitoreo, gestión de incidentes, capacitación, privacidad y reversión en el contexto de la institución destinataria. | Pendiente |
| 7 | Lecciones aprendidas y contribuciones individuales | Diagnósticos F01–F12-A permiten extraer lecciones técnicas | El equipo debe proporcionar integrantes, tareas y contribuciones verificables. No inferir ni adjudicar autoría individual a partir de commits o uso de herramientas. | Parcial |
| 8 | Declaración de uso de IA | F09/F10/F11-B documentan inferencias experimentales controladas; el historial del proyecto registra desarrollo con Claude y continuación con Codex | Preparar una declaración completa y aprobada por el equipo sobre herramientas generativas usadas en desarrollo, análisis, código, edición y experimentos; precisar supervisión humana y qué contenido fue generado. | Parcial |
| 9 | Anexos: repositorio e instrucciones de ejecución | Repositorio privado `vivianroca/fraudguard-ops`; `README.md`; `AGENTS.md`; `docs/evidence/README.md` | Verificar permisos de acceso del equipo docente y repetir el arranque en una máquina ajena, con `.env` propio y sin datos/credenciales del equipo autor. | Disponible con acceso/reproducción externa pendiente |

### Presupuesto de páginas recomendado

Planificar hasta 12 páginas para las nueve secciones obligatorias: resumen 1; tarea/línea base 1; arquitectura 2;
requerimientos y evidencia 2; impacto 2; adopción 1; lecciones/contribuciones 1; declaración de IA 0.5;
conclusiones y referencias 1.5. Mover tablas extensas, contratos, capturas adicionales y procedimientos a anexos.

## Evidencia visual y bitácora

Las nueve evidencias requeridas y su estado individual están en [`docs/screenshots/README.md`](screenshots/README.md).
No hay imágenes en esta entrega ni se generaron capturas ficticias. La aplicación no contiene un frontend propio:
las vistas disponibles para operaciones humanas son Swagger/OpenAPI de FastAPI; Airflow y MLflow sí ofrecen sus
interfaces propias. Las capturas deben tomarse de una ejecución controlada y anonimizar únicamente elementos
sensibles sin alterar el resultado mostrado.

La bitácora completa, real y legible también está pendiente. Los diagnósticos incluyen resúmenes/extractos de
ejecuciones, pero no se ha incorporado un log íntegro que permita seguir una corrida completa. Obtenerlo de una
ejecución sintética reproducible, conservar orden y timestamps, y revisar/redactar secretos antes de compartirlo.

## Evidencia experimental requerida

| Requerimiento académico | Evidencia actual | Estado | Trabajo necesario |
|---|---|---|---|
| Impacto en al menos 10 ejecuciones con datos reales o ejecuciones reales autorizadas | F10: 21 solicitudes HTTP sobre escenarios sintéticos; F11-B: una aceptación de pipeline sintética | **Pendiente** | Diseñar y aprobar el conjunto real/autorizado y completar al menos 10 ejecuciones medibles. Las 21 inferencias F10 no son 21 ejecuciones de negocio ni datos reales. |
| Comparación numérica contra la línea base de la propuesta | F10 compara tres modelos; no mide la solución contra la propuesta original | **Pendiente** | Recuperar/preregistrar baseline, cohorte, métricas, ventana y capacidad operacional; calcular diferencia absoluta/relativa con intervalos y casos excluidos. |
| Método de medición del impacto | Fórmula de score F10 disponible en `llm_comparative_benchmark.json`, pero solo mide un benchmark exploratorio de modelos | **Parcial** | Definir antes de medir: unidad de análisis, denominadores, tiempo/costo del analista, falsas alertas, recall/precision con etiquetas válidas, manejo de faltantes y análisis de incertidumbre. No reutilizar el score F10 como impacto de producto. |
| Validación de HistGradientBoosting con datos reales | `diagnostico_f05.txt` y F12-A indican que demo usa scores precalculados; IEEE-CIS no estaba local en F12-A | **Pendiente** | Usar datos reales legalmente autorizados, pipeline temporal sin leakage, etiquetas verificables y métricas/prueba externa documentadas. No afirmar que el modelo entrenado fue validado con la demo. |
| Pipeline integral mediante Airflow con LLM activo | F04/F09-A prueban servicios/DAG; F11-B completa un caso sintético por API con dos requests; no constituye aceptación Airflow+LLM activo | **Pendiente** | Una ejecución Airflow controlada, con datos autorizados/sintéticos según aprobación académica, DAG identificado, trazas correlacionadas, LLM activo, presupuesto y estado final. |
| Costo por ejecución y proyección mensual | F09-B5/F09-D/F11-B incluyen costos de inferencias; F10 totaliza costo de benchmark | **Parcial** | Citar el costo de cada ejecución experimental con su alcance. Para proyección mensual declarar volumen, tasa de zona gris, tokens, tarifas, retries/fallback y escenarios bajo/medio/alto. No extrapolar un único caso como promedio operacional. |
| Gobernanza y solicitudes fuera de alcance | F07–F08-C incluyen controles; F09-C tiene escenarios adversariales sintéticos | **Parcial** | Aportar política/roles/aprobaciones institucionales y evidencia reproducible de solicitudes fuera de dominio y respuesta segura. Controles de prompt no sustituyen gobernanza organizacional. |
| Comportamiento ante información insuficiente | R07 y F12-A describen historial insuficiente; F11-B evalúa un caso sintético sin historial con HITL | **Disponible solo en fixtures sintéticos** | Mostrar captura y prueba con evidencia; indicar explícitamente que no hay evaluación de este comportamiento en transacciones reales. |

## Implementación, validación y trabajo futuro

Mantener estas categorías separadas en todo el PDF:

| Categoría | Elementos | Evidencia / cautela |
|---|---|---|
| **Implementado** | FastAPI, PostgreSQL, Airflow, MLflow, Ingesta, Auditor, Clasificador, Sintetizador, reglas R01–R12 según configuración, auth/roles, HMAC, guardrails de salida/evidencia/presupuesto, trazabilidad y demo sintética | Ver `architecture_current.md`, código fuente y evidencias F04–F11-B. La presencia en código no equivale por sí sola a validación en producción. |
| **Validado en pruebas deterministas** | Suite funcional/seguridad con fixtures y proveedor simulado; aislamiento de autenticación/transporte y controles reportados por fases | Citar commit y resultado de prueba específico. No atribuir estos resultados a resistencia del proveedor real. |
| **Validado experimentalmente con LLM real** | Smoke tests F09-B5/F09-D, benchmark exploratorio F10 y aceptación sintética F11-B | Son pocas inferencias/casos sintéticos; reportar fallos, límites del SDK, modelo/proveedor efectivo no disponible cuando aplique y ausencia de conclusión estadística. F09-C no hizo inferencias: validó prevención/sanitización con mocks y red aislada. |
| **Diseñado, no implementado** | Fraud DNA, perfiles conductuales robustos `as_of`, integración shadow propuesta | Solo F12-A; datos longitudinales/IEEE-CIS ausentes impiden validar ventanas y rendimiento. |
| **Pendiente** | Impacto con ≥10 ejecuciones/datos reales, validación real del HistGradientBoosting, aceptación Airflow con LLM activo, adopción/gobernanza institucional, capturas/log íntegro, grafos, MCP y RAG | No describir como capacidades implementadas. Grafos/MCP/RAG no forman parte de F12-A. |

## Verificaciones técnicas adicionales recomendadas

Estas validaciones apoyan la entrega, pero no sustituyen los requerimientos académicos anteriores:

- [ ] Reproducción del clon en otra máquina, con sistema operativo, arquitectura, Docker/Compose y commit registrados.
- [ ] Reejecutar las suites funcional y de seguridad del commit final en entorno aislado; informar skips y red.
- [ ] Revisión final de privacidad, permisos del repositorio privado y autorización para compartir cada artefacto OpenRouter.
- [ ] Verificar que JSON/CSV y referencias enlazadas en `docs/evidence/README.md` correspondan a las versiones archivadas; conservar éxitos y fallos.
- [ ] Añadir referencias bibliográficas primarias para OWASP Top 10 for LLM, NIST AI 600-1, técnicas de detección de anomalías y documentación del stack. Las citas no están incluidas todavía.

## Limitaciones que deben declararse

- La demo es sintética y sesgada hacia casos de alerta; no demuestra desempeño en transacciones reales.
- El benchmark F10 es pequeño, exploratorio y no permite superioridad estadística.
- Una aceptación E2E de un caso verifica integración técnica, no precisión o robustez general.
- Los mocks evalúan controles de aplicación, no resistencia intrínseca del LLM a prompt injection/alucinación.
- Un score de anomalía no es una probabilidad de fraude; la demo contiene scores precalculados y no un HistGradientBoosting entrenado.
- Fraud DNA solo fue diseñado en F12-A. No hay cobertura longitudinal suficiente para validar ventanas 7/30/90/180; grafos, MCP y RAG están pendientes.
- Las pruebas históricas tienen fecha y entorno específicos; comprobar el estado actual antes de presentarlo como vigente.
