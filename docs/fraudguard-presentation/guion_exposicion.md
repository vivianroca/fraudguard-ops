# Guion de exposición — v0.6

## 1. Portada — 10 segundos

FraudGuard Ops es una plataforma de asistencia a la investigación de fraude transaccional. Integra automatización, modelos, herramientas analíticas e inteligencia artificial con controles de gobernanza. Presentaremos la arquitectura, la innovación y los mecanismos que mantienen al analista en control.

## 2. Problema y propuesta de valor — 30 segundos

Detectar una transacción sospechosa no es lo mismo que determinar que es fraudulenta. El analista necesita entender por qué fue marcada, qué evidencia existe y qué información falta. FraudGuard organiza ese flujo: recibe datos, aplica señales de riesgo, clasifica casos, genera reportes y permite investigar los resultados antes de tomar decisiones.

## 3. Ecosistema de agentes — 40 segundos

Los agentes operativos separan responsabilidades. Ingesta y Auditor ejecutan lógica determinista; Clasificador y Sintetizador combinan reglas con asistencia generativa opcional. Investigator selecciona herramientas autorizadas. Resolution evalúa recomendaciones experimentales sin alterar dictámenes.

## 4. Arquitectura del sistema — 50 segundos

Airflow orquesta los cuatro agentes operativos. PostgreSQL persiste casos y MLflow registra experimentos y trazas. React y FastAPI conectan al analista con Investigator. El planner solicita herramientas mediante el cliente MCP; el servidor ejecuta consultas de lectura y devuelve evidencia local. Resolution opera experimentalmente y la revisión humana conserva su autoridad. Diagrama funcional simplificado.

## 5. Stack tecnológico y modelos de IA — 75 segundos

DeepSeek es el LLM utilizado en las pruebas de Investigator; LangChain y OpenRouter integran el modelo. HistGradientBoosting es el modelo supervisado conservado, aunque la demo usa scores sintéticos precalculados. DNA utiliza estadística robusta; Network emplea centralidades, PageRank y Louvain. Memory recupera documentos mediante embeddings multilingual-e5-small y pgvector. MCP expone herramientas deterministas. Docker, Airflow, Python, React, FastAPI, Pydantic, PostgreSQL y MLflow proporcionan el soporte operativo. Fuentes: F12-B, F13, F15 y F16-C5E2.

## 6. Gobernanza y seguridad de IA — 80 segundos

Los controles se distribuyen antes, durante y después de la interacción con el LLM. Input: autenticación, roles, minimización y filtrado. Runtime: herramientas autorizadas, validación de argumentos y presupuesto. Output: Pydantic, referencias, consistencia y abstención. El LLM solicita herramientas; el cliente MCP comunica la llamada al servidor de solo lectura. Los cálculos son locales. Auditoría transversal registra acciones, costos y latencia. Shadow Mode permite experimentar sin cambiar dictámenes y HITL conserva supervisión humana. Las pruebas mitigan riesgos, no garantizan seguridad absoluta.

## 7. Demostración funcional — 15 segundos

Nuestra propuesta es ampliar la capacidad de investigación del analista sin eliminar su responsabilidad. Aquí termina la exposición de cinco minutos. Ahora mostraremos la aplicación en vivo, desde una ejecución hasta la consulta de evidencia y la revisión humana. El código y las instrucciones de reproducción están en el repositorio indicado. Verificar antes de entregar que el repositorio sea público y que el QR abra correctamente.
