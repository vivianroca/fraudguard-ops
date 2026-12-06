# Fraud Memory (F15)

Fraud Memory es una recuperación documental local, de solo lectura y separada del dictamen operativo.
El MVP indexa únicamente R01–R12 desde `config/rules.json`, políticas curadas y ejemplos etiquetados como
sintéticos en `knowledge/fraud_memory/`. No consume datos personales, informes, trazas ni ground truth.
La recuperación no determina verdad, fraude ni probabilidad.

## Componentes

- Embeddings locales con Sentence Transformers `intfloat/multilingual-e5-small`, revisión
  `614241f622f53c4eeff9890bdc4f31cfecc418b3`, 384 dimensiones; `trust_remote_code=False`.
- Dependencias directas fijadas: Sentence Transformers 6.3.0, PyTorch 2.15.0, Transformers 5.26.0,
  Hugging Face Hub 2.6.0, Tokenizers 0.23.3, Safetensors 0.8.0 y SciPy 1.18.1. El entorno se ejecutó
  en Python 3.12.16, macOS ARM64; PyTorch utilizó CPU local.
- PostgreSQL con pgvector 0.8.x, tipo `vector(384)` y distancia coseno exacta. Para el tamaño pequeño
  del corpus no se crea un índice ANN; PostgreSQL calcula cosine con `<=>` y el ranking híbrido usa
  Reciprocal Rank Fusion en Python.
- Recuperador separado del LLM: lexical, semántico o híbrido. El modo híbrido combina RRF con un gate
  léxico de alcance para evitar devolver documentos no relacionados solo por coseno elevado. Esto
  puede reducir recall de paráfrasis sin vocabulario compartido. El score es relevancia de recuperación,
  nunca una probabilidad de fraude.
- La estrategia operacional seleccionada por el benchmark sintético es `lexical`: tuvo la misma
  recuperación y abstención que hybrid en este corpus, con menor latencia, y la búsqueda semántica sola
  no abstuvo en las dos consultas fuera de alcance. `hybrid` se habilita explícitamente con
  `FRAUDGUARD_RAG_STRATEGY=hybrid`; el modo semántico queda limitado al benchmark.
- MCP `search_fraud_memory`, solo lectura, fuentes configuradas en allowlist, top-k máximo 8, salida
  limitada por bytes. El API directo expone `POST /fraud-memory/search`, autenticado para analista y
  administrador.

## Configuración y migración

`FRAUDGUARD_RAG_ENABLED=off` es el valor predeterminado. Mantenerlo apagado deja inaccesible el endpoint
y la herramienta MCP. `FRAUDGUARD_RAG_DATABASE_URL` debe señalar a una base PostgreSQL destinada a
Fraud Memory; no se reutiliza ni migra automáticamente la base operacional. Definir también la caché
local del modelo y, si se requieren filtros, `FRAUDGUARD_RAG_ALLOWED_SOURCES`.

Con una base aislada y permisos para instalar extensiones:

```bash
export FRAUDGUARD_RAG_DATABASE_URL='postgresql+psycopg://…'
PYTHONPATH=src python scripts/migrate_fraud_memory.py
PYTHONPATH=src python scripts/index_fraud_memory.py
```

La migración `scripts/migrate_fraud_memory.py` crea solo `fraud_memory_chunks` y un índice de filtros,
usa `IF NOT EXISTS` y no modifica las tablas del producto. La indexación descarga el modelo público
fijado por revisión la primera vez, calcula embeddings localmente e inserta por clave de fragmento con
`ON CONFLICT`, por lo que repetirla no duplica filas. Para evitar descargas en ejecuciones siguientes,
usar `--local-files-only`.

## Contratos

Solicitud:

```json
{"query":"Qué establece R04 sobre el volumen atípico?","top_k":5,"sources":["config/rules.json"]}
```

La respuesta contiene `status`, `strategy`, `model`, `dimensions`, `results`, `latency_ms` y, si no se
encuentra contenido relevante, `abstention_reason`. Cada resultado muestra `RAG-EV-*`, documento,
fragmento, hash, versión, procedencia, vigencia y score. Los documentos no son hechos del caso. El
renderer del Investigator acepta una referencia únicamente si provino de la herramienta consultada,
su hash coincide y su fuente está autorizada.

## Reproducción offline

1. Preparar un PostgreSQL temporal con pgvector y aplicar la migración dos veces.
2. Ejecutar `scripts/index_fraud_memory.py` y `scripts/evaluate_fraud_memory.py` con el mismo URL aislado.
3. Ejecutar `scripts/validate_fraud_memory_integration.py` con
   `FRAUDGUARD_RAG_ALLOW_ISOLATED_VALIDATION=yes`; valida PostgreSQL, MCP stdio, endpoint, planner
   simulado y trazas locales cuando hay un MLflow de prueba configurado.
4. Ejecutar `PYTHONPATH=src:. python -m pytest -q tests/test_fraud_memory.py tests/test_fraud_memory_api.py tests/test_mcp_investigator.py`.

`evaluacion/rag_queries.json` contiene consultas sintéticas y documentos relevantes definidos antes
de evaluar. El benchmark incluye métricas agregadas y por consulta para lexical, semantic y hybrid.
No representa rendimiento de producción.

## Límites y operación

- El corpus no indexa políticas externas ni informes arbitrarios.
- `valid_from`/`valid_to` quedan nulos para políticas y reglas actuales, que son atemporales en el MVP;
  documentos futuros con fechas explícitas no se muestran antes de su vigencia.
- Los documentos se validan para rechazar patrones de prompt injection, correos, PAN y tokens.
- Sin PostgreSQL, pgvector, modelo cacheado o documentos elegibles, la recuperación queda unavailable/
  abstained y no interrumpe los cuatro agentes del pipeline.
- Con la estrategia lexical predeterminada, la API no carga el modelo en cada proceso; el modelo se
  utiliza durante indexación y evaluación. La estrategia hybrid requiere el modelo en caché local.
- La herramienta puede pasar fragmentos recuperados al Investigator como datos no confiables. No se
  trata de una defensa absoluta ante prompt injection ni de una verificación externa de afirmaciones.
- El LLM no es requerido para indexar ni recuperar documentos.
