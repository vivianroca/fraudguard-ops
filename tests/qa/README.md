# Suite QA — iteración 1

Pruebas **aditivas**: no modifican `src/`, `config/rules.json`, los DAG ni las pruebas existentes.
Corren junto con el resto (`python -m pytest -q`) o solas:

```bash
docker compose run --rm --no-deps api python -m pytest -q tests/qa -rx
```

| Archivo | Qué cubre |
|---|---|
| `test_qa_kpis_demo.py` | Regresión de las cifras del Documento Final, Sección 5 (627 casos, recall 40/40, 15/15 en Posible Fraude, 261 FP cerrados, 81.5 % con historial, 366 escalados). Si cambian reglas o umbrales y se mueve una cifra, falla. |
| `test_qa_invariantes.py` | Reglas de la política caso por caso: regla dura nunca es FP, sin historial solo es FP con score ≤ `umbral_bajo`, R07 ⇔ sin historial, conteos del informe cuadran, el dictamen del reporte es el más grave. |
| `test_qa_gobernanza.py` | G01–G07 y H01–H02 de la Sección 4 como pruebas automáticas (antes solo en `soporte/scripts/medir.py`), incluido el límite exacto del 5 % de filas inválidas. |
| `test_qa_csv_bordes.py` | Archivo vacío, solo encabezado, separador `;`, latin-1, BOM de Excel, duplicados, monto negativo, IDs hex con forma numérica, HMAC determinista. |
| `test_qa_hallazgos.py` | Dos hallazgos marcados `xfail` (no rompen la suite): QA-01 encabezados en mayúsculas → HTTP 500; QA-02 proxy corporativo bloquea el LLM. |

Las corridas de la semana demo usan modo determinista (LLM apagado) en un subproceso, igual que
`tests/test_demo.py`. Las etiquetas de tipo se reconstruyen con la semilla de `scripts/generar_demo.py`
y nunca llegan a los agentes.

Nota de entorno: fuera de Docker hay que exportar `FRAUDGUARD_HASH_SALT` y los tokens de la API
(como en `.env`), y no tener `NO_PROXY` definido; si no, fallan pruebas existentes de
`tests/security/test_transport_budget.py` por el mismo motivo que QA-02.
