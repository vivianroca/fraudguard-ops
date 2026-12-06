# Imagen de la API y del arranque inicial (registro del modelo). Sin datos ni credenciales:
# los datos se montan en /datos y la clave de OpenRouter llega por .env.
FROM python:3.12.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/src

RUN useradd --create-home --uid 1000 app \
    && mkdir -p /cache_modelo \
    && chown app /cache_modelo

WORKDIR /app
COPY docker/api/requirements.txt /tmp/requirements.txt
RUN pip install --extra-index-url https://download.pytorch.org/whl/cpu "torch==2.14.1+cpu" \
    && sed '/^torch==/d' /tmp/requirements.txt > /tmp/requirements-without-torch.txt \
    && pip install -r /tmp/requirements-without-torch.txt

COPY src/ /app/src/
COPY config/ /app/config/
COPY demo/ /app/demo/
COPY scripts/ /app/scripts/
COPY evaluacion/ /app/evaluacion/
COPY tests/ /app/tests/
COPY pyproject.toml /app/

USER app
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=4)"
CMD ["uvicorn", "fraudguard.api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
