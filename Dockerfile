FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    DCN_ENABLE_DOCS=0

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY certs.py common.py pqc_crypto.py server.py web_app.py ./
COPY web_static ./web_static

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/certs /app/shared_folder /app/reports \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 5000 5001 5002 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)" || exit 1

# Hardened production server (no server-header banner disclosure)
CMD ["sh", "-c", "uvicorn web_app:app --host 0.0.0.0 --port ${PORT} --no-server-header --limit-concurrency 256"]
