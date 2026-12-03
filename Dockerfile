# syntax=docker/dockerfile:1

# --- Stage 1: Build Frontend UI ---
FROM node:22-alpine AS frontend-builder
WORKDIR /frontend
COPY Frontend/package.json Frontend/package-lock.json* ./
RUN npm ci
COPY Frontend/ ./
RUN npm run build

# --- Stage 2: Build Python Backend Virtual Environment ---
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS backend-builder
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app
COPY Backend/pyproject.toml Backend/uv.lock Backend/README.md ./
RUN uv sync --frozen --no-install-project --no-dev

COPY Backend/src ./src
COPY Backend/alembic ./alembic
COPY Backend/alembic.ini ./alembic.ini
RUN uv sync --frozen --no-dev

# --- Stage 3: Production Runtime ---
FROM python:3.12-slim-bookworm AS runtime

RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --create-home appuser \
    && mkdir -p /data/media /app/static \
    && chown -R appuser:appuser /data/media /app/static

WORKDIR /app

# Copy Python virtualenv, backend code, and Alembic migrations
COPY --from=backend-builder --chown=appuser:appuser /app/.venv /app/.venv
COPY --from=backend-builder --chown=appuser:appuser /app/src /app/src
COPY --from=backend-builder --chown=appuser:appuser /app/alembic /app/alembic
COPY --from=backend-builder --chown=appuser:appuser /app/alembic.ini /app/alembic.ini

# Copy compiled Web UI static assets into /app/static (served directly by FastAPI)
COPY --from=frontend-builder --chown=appuser:appuser /frontend/dist /app/static

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    LOCAL_STORAGE_PATH="/data/media" \
    STATIC_DIR="/app/static" \
    FORWARDED_ALLOW_IPS="127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

CMD ["sh", "-c", "exec uvicorn src.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips \"$FORWARDED_ALLOW_IPS\""]
