# Stage 1: Build pinned React + TypeScript frontend
FROM node:20.18.1-alpine AS frontend-builder

WORKDIR /build/frontend
COPY src/frontend/package.json src/frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY src/frontend/ ./
RUN npm run build

# Stage 2: Pinned Python runtime serving FastAPI + compiled SPA
FROM python:3.12.8-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src/backend \
    YUBI_DATABASE_URL=sqlite:////app/storage/yubi_safety.db \
    YUBI_FRONTEND_DIST_DIR=/app/src/frontend/dist

WORKDIR /app

COPY src/backend/requirements.txt /app/src/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/src/backend/requirements.txt

COPY data/ /app/data/
COPY src/backend/ /app/src/backend/
COPY tests/ /app/tests/
COPY --from=frontend-builder /build/frontend/dist /app/src/frontend/dist

RUN useradd --create-home --uid 10001 yubi \
    && mkdir -p /app/storage \
    && chown -R yubi:yubi /app

USER yubi

VOLUME ["/app/storage"]
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)" || exit 1

# Single backend worker aligned with SQLite WAL + in-process WriteCoordinator
CMD ["uvicorn", "yubi_safety.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
