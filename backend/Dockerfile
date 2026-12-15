# syntax=docker/dockerfile:1.7
# =============================================================================
# PhishShield AI - backend API + ML inference image (PRODUCTION).
#
# The build context MUST be the repository root so the image can include the
# deterministic ML trainer and produce a self-contained model artifact:
#
#     docker build -f backend/Dockerfile -t phishshield-backend .
#
# Multi-stage build:
#   * builder  - installs build tooling, resolves dependencies into a venv and
#                trains the URL classifier from committed source (SEED=42).
#   * runtime  - ships only runtime dependencies plus the trained artifact, runs
#                as an unprivileged user with no build toolchain present.
#
# The model artifact is baked into the read-only image layer, so it is
# immutable at runtime. Rebuild the image to refresh it (controlled mechanism).
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1: builder
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

# Isolated virtualenv copied verbatim into the runtime stage.
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY backend/requirements.txt /build/backend/requirements.txt
RUN pip install --upgrade pip && pip install -r /build/backend/requirements.txt

# Application source and the deterministic ML trainer.
COPY backend/ /build/backend/
COPY ml/ /build/ml/

# Train the URL classifier from committed source so ML inference genuinely
# works in the deployed image (no fabricated output, no untracked binary).
RUN python /build/ml/train_url_model.py

# ---------------------------------------------------------------------------
# Stage 2: runtime
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH=/app \
    ML_ENABLED=1 \
    ML_MODEL_PATH=/app/ml/artifacts/url_model.joblib \
    UPLOAD_DIR=/data/uploads \
    QUARANTINE_DIR=/data/quarantine \
    EVIDENCE_DIR=/data/evidence

# Runtime system dependencies only. curl powers the container healthcheck.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Unprivileged runtime user (never runs as root).
RUN groupadd -g 10001 appuser \
    && useradd -m -u 10001 -g appuser -s /usr/sbin/nologin appuser

COPY --from=builder /opt/venv /opt/venv
COPY backend/ /app/
COPY --from=builder /build/ml/artifacts/ /app/ml/artifacts/

# Pre-create persistent storage owned by the app user. On first mount of a
# named volume Docker initialises it with this ownership, so the container
# never needs root to prepare /data.
RUN mkdir -p /data/uploads /data/quarantine /data/evidence \
    && chown -R appuser:appuser /app /data \
    && sed -i 's/\r$//' /app/entrypoint.sh \
    && chmod +x /app/entrypoint.sh

USER appuser
WORKDIR /app
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD curl -fsS http://localhost:8000/api/v1/health || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
