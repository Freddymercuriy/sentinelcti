# syntax=docker/dockerfile:1
#
# SentinelCTI backend image: api (default CMD), worker, beat and migrate all run from this image.
#
#   api      uvicorn app.main:create_app --factory ... (default CMD)
#   worker   celery -A app.workers.celery_app worker -Q default,feeds,alerts,notify,reports,maintenance
#   beat     celery -A app.workers.celery_app beat -s /tmp/celerybeat-schedule --pidfile /tmp/celerybeat.pid
#   migrate  sh -c "alembic upgrade head && python -m app.cli seed"
#
# A second target, `media-worker` (Module 8 stage 5, image analysis), adds Tesseract OCR and the seven language
# packs to the same runtime and consumes only the `media` queue:
#
#   docker build --target media-worker -t sentinelcti/media-worker backend
#
# The default target (the last stage, `runtime`) is unchanged: no OCR packages in the api/worker image.
#
# Runtime contract: non-root uid/gid 10001, read-only root filesystem with a writable /tmp (tmpfs/emptyDir),
# report storage on a volume at /data/reports (media-worker: the quarantine volume at /data/media). Base images
# are pinned by digest (python:3.12-slim is Debian 13 "trixie"); bump them deliberately.

ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.12

FROM ${UV_IMAGE} AS uv

# ---------------------------------------------------------------------------------------------- build stage
FROM ${PYTHON_IMAGE} AS builder
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3.12 \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_NO_CACHE=1
WORKDIR /app
# Dependencies first (layer cache): only the lockfile decides what is installed.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app
# Byte-compile the application so a read-only root filesystem never needs to write __pycache__.
RUN python -m compileall -q --invalidation-mode unchecked-hash app migrations

# ---------------------------------------------------------------------------- runtime base (shared by both targets)
FROM ${PYTHON_IMAGE} AS runtime-base
# No compilers or package managers in the final image: drop pip (the venv has none) and create the
# unprivileged runtime user plus the report volume mount point it owns.
# Debian security updates are applied on top of the pinned base so fixable CVEs do not wait for a base rebuild.
RUN set -eux; \
    apt-get update; \
    apt-get -y upgrade --no-install-recommends; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*; \
    python -m pip uninstall --yes --quiet pip setuptools wheel 2>/dev/null || true; \
    rm -rf /usr/local/bin/pip* /root/.cache; \
    groupadd --system --gid 10001 sentinel; \
    useradd --system --uid 10001 --gid 10001 --home-dir /nonexistent --no-create-home \
            --shell /usr/sbin/nologin sentinel; \
    mkdir -p /data/reports; \
    chown 10001:10001 /data/reports; \
    chmod 0750 /data/reports
COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /app /app
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    TMPDIR=/tmp \
    FORWARDED_ALLOW_IPS=127.0.0.1
WORKDIR /app
USER 10001:10001

# ------------------------------------------------------------------- media worker (Module 8 stage 5, opt-in)
# Tesseract 5.5 from Debian trixie with exactly the languages of image analysis (rus, eng, uzb, uzb_cyrl, kaz,
# kir, tgk; Debian has no Turkmen data). The build fails if the version or a language is missing. Untrusted
# images are decoded only here, in a child process under rlimits (app/regional/media/sandbox.py).
FROM runtime-base AS media-worker
LABEL org.opencontainers.image.title="sentinelcti-media-worker" \
      org.opencontainers.image.description="SentinelCTI image analysis worker (sandboxed Pillow decoding, Tesseract OCR)"
USER root
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        tesseract-ocr tesseract-ocr-eng tesseract-ocr-rus tesseract-ocr-uzb tesseract-ocr-uzb-cyrl \
        tesseract-ocr-kaz tesseract-ocr-kir tesseract-ocr-tgk; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*; \
    tesseract --version 2>&1 | head -n 1 | grep -q '^tesseract 5\.5\.'; \
    langs="$(tesseract --list-langs 2>&1)"; \
    for lang in eng rus uzb uzb_cyrl kaz kir tgk; do printf '%s\n' "$langs" | grep -qx "$lang"; done; \
    mkdir -p /data/media; \
    chown 10001:10001 /data/media; \
    chmod 0700 /data/media
ENV SENTINEL_REGIONAL_MEDIA_DIR=/data/media \
    OMP_THREAD_LIMIT=1
USER 10001:10001
CMD ["celery", "-A", "app.workers.celery_app", "worker", "-Q", "media", "--hostname=media@%h", \
     "--concurrency=1", "--loglevel=INFO"]

# -------------------------------------------------------------------------------------------- runtime stage
# The default target: api, worker, beat and migrate.
FROM runtime-base AS runtime
LABEL org.opencontainers.image.title="sentinelcti-backend" \
      org.opencontainers.image.description="SentinelCTI API, Celery worker/beat and migrations"
EXPOSE 8000
# FORWARDED_ALLOW_IPS (read by uvicorn) must be narrowed to the edge proxy / ingress addresses per environment.
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--no-server-header", "--timeout-graceful-shutdown", "20"]
