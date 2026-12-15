#!/bin/sh
# =============================================================================
# PhishShield AI container entrypoint.
#
# The image runs as the unprivileged "appuser" (see backend/Dockerfile). This
# script makes sure the persistent storage directories exist, enforces a
# fail-fast safety check when running in production, and then execs the
# requested command (uvicorn by default).
#
# Optional: set RUN_WORKER=1 to also start the background jobs worker in the
# same container. Compose runs the worker as a separate service, so this is
# only needed for single-container hosts such as Fly.io.
# =============================================================================
set -e

for d in "${UPLOAD_DIR:-/data/uploads}" "${QUARANTINE_DIR:-/data/quarantine}" "${EVIDENCE_DIR:-/data/evidence}"; do
    [ -n "$d" ] && mkdir -p "$d" 2>/dev/null || true
done

# Refuse to serve a production stack that is obviously misconfigured.
case "$(printf '%s' "${ENVIRONMENT:-development}" | tr '[:upper:]' '[:lower:]')" in
    production | prod)
        if [ -f /app/scripts/check_production_env.py ]; then
            python /app/scripts/check_production_env.py || exit 1
        fi
        ;;
esac

if [ "${RUN_WORKER:-0}" = "1" ]; then
    python -m app.jobs.worker &
fi

exec "$@"
