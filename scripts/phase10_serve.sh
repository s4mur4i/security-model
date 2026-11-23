#!/bin/bash
# Phase 10 — Serving (FastAPI agent/RAG/feedback API + Open WebUI config)
# Verifies FastAPI imports + security bind gate, then starts uvicorn unless
# SERVE_CHECK_ONLY=1 (useful in CI / `make all`).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv
phase_banner "Phase 10 — Serving"

SERVE_HOST="${SERVE_HOST:-127.0.0.1}"
SERVE_PORT="${SERVE_PORT:-8000}"

"$PY" -I -c "import sys; sys.path.insert(0,'$REPO_ROOT'); from serve.api.main import app, check_bind_security; check_bind_security('$SERVE_HOST'); print('API app OK:', app.title)" \
    || { err "FastAPI app check or bind-security check failed"; exit 1; }

if [ "${SERVE_CHECK_ONLY:-0}" = "1" ]; then
    log "SERVE_CHECK_ONLY=1 — serving API validated."
    phase_banner "Phase 10 ready"
    exit 0
fi

info "Starting FastAPI server on http://$SERVE_HOST:$SERVE_PORT (Ctrl+C to stop)..."
info "Open WebUI compose: docker compose -f serve/ui/docker-compose.openwebui.yml up -d"
exec "$PY" -m uvicorn serve.api.main:app --host "$SERVE_HOST" --port "$SERVE_PORT"
