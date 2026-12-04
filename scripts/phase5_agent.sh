#!/bin/bash
# Phase 5 — Agent + Tool Use
# The agent runtime is agent/dispatch.py (tool-dispatch layer) + agent/loop.py
# (model driver). This script sanity-checks the pieces and prints how to run a
# live engagement. It does NOT launch a scan on its own — the operator supplies
# an authorized in-scope target.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv
phase_banner "Phase 5 — Agent + Tool Use"

CHROMA="$REPO_ROOT/data/processed/rag/chroma"
FTS="$REPO_ROOT/data/processed/rag/fts.sqlite"
if [ ! -d "$CHROMA" ] && [ ! -f "$FTS" ]; then
    err "RAG store missing ($CHROMA and $FTS). Run 'make phase4' on build box or copy a RAG snapshot."
    exit 1
fi
if [ -d "$CHROMA" ] && [ -f "$FTS" ]; then
    log "Hybrid RAG store present (fts.sqlite + chroma/)."
elif [ -f "$FTS" ]; then
    log "FTS5-only RAG store present ($FTS)."
fi

info "Checking dispatch layer imports + a read-only tool (cve_lookup)..."
"$PY" -I "$REPO_ROOT/agent/dispatch.py" cve_lookup '{"query":"log4shell jndi"}' \
    | head -2 || { err "dispatch smoke failed"; exit 1; }

if is_mac || [ "${AGENT_BACKEND:-}" = "openai_compat" ] || [ "${AGENT_BACKEND:-}" = "ollama" ]; then
    GGUF="$(find "$REPO_ROOT/training/checkpoints" -maxdepth 3 -name 'model-*.gguf' 2>/dev/null | head -1)"
    if [ -n "$GGUF" ]; then
        log "GGUF model present ($GGUF) — serve with 'make serve-gguf'."
    elif command -v ollama &>/dev/null; then
        log "Ollama available — or copy a pre-built model-*.gguf and run 'make serve-gguf'."
    else
        warn "No local GGUF found yet — copy model-*.gguf from your CUDA box and run 'make serve-gguf'."
    fi
else
    # Report the adapter the agent will ACTUALLY load: CURRENT (promoted by Phase 8)
    CKPT="$REPO_ROOT/training/checkpoints"
    ADAPTER_NAME="$(tr -d '[:space:]' < "$CKPT/CURRENT" 2>/dev/null || true)"
    [ -n "$ADAPTER_NAME" ] || ADAPTER_NAME="pentest-lora-v10"
    ADAPTER="$CKPT/$ADAPTER_NAME"
    if [ -f "$ADAPTER/adapters.safetensors" ] || [ -f "$ADAPTER/adapter_config.json" ]; then
        log "LoRA adapter present ($ADAPTER_NAME)."
    else
        warn "No LoRA adapter '$ADAPTER_NAME' yet — run 'make phase3' + train_lora.py, or use --base."
    fi
fi

cat <<EOF

  Run a live engagement (SAFE mode — recon/scan/enum/analysis, no exploitation):
    $PY -I agent/loop.py --target <IP> --url http://<IP>:<PORT> --max-steps 12

  Enable exploitation (authorized scope only):
    $PY -I agent/loop.py --target <IP> --url http://<IP>:<PORT> --active

  Base model instead of the fine-tuned adapter:
    $PY -I agent/loop.py --target <IP> --base

  Test one tool by hand (no model):
    $PY -I agent/dispatch.py run_tool '{"tool":"httpx","target":"http://<IP>"}' --target <IP>

  Findings are appended to feedback/findings.jsonl.
EOF

phase_banner "Phase 5 ready (agent runtime wired)"
