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
if [ ! -d "$CHROMA" ]; then
    err "RAG store missing ($CHROMA). Run 'make phase4' first."
    exit 1
fi

info "Checking dispatch layer imports + a read-only tool (cve_lookup)..."
"$PY" -I "$REPO_ROOT/agent/dispatch.py" cve_lookup '{"query":"log4shell jndi"}' \
    | head -2 || { err "dispatch smoke failed"; exit 1; }

# Report the adapter the agent will ACTUALLY load: CURRENT (promoted by Phase 8)
# if present and non-empty, else the pentest-lora-v4 default — same resolution as loop.py.
CKPT="$REPO_ROOT/training/checkpoints"
ADAPTER_NAME="$(tr -d '[:space:]' < "$CKPT/CURRENT" 2>/dev/null || true)"
[ -n "$ADAPTER_NAME" ] || ADAPTER_NAME="pentest-lora-v4"
ADAPTER="$CKPT/$ADAPTER_NAME"
if [ -f "$ADAPTER/adapters.safetensors" ] || [ -f "$ADAPTER/adapter_config.json" ]; then
    log "LoRA adapter present ($ADAPTER_NAME)."
else
    warn "No LoRA adapter '$ADAPTER_NAME' yet — run 'make phase3' + train_lora.py, or use --base."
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
