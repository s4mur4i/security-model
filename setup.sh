#!/bin/bash
# Thin convenience wrapper. The real work lives in scripts/phase0_env.sh,
# orchestrated by the Makefile. This script exists so that:
#   source setup.sh   → runs Phase 0 AND activates the venv in your shell
#   bash setup.sh      → runs Phase 0, prints activation instructions
# For later phases use the Makefile directly: `make phase1`, `make all`, `make help`.

# Detect sourced vs executed (venv activation only works when sourced).
(return 0 2>/dev/null) && SOURCED=1 || SOURCED=0

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
cd "$ROOT"

# Phase 0 via Make (idempotent; re-run safe).
make phase0

VENV_DIR="$ROOT/.venv"
if [ "$SOURCED" = "1" ] && [ -f "$VENV_DIR/bin/activate" ]; then
    # shellcheck disable=SC1091
    source "$VENV_DIR/bin/activate"
    echo "Venv activated. Python: $(which python)"
    # Load secrets (direnv does this too; this covers non-direnv shells).
    if [ -f "$ROOT/.env.local" ]; then
        set -a; # shellcheck disable=SC1091
        source "$ROOT/.env.local"; set +a
        echo "Loaded .env.local secrets."
    fi
else
    echo ""
    echo "To activate venv:"
    echo "  source .venv/bin/activate     ← this session only"
    echo "  source setup.sh               ← re-run Phase 0 + auto-activate"
    echo "  direnv allow                  ← auto on cd (after: brew install direnv)"
fi
if [ "$(uname -s)" = "Darwin" ]; then
    echo "macOS run-only workflow:  make doctor  |  make serve-gguf  |  make chat  |  make pipeline"
else
    echo "Next phases:  make help"
fi
