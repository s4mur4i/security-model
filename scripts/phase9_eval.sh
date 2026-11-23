#!/bin/bash
# Phase 9 — Evaluation
# Runs the evaluation harness (eval/run_eval.py) and merges results into
# eval/results/metrics.json with per-version history tracking.
# Set EVAL_MODE=retrieval (default, fast/deterministic) | planning | all.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv
phase_banner "Phase 9 — Evaluation"

EVAL_MODE="${EVAL_MODE:-retrieval}"
CHROMA="$REPO_ROOT/data/processed/rag/chroma"
FTS="$REPO_ROOT/data/processed/rag/fts.sqlite"

if [ "$EVAL_MODE" != "planning" ] && [ ! -d "$CHROMA" ] && [ ! -f "$FTS" ]; then
    warn "RAG index missing ($CHROMA / $FTS) — run 'make phase4' first to run retrieval eval."
    exit 0
fi

info "Running evaluation track: EVAL_MODE=$EVAL_MODE"
"$PY" -I "$REPO_ROOT/eval/run_eval.py" "$EVAL_MODE" || { err "eval failed"; exit 1; }
log "Metrics updated -> eval/results/metrics.json"
phase_banner "Phase 9 complete"
