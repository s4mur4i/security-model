#!/bin/bash
# Phase 7 — Verification
# Classifies each finding as confirmed / needs_review / false_positive from its
# evidence (agent/verify.py), cutting false positives and producing the labelled
# signal Phase 8 trains on. Runs automatically at the end of each agent loop;
# this script runs it standalone over a findings jsonl.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv
phase_banner "Phase 7 — Verification"

FINDINGS="${1:-$REPO_ROOT/feedback/findings.jsonl}"
TARGET="${2:-unknown}"
if [ ! -s "$FINDINGS" ]; then
    warn "No findings at $FINDINGS — run an engagement first (make phase6 / agent/loop.py)."
    info "Usage: bash scripts/phase7_verify.sh <findings.jsonl> <target>"
    exit 0
fi
"$PY" -I "$REPO_ROOT/agent/verify.py" "$FINDINGS" "$TARGET"
phase_banner "Phase 7 complete (findings classified + report written)"
