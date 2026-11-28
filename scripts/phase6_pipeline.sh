#!/bin/bash
# Phase 6 — Recon → Vuln → Verify Pipeline
# The pipeline is the agent loop (agent/loop.py): recon → scan → enum →
# analysis (RAG) → exploit → report, then Phase 7 verification classifies each
# finding and writes a structured report. This script checks the pieces and
# prints how to run an engagement; it does not scan on its own.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv
phase_banner "Phase 6 — Recon → Vuln → Verify Pipeline"

"$PY" -I -c "import sys; sys.path.insert(0,'$REPO_ROOT/agent'); import loop, verify, candidates, proof_shapes, report, pipeline; print('pipeline modules OK')" \
    || { err "pipeline import failed"; exit 1; }

cat <<EOF

  Run an engagement (safe recon by default; --active to exploit in scope):
    $PY -I agent/loop.py --target <IP> --url http://<IP>:<PORT> [--active]

  The loop ends with a verification pass (Phase 7): each finding is labelled
  confirmed / needs_review / false_positive from its evidence, a report is
  written to feedback/reports/<target>_<ts>.{json,md}, and findings are routed
  to feedback/{confirmed,needs_review,false_positives}/ for Phase 8.

  Verify an existing findings file offline:
    $PY -I agent/verify.py feedback/findings.jsonl <target>
EOF
phase_banner "Phase 6 ready (pipeline + verification wired)"
