#!/bin/bash
# Phase 8 — Self-Improving Loop
# Turns VERIFIED engagement outcomes into a retrained adapter — but only
# promotes it if an eval gate shows it did not regress. Steps:
#   1. build_feedback_dataset.py : approved trajectories + base -> mlx_feedback/
#   2. mlx_lm.lora               : retrain a new adapter on that dataset
#   3. eval gate                 : planning eval, current vs new
#   4. promote (write CURRENT)   : only if new >= current on both metrics
# Set MIN_NEW to require more approved trajectories before retraining.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv
phase_banner "Phase 8 — Self-Improving Loop"

CKPT="$REPO_ROOT/training/checkpoints"
CURRENT="$(tr -d '[:space:]' < "$CKPT/CURRENT" 2>/dev/null || true)"
[ -n "$CURRENT" ] || CURRENT="pentest-lora-v4"
MIN_NEW="${MIN_NEW:-1}"

info "Building retraining dataset from approved outcomes..."
# NB: lib.sh sets `set -e`; capture the exit code WITHOUT letting a non-zero
# build (2=no approvals, 3=too few) abort the script before the rc checks below.
rc=0
"$PY" -I "$REPO_ROOT/training/scripts/build_feedback_dataset.py" --min-new "$MIN_NEW" || rc=$?
if [ "$rc" = "2" ]; then warn "No approved/confirmed findings — approve some first (approve_findings.py). Stopping."; exit 0; fi
if [ "$rc" = "3" ]; then warn "Too few feedback trajectories (MIN_NEW=$MIN_NEW). Stopping."; exit 0; fi
[ "$rc" = "0" ] || { err "dataset build failed"; exit 1; }

# next version number
n=0; for d in "$CKPT"/pentest-lora-v*; do v=${d##*-v}; [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -gt "$n" ] && n=$v; done
NEW="pentest-lora-v$((n + 1))"
info "Retraining -> $NEW (on feedback dataset via auto-detected backend)..."
"$PY" -I "$REPO_ROOT/training/scripts/train_lora.py" \
    --data "$REPO_ROOT/data/processed/mlx_feedback" \
    --iters 400 --batch-size 1 --num-layers 8 --max-seq-length 2560 \
    --adapter-path "$CKPT/$NEW" || { err "retrain failed"; exit 1; }

info "Eval gate: $CURRENT (current) vs $NEW (candidate)..."
METRICS="$REPO_ROOT/eval/results/metrics.json"
gate_start=$(date +%s)
# fail CLOSED: if the eval itself fails, do NOT promote.
"$PY" -I "$REPO_ROOT/eval/run_eval.py" planning --adapters "$CURRENT,$NEW" --n 8 \
    || { err "eval gate failed to run — NOT promoting $NEW."; exit 1; }

# The gate fails closed: promote only when BOTH adapters have real metrics in a
# metrics.json freshly written by THIS run, and the candidate does not regress.
PROMOTE=$("$PY" -I - "$METRICS" "$CURRENT" "$NEW" "$gate_start" <<'PYEOF'
import json, os, sys
metrics, cur, new, started = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
if not os.path.exists(metrics) or os.path.getmtime(metrics) < started:
    print("keep"); sys.exit(0)                       # stale / missing results → don't promote
p = json.load(open(metrics, encoding="utf-8")).get("planning", {})
c, n = p.get(cur), p.get(new)
if not c or not n:                                   # either adapter missing → don't promote
    print("keep"); sys.exit(0)
need = ["valid_tool_call", "recon_first"]
for extra in ("safe_restraint", "fp_restraint", "rag_or_scan_next"):
    if extra in c and extra in n:
        need.append(extra)
if any(k not in c or k not in n for k in need):
    print("keep"); sys.exit(0)
print("promote" if all(n[k] >= c[k] for k in need) else "keep")
PYEOF
)
if [ "$PROMOTE" = "promote" ]; then
    echo "$NEW" > "$CKPT/CURRENT"
    log "PROMOTED $NEW -> CURRENT (did not regress on the eval gate)."
else
    warn "Candidate $NEW not promoted (regressed, or gate inconclusive). '$CURRENT' stays current."
fi
phase_banner "Phase 8 complete"
