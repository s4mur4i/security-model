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
CURRENT=$(cat "$CKPT/CURRENT" 2>/dev/null || echo "pentest-lora-v4")
MODEL="mlx-community/Hermes-3-Llama-3.1-8B-4bit"
MIN_NEW="${MIN_NEW:-1}"

info "Building retraining dataset from approved outcomes..."
"$PY" -I "$REPO_ROOT/training/scripts/build_feedback_dataset.py" --min-new "$MIN_NEW"
rc=$?
if [ "$rc" = "2" ]; then warn "No approved findings — approve some first (approve_findings.py). Stopping."; exit 0; fi
if [ "$rc" = "3" ]; then warn "Too few approved trajectories (MIN_NEW=$MIN_NEW). Stopping."; exit 0; fi
[ "$rc" = "0" ] || { err "dataset build failed"; exit 1; }

# next version number
n=0; for d in "$CKPT"/pentest-lora-v*; do v=${d##*-v}; [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -gt "$n" ] && n=$v; done
NEW="pentest-lora-v$((n + 1))"
info "Retraining -> $NEW (on feedback dataset)..."
"$PY" -m mlx_lm.lora --model "$MODEL" --train \
    --data "$REPO_ROOT/data/processed/mlx_feedback" \
    --iters 400 --batch-size 1 --num-layers 8 --max-seq-length 2560 \
    --adapter-path "$CKPT/$NEW" || { err "retrain failed"; exit 1; }

info "Eval gate: $CURRENT (current) vs $NEW (candidate)..."
"$PY" -I "$REPO_ROOT/eval/run_eval.py" planning --adapters "$CURRENT,$NEW" --n 8 || warn "eval had issues"

PROMOTE=$("$PY" -I - "$REPO_ROOT/eval/results/metrics.json" "$CURRENT" "$NEW" <<'PYEOF'
import json, sys
metrics, cur, new = sys.argv[1], sys.argv[2], sys.argv[3]
p = json.load(open(metrics)).get("planning", {})
c, n = p.get(cur, {}), p.get(new, {})
ok = (n.get("valid_tool_call", 0) >= c.get("valid_tool_call", 0) and
      n.get("recon_first", 0) >= c.get("recon_first", 0))
print("promote" if ok else "keep")
PYEOF
)
if [ "$PROMOTE" = "promote" ]; then
    echo "$NEW" > "$CKPT/CURRENT"
    log "PROMOTED $NEW -> CURRENT (did not regress on the eval gate)."
else
    warn "Candidate $NEW regressed on the eval gate — NOT promoted. '$CURRENT' stays current."
fi
phase_banner "Phase 8 complete"
