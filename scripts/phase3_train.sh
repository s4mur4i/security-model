#!/bin/bash
# Phase 3 — Fine-Tuning data + training
# Generates agent pentest trajectories (the fine-tune dataset) from Vulhub labs
# joined with the enriched CVE store, then prints the MLX training command.
# Trajectory generation is idempotent (FORCE=1 to rebuild).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv
phase_banner "Phase 3 — Fine-Tuning"

TRAJ_DIR="$REPO_ROOT/data/processed/trajectories"
SYNTH="$TRAJ_DIR/synthetic.jsonl"
ENRICHED="$REPO_ROOT/data/processed/cve"

if [ ! -d "$ENRICHED" ]; then
    err "Enriched CVE store missing ($ENRICHED). Run 'make phase1.5' first."
    exit 1
fi

info "Generating synthetic agent trajectories from Vulhub labs..."
"$PY" -I "$REPO_ROOT/training/scripts/gen_trajectories.py" "$REPO_ROOT" "$SYNTH"

if [ -f "$SYNTH" ]; then
    n=$(wc -l < "$SYNTH" | tr -d ' ')
    log "Trajectory dataset: $n episodes → $SYNTH"
fi

cat <<EOF

  Optional — GOLD trajectories from live labs (needs Docker + nmap/nuclei):
    $PY -I training/scripts/gen_trajectories_vulhub.py $REPO_ROOT \\
        $TRAJ_DIR/live.jsonl --run --limit 20

  Next — fine-tune Hermes-3 on the trajectories with MLX (Apple Silicon):
    mlx_lm.lora --model NousResearch/Hermes-3-Llama-3.1-8B \\
        --train --data $TRAJ_DIR --iters 600 \\
        --adapter-path training/checkpoints/pentest-lora
  (Convert trajectories to MLX chat format first; see README Phase 3.)
EOF

phase_banner "Phase 3 complete (trajectory data built)"
