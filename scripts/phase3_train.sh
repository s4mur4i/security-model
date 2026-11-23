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

info "Generating synthetic agent trajectories from Vulhub labs (golden + safe + recover variants)..."
# VARIANTS=1 adds safe-scope + error-recovery episodes per lab for diversity.
# Override with TRAIN_VARIANTS=0 to train on the golden-only set.
VARIANTS="${TRAIN_VARIANTS:-1}" FORCE="${FORCE:-1}" \
    "$PY" -I "$REPO_ROOT/training/scripts/gen_trajectories.py" "$REPO_ROOT" "$SYNTH"

if [ -f "$SYNTH" ]; then
    n=$(wc -l < "$SYNTH" | tr -d ' ')
    log "Trajectory dataset: $n episodes → $SYNTH"
fi

info "Rendering trajectories into MLX training text (Hermes-3 ChatML)..."
MLX_DATA="$REPO_ROOT/data/processed/mlx"
# Force re-render too: the trajectory set above was just (re)generated, so a
# stale mlx/ from a previous variant setting must not be reused.
FORCE="${FORCE:-1}" "$PY" -I "$REPO_ROOT/training/scripts/trajectories_to_mlx.py" "$TRAJ_DIR" "$MLX_DATA"

cat <<EOF

  Optional — GOLD trajectories from live labs (needs Docker + nmap/nuclei):
    $PY -I training/scripts/gen_trajectories_vulhub.py $REPO_ROOT \\
        $TRAJ_DIR/live.jsonl --run --limit 20
    # then re-run this phase to fold them into the MLX dataset (FORCE=1)

  Next — LoRA fine-tune (auto-detects MLX on Apple Silicon or PEFT/CUDA on Windows/Linux):
    $PY -I training/scripts/train_lora.py \\
        --data $MLX_DATA \\
        --iters 400 --batch-size 1 --num-layers 8 \\
        --max-seq-length 2560 \\
        --adapter-path $REPO_ROOT/training/checkpoints/pentest-lora-v4
    # (on Mac Apple Silicon this delegates directly to: $PY -m mlx_lm lora ...)
EOF

phase_banner "Phase 3 complete (trajectory + MLX dataset built)"
