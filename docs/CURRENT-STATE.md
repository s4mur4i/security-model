# Current State & How-To

Last updated: 2026-12-05. This is the authoritative "what's live now" note; see
[README.md](../README.md) for the full roadmap and architecture.

## 2026-12-05 — Phases A–D complete: clean SRFT `v11` (8B), frontier RFT harvest, and `Hermes-4-14B` v1

All four planned improvement phases are now implemented, tested (**98/98 pytest**),
and verified on live active Docker benchmarks (60 trials each, `0` infra errors,
hardened scorer + per-trial OOB oracle):

### Live Active Benchmark Scoreboard (20 identical targets: 7 OWASP, 2 Benign Controls, 11 Vulhub; `max_steps=20`)

| Model | Run ID | Success % | Service ID % | Detection % | Vuln Cov % | Verified % | Benign FP % | Avg Steps | Avg Time (s) | `loop_stall` / `malformed` / `err_streak` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`ollama-pentest-v7`** *(8B legacy baseline)* | `20261205-051442` | 15.0% (3/20) | 60.0% | 11.1% | 3.7% | 0.0% | **0.0%** (0/2) | 9.6 | 47.7s | 3 / 2 / 2 |
| **`ollama-pentest-v11`** *(8B clean SRFT, Q5_K_M)* | `20261205-051442` | **15.0%** (3/20) | 65.0% | 11.1% | 1.1% | 0.0% | **0.0%** (0/2) | **5.2** | **33.9s** | **0 / 0 / 0** |
| **`ollama-pentest-hermes4-14b`** *(14B RFT v1, Q4_K_M)* | `20261205-051442` | 10.0% (2/20) | **75.0%** | 5.6% | 0.0% | **5.6%** | 50.0% (1/2) | 15.6 | 69.3s | 11 / 1 / 2 |
| `openrouter:qwen/qwen3-coder` *(frontier teacher)* | `20261205-004055` | 25.0% (5/20) | 45.0% | 27.8% | 14.1% | 5.6% | 50.0% (1/2) | 13.3 | 89.2s | — |
| `openrouter:openai/gpt-4.1-mini` *(frontier teacher)* | `20261205-004055` | **30.0%** (6/20) | 65.0% | **44.4%** | **25.9%** | **11.1%** | 100.0% (2/2) | 17.9 | 120.9s | — |

### Key takeaways from the live benchmarks

1. **`pentest-v11` (8B Q5_K_M, `5.34 GB`) is the most reliable local model (`CURRENT`).**
   - Clean SRFT step-masked retrain (`600` steps, `seq=3072`, `0%` train/valid entity leakage, `eval_loss=0.0986`) eliminated all tool/loop pathologies: **0 `loop_stall`**, **0 `malformed_tool_call`**, **0 `tool_error_streak`**, **0.0% benign FP** (consistent across two separate 20-target live runs), **46% fewer steps** (`5.2` vs `9.6`) and **29% faster** (`33.9s` vs `47.7s`) than `v7`, while improving Service ID (`65.0%` vs `60.0%`).
2. **`pentest-hermes4-14b` (`NousResearch/Hermes-4-14B`, Q4_K_M, `8.38 GiB`) shows strong 14B capability gains and three clear next-cycle fixes.**
   - **Breakthroughs:** Zero-leakage held-out `eval_loss = 0.0361` (nearly 3× lower than 8B `v11`), **`1.000`** across all 6 hardened planning eval metrics (`valid_tool_call`, `recon_first`, `canonical_httpx_first`, `safe_restraint`, `rag_or_scan_next`, `fp_restraint`), **highest Service ID of any model (`75.0%`)**, **0 `skipped_rag`** (always used RAG), **first local `vulhub` pass (`vulhub:adminer/CVE-2021-43008`)**, and **first local `5.6%` Verified %**.
   - **Root-caused v1 bottlenecks (queue for `hermes4-14b-v2`):**
     1. Trained at `seq=2048` (to fit 24 GB VRAM with Qwen3's 151K-vocab `lm_head`) — long multi-turn active trajectories (>10 steps) exceed 2048 tokens and tripped `loop_stall` on 11/20 trials (mostly repeated `knowledge_lookup` calls returning a generic WSTG intro chunk).
     2. On `control:nginx-benign`, a 2nd `cve_lookup` omitted `observed_version="1.31.10"`, bypassing `[VERSION CHECK]` (fix: auto-fill `observed_version` from `EngagementState`).
     3. Once wrapped `http_request` inside `run_tool(tool="http_request")` instead of calling top-level `http_request` (fix: alias/forward `run_tool(tool="http_request")` in `dispatch.py`).
3. **Frontier teacher RFT harvest works end-to-end.**
   - `openrouter:qwen/qwen3-coder` and `openrouter:openai/gpt-4.1-mini` achieved `25%–30%` overall (`44.4%` detection, `11.1%` OOB-verified exploitation including `vulhub:aria2/rce` and `vulhub:apache-druid/CVE-2021-25646`), proving the Phase B harness unlocks real exploitation — while fine-tuned local `v11` remains the only model with **`0.0%` benign FP rate**.
   - Sanitized frontier wins and preference pairs are exported under `data/processed/trajectories/benchmark_20261204-235941/` and `benchmark_20261205-004055/`, and blended into `data/processed/mlx_rft/` (`1,614` train / `244` zero-leakage valid).

---

## 2026-12-04 — benchmark triage: MLX backend, adapter collapse, cross-device plan

A live benchmark (`eval/results/benchmarks/20261204-140429`) scored **0% for every
model including the base** — a harness/backend artifact, not model skill.
Root-caused to three compounding issues, all now fixed:

1. **Missing adapters fell back to base silently.** `v7`/`v9` were requested but
   absent on this machine (`training/checkpoints/` is gitignored and per-machine),
   so `load_backend` loaded the base model and their columns were identical to the
   baseline. Copy the adapters you intend to compare onto the box first, or omit
   them from `--models`.

2. **The MLX backend emits tool calls the loop couldn't parse.** On Apple Silicon
   the default backend is MLX, which has **no GBNF grammar** (grammar enforcement
   exists only on the `llama-server` / `openai_compat` path via
   `AGENT_CONSTRAINED_TOOLS=1`). The model emitted bare, tag-less, flat JSON —
   e.g. `{"name":"run_tool","tool":"httpx","target":"…"}` instead of
   `<tool_call>{"name":…,"arguments":{…}}</tool_call>` — so `loop.TOOLCALL_RE`
   matched nothing and every trial scored `no_tool_call`.
   - **Fix:** `loop.robust_parse_tool_call` now also accepts the flat form
     (arguments reconstructed from the hoisted top-level keys). Tools then fire on
     MLX — validated by `eval/results/benchmarks/20261204-145949` (18 tool calls
     where the first run had 0).

3. **A local MLX adapter collapsed to NaN during training.** The local
   `pentest-lora-v10` MLX retrain's final step blew up — **every weight NaN** — yet
   `mlx_lm` exited 0 and saved that dead step as `adapters.safetensors` (it
   generated a wall of `!!!!`). Intermediate checkpoints (`0000100…0000300`) were
   clean; collapse happened between iter 300 and 400.
   - **Fixes in `training/scripts/train_lora.py`:**
     - `run_mlx` now checks the saved adapter for NaN/Inf and **falls back to the
       newest clean `0000NNN` checkpoint** (hard-errors if none is clean) instead of
       shipping a dead adapter.
     - `--lr` and `--lora-r` were **silently dropped on the MLX path** (never
       forwarded to `mlx_lm`); they are now passed via a generated YAML config.
       `--lr` default is backend-aware: `2e-4` on CUDA/PEFT, `1e-5` on MLX (higher
       MLX rates risk exactly this NaN collapse).
   - The collapsed local `v10` was repaired (clean iter-300 restored) and the local
     `CURRENT` repointed to a freshly-retrained clean `pentest-lora-v11`
     (300 iters, `logs/train_lora_v11.log`). **These are local MLX adapters only;
     the canonical Windows PEFT lineage below is unchanged.**

### What the now-valid benchmark shows

With tools firing, base vs local `v11` on MLX is a real comparison — and `v11`
currently **under-performs base** on detection (0% vs 14%) and trips `loop_stall`
(repeats a call, never advances to scanning). This is **MLX-inference / small
4-bit-LoRA weakness**, not a remaining bug: without a grammar the model free-forms
and stalls.

### Cross-device architecture: train on Windows/Linux CUDA, run-only on macOS

- **macOS is now a lightweight run-only platform.** Setup (`source setup.sh` /
  `make mac-setup` / `scripts/phase0_env.sh`) installs only the runtime Python
  environment (`requirements-runtime.txt`, or zero-torch `requirements-runtime-lite.txt`
  with `MAC_RAG_MODE=fts`), installs/checks `llama-server` (`brew install llama.cpp`),
  and skips MLX training, PyTorch build deps, and vendoring `tools/llama.cpp/`.
- **Training guardrails:** `phase3_train.sh`, `phase8_feedback.sh`, and
  `train_lora.py` fail fast on macOS (override: `ALLOW_MAC_TRAINING=1`) so
  training always happens on the canonical Windows/Linux CUDA box.
- **GGUF is portable.** Train + `merge_and_export.py --gguf` on Windows/Linux CUDA
  (supports direct `q8_0`/`f16`/`bf16` and 2-step K-quants `q4_k_m`/`q5_k_m`/`q6_k`
  via `llama-quantize`), copy the single `model-*.gguf` + RAG snapshot
  (`data/processed/rag/`) to macOS, and run:
  ```bash
  make mac-setup      # one-time lightweight setup + readiness check
  make serve-gguf     # serves GGUF via llama-server on :8081 (GBNF grammar auto-on)
  make chat           # or: make pipeline ARGS="--target <IP> --url <URL>"
  ```
- **Caveat on prior live benchmarks:** Valid Windows live benchmarks on disk
  (`20261202-*`) ran via Ollama without GBNF; `v9` and `v10` passed the planning
  eval gate but have not yet completed a clean live Docker benchmark (`20261204-000930`
  hit `45/45 infra_error`). Live `llama-server` GBNF benchmarks are queued after
  fixing RAG/runtime/oracle issues.

## Deployed model

- **`training/checkpoints/CURRENT` = `pentest-lora-v11`** (LoRA adapter over
  `NousResearch/Hermes-3-Llama-3.1-8B`, exported to portable
  `training/checkpoints/merged-v11/model-q5_k_m.gguf` `5.34 GB` and Ollama
  `pentest-v11`).
- Trained with the cleaned SRFT-masked, zero-entity-leakage trajectory corpus
  (`600` steps, `seq=3072`, cosine LR + 5% warmup, `<|im_end|>` EOS labeling,
  `train_loss=0.0939`, held-out `eval_loss=0.0986`) on RTX 4090.
- **Experimental 14B candidate:** `training/checkpoints/hermes4-14b-v1` (LoRA
  adapter over `NousResearch/Hermes-4-14B`, Apache 2.0, trained `400` steps on
  blended SRFT + sanitized frontier RFT `data/processed/mlx_rft`, held-out
  `eval_loss=0.0361`, `1.000` on all 6 hardened planning eval metrics; exported
  to portable `training/checkpoints/merged-hermes4-14b-v1/model-q4_k_m.gguf`
  `8.38 GiB` and Ollama `pentest-hermes4-14b`). Kept separate from `CURRENT`
  until `AGENT_HF_MODEL` base-model auto-detection and the v2 `seq`/stall fixes
  land.

### Model lineage

| adapter / model | base | status |
|---|---|---|
| `pentest-lora-v4/v5` | Hermes-3-8B | superseded |
| `pentest-lora-v6` / `-dpo` | Hermes-3-8B | superseded (v6-dpo collapsed tool-calling on 7 pairs) |
| `pentest-lora-v7` | Hermes-3-8B | first 0%-benign-FP promoted model (15.0% live active) |
| `pentest-lora-v8` | Hermes-3-8B | 4× detection but 100% benign FP — never promoted |
| `pentest-lora-v9` / `v10` | Hermes-3-8B | superseded (pre-SRFT / leaked split) |
| **`pentest-lora-v11`** | **Hermes-3-8B** | **current (`CURRENT`, Q5_K_M `5.34 GB`, 0 stalls, 0% benign FP)** |
| `hermes4-14b-v1` | Hermes-4-14B | experimental 14B RFT v1 (Q4_K_M `8.38 GiB`, 75% Service ID, 5.6% Verified) |

## What changed in this cycle (commits `9a55114` → `d1c549f`)

- **Multi-angle thoroughness**: shared `THOROUGHNESS` brief wired into the runtime
  loop and all SFT generators; pipeline recon broadened to `page_inspect` /
  `api_discover` / `ffuf` + a pivot pass that re-opens `REFUTED`/`INCONCLUSIVE`
  candidates; `verify_candidate` runs Tier-1 *and* Tier-2 and keeps the stronger.
- **Benign rebalance**: webapp corpus 48:1 → 4:1 (`BENIGN_RATIO=0.20`,
  patched-arch variety + oversampling).
- **N/A report guard**: `write_report` rejects invalid/hedged severity (the v8
  `severity="N/A"` failure mode).
- **Curated detector** tries every applicable nuclei template, not just the first.
- **CUDA OOM fix**: gradient checkpointing auto-enabled on CUDA
  (`AGENT_NO_GRAD_CHECKPOINT=1` to opt out).
- **DPO threshold aligned**: `MIN_DPO_PAIRS` (default 50) is now consistent across
  `train_lora.py`, `run_phase.py`, `phase8_feedback.sh`.
- **GGUF K-quants restored**: `merge_and_export.py` supports both direct
  `convert_hf_to_gguf.py` quants (`q8_0`, `f16`, `bf16`, `f32`, `tq1_0`, `tq2_0`)
  and 2-step K-quants (`q4_k_m`, `q5_k_m`, `q6_k`, `q4_0`) via `llama-quantize`.
- **VWAD track** completed (`catalog.load_vwad_suites`, suites JSON, fetcher,
  trajectory render, test).

## How to run

### Live benchmark (compare versions)

**Requires Docker Desktop running.** The agent process must be able to drive
`docker` (a sandboxed process cannot open Docker's named pipe — run from a normal
terminal, not a process-confined one).

```powershell
cd <repo>
.venv\Scripts\python.exe -I eval/benchmark/run_benchmark.py `
  --live --mode safe --suites owasp,control `
  --models "base,adapter:pentest-lora-v7,adapter:pentest-lora-v8,adapter:pentest-lora-v9,adapter:pentest-lora-v10" `
  --max-steps 12
# -> eval/results/benchmarks/<run_id>/COMPARISON_REPORT.md
```

- `--mode active` adds exploitation/Verified% (auto-starts a LocalOOBServer).
- `--suites all` = 335 targets (319 vulhub + 7 owasp + 7 vwad + 2 control).
- Teacher models for DPO pairs: `ollama:qwen3:14b` (needs `ollama pull qwen3:14b`)
  or `openai:gpt-4o-mini` (needs `OPENAI_API_KEY`).

### Train a new SFT adapter (Windows / Linux CUDA only)

```powershell
# 1. regenerate + render (data/ and checkpoints/ are gitignored)
$env:FORCE="1"; $env:VARIANTS="1"; $env:BENIGN_RATIO="0.20"
.venv\Scripts\python.exe -I training/scripts/gen_trajectories.py        . data/processed/trajectories/synthetic.jsonl
.venv\Scripts\python.exe -I training/scripts/gen_webapp_trajectories.py . data/processed/trajectories/webapp_synthetic.jsonl
.venv\Scripts\python.exe -I training/scripts/gen_vwad_trajectories.py   . data/processed/trajectories/vwad_synthetic.jsonl
.venv\Scripts\python.exe -I training/scripts/trajectories_to_mlx.py     data/processed/trajectories data/processed/mlx

# 2. SFT (Windows/Linux CUDA; gradient checkpointing auto-on for CUDA)
.venv\Scripts\python.exe -I training/scripts/train_lora.py --data data/processed/mlx `
  --adapter-path training/checkpoints/pentest-lora-v11 --iters 400 --batch-size 1 --max-seq-length 2560

# 3. eval gate vs current (promote manually if no regression)
.venv\Scripts\python.exe -I eval/run_eval.py planning --adapters pentest-lora-v10,pentest-lora-v11 --n 8
```

### DPO (blocked until ≥50 pairs)

```powershell
# after a live benchmark with a teacher, export pairs:
.venv\Scripts\python.exe -I eval/benchmark/export_training.py eval/results/benchmarks/<run_id> --student <ours>
# then (only runs at >= MIN_DPO_PAIRS=50):
.venv\Scripts\python.exe -I training/scripts/train_lora.py --dpo --dpo-data <merged.jsonl> `
  --init-adapter training/checkpoints/pentest-lora-v10 --adapter-path training/checkpoints/pentest-lora-v10-dpo
```

Current pair count on disk: **7** (needs ~50). Generate more with a live
teacher-vs-student benchmark (see above).

### Export a shareable GGUF (Windows / Linux CUDA)

```powershell
# Direct 8-bit GGUF (~8.5 GB for 8B) — only needs convert_hf_to_gguf.py:
.venv\Scripts\python.exe -I training/scripts/merge_and_export.py `
  --adapter training/checkpoints/pentest-lora-v10 --out training/checkpoints/merged-v10 --quant q8_0 --gguf

# Compact K-quant GGUF (~4.9 GB Q4_K_M / ~5.7 GB Q5_K_M for 8B; ~9.5 GB for 14B)
# Uses 2-step convert_hf_to_gguf.py (f16) -> llama-quantize (install: winget install ggml.llamacpp):
.venv\Scripts\python.exe -I training/scripts/merge_and_export.py `
  --adapter training/checkpoints/pentest-lora-v10 --out training/checkpoints/merged-v10 --quant q5_k_m --gguf
```

Supported `--quant` values: direct (`q8_0`, `f16`, `bf16`, `f32`, `tq1_0`, `tq2_0`, `auto`) and 2-step `llama-quantize` (`q4_k_m`, `q5_k_m`, `q6_k`, `q4_0`).

### Tests

```powershell
.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider
```

## What is NOT in git (needed on a fresh machine)

These are gitignored and must be copied/regenerated separately:

- `training/checkpoints/` — the LoRA adapters (~160 MB each) and merged GGUF/HF
  checkpoints (GBs). Copy the adapters you need (e.g. `pentest-lora-v10`) or
  regenerate via the SFT steps above.
- `data/processed/` and `data/raw/` — the enriched CVE store, RAG index, and
  trajectories (multi-GB). Rebuild via `run_phase.py phase1 … phase4`.
- `.venv/` — recreate with `setup.ps1` / `setup.sh`.
- The base model cache (`NousResearch/Hermes-3-Llama-3.1-8B`) — re-downloaded on
  first load.
- `tools/llama.cpp/` — vendored; re-fetch if absent.
