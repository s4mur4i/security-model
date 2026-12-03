# Improvement Review & Plan (pentest-v9 cycle)

Status of this round: all identified findings implemented, committed (`9a55114`),
and pentest-lora-v9 training launched on the RTX 4090 (cuda_peft / QLoRA).

## 1. Findings implemented this round

| # | Finding | Fix | Where |
|---|---------|-----|-------|
| 1 | A single negative/refuted check (e.g. TLS) stopped the whole endpoint | Broadened deterministic recon + a **pivot pass** that re-opens `REFUTED`/`INCONCLUSIVE` candidates with read-only discovery | `agent/pipeline.py` |
| 2 | Tier-1 detector short-circuited Tier-2 on a clean result | Run **both** Tier-1 and Tier-2, combine by strongest signal | `agent/verify.py` |
| 3 | Recon only ran httpx/nmap/nuclei — surface never mapped | Add `page_inspect`/`api_discover`/`ffuf` to `stage_recon` (`AGENT_RECON_DEPTH=fast` opts out) | `agent/pipeline.py` |
| 4 | Those new tools' outputs were never turned into candidates | Parse `api_discover`/`ffuf`/`page_inspect` into grounded endpoint/default-cred candidates | `agent/candidates.py` |
| 5 | Free-form agent wasn't told to be exhaustive | Shared `THOROUGHNESS` brief tail wired into the runtime brief + SFT generators | `trajectory_schema.py`, `loop.py`, `gen_trajectories.py`, `gen_webapp_trajectories.py` |
| 6 | v8 100% benign FP from a 48:1 positive:benign corpus | Rebalance to **20% benign** (patched-arch variety + `BENIGN_RATIO` oversampling) | `gen_webapp_trajectories.py` |
| 7 | `write_report(severity="N/A")` recorded on clean controls | Reject invalid/hedged severity at the dispatch layer | `agent/dispatch.py` |
| 8 | `python -I` ignores `PYTHONIOENCODING`; `→` in print crashed Windows cp1252 consoles | ASCII `->` replacement in print statements | `agent/*`, `training/scripts/*`, `rag/*` |

Tests: **88 passed** (6 new). Training data regenerated: `synthetic.jsonl` 1278 +
`webapp_synthetic.jsonl` 480 (96 benign = 20%) → MLX `train` 1590 / `valid` 168.

## 2. Remaining gaps (prioritized)

### High
- **v9 eval gate + promotion** — run `run_eval.py planning --adapters v7,v9`,
  promote only if no regression (the `phase8_feedback.sh` gate already does this).
- **Live v7 vs v9 benchmark** — the real detection/FP numbers that decide the
  model (15-target live run, active + safe). Then feed `preference_pairs.jsonl`
  back for the still-waiting DPO stage (`MIN_DPO_PAIRS=50`).
- **Q4_K_M GGUF export** (~4.9 GB) for sharing — `merge_and_export.py
  --quant q4_k_m` after v9 is confirmed.

### Medium
- `curated_detector` tries only `tids[0]`; a second curated template is never
  attempted. Try all templates and take the first non-`absent`/`observed` hit.
- `_safe_brief` in `gen_trajectories.py` (the "recommend retest" variant) still
  lacks `THOROUGHNESS` — cosmetic inconsistency vs the live brief.
- `auth_attempt` needs model-supplied creds; ship a tiny default-creds candidate
  list (admin/admin, admin/password, …) so a discovered login form is actually
  tested instead of ending `INCONCLUSIVE`.
- Pipeline `stage_recon` + `_pivot_discover` run tools sequentially; parallelize
  the independent `page_inspect`/`api_discover`/`ffuf` calls within the wall-clock
  budget.

### Low / backlog
- `_pivot_discover` is one round; allow `AGENT_PIVOT_ROUNDS=N` for multi-hop
  discovery (bounded by deadline + origin cap).
- Post-exploitation (`run_command` sessions) is stubbed in the pipeline; wire a
  session handoff after a confirmed RCE.
- SSRF/OOB verification needs `AGENT_OOB_HOST`; wire the benchmark's
  `LocalOOBServer` into the pipeline path too.
- `.pytest_cache` and a few stale dirs at the workspace root have broken Windows
  ACLs (owned by Administrators); `git status`/`rg` warn on them. Needs an
  elevated shell to `takeown`/`icacls` (not reachable from a non-elevated agent).

## 3. Other models / solutions to compare

The benchmark matrix (`eval/benchmarks/models.example.json`) already defines,
but leaves disabled, several references worth a head-to-head against v9:

- **Reasoning baselines** — `NousResearch/Hermes-4-14B`, `qwen3:14b`,
  `qwen2.5-coder:14b` (4-bit fits the 4090). These test whether a bigger
  steerable model beats a specialized 8B LoRA on detection *and* restraint.
- **Teacher reference** — `gpt-4o-mini`/`gpt-4o` via `openai_compat`; useful for
  generating `teacher_wins.jsonl`/`preference_pairs.jsonl` to unblock DPO.
- **Speed path** — `ours-ollama-fast` (merged GGUF via Ollama, ~6.5× tok/s) vs
  `ours-llamacpp-fast` (llama-server + `AGENT_CONSTRAINED_TOOLS=1` GBNF decoding).

Alternative approaches to evaluate later: DPO on benchmark preference pairs
(already wired, waiting on pairs), full (non-LoRA) SFT of a larger base for the
reasoning-heavy loop, and RL-style self-improvement from the OOB-attested
feedback channel (`feedback/confirmed/`) once its volume is enough.

## 4. Next actions (this session)

1. Wait for `pentest-lora-v9` SFT to finish.
2. Planning eval gate: v7 vs v9 → promote `CURRENT` only if no regression.
3. Merge + export `q4_k_m` GGUF for sharing.
4. Optional: kick a live v7-vs-v9 benchmark and update this doc with real numbers.
