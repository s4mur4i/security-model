# Post-Live-Benchmark Review & Next-Wave Improvement Plan

**Date:** 2026-11-29  
**Branch:** `feat/chat-tui-and-pipeline-plan`  
**Live Benchmark Runs Analyzed:** `20261129-094030`, `20261129-095333`, `20261129-104443`, `20261129-110312`

---

## 1. End-to-End Pipeline Verification Summary

Every stage of the full build → train → live benchmark → export → Stage-2 DPO → eval gate → live staged pipeline workflow has now been executed and verified on RTX 4090 + Docker Desktop + Ollama:

| Stage | Verification Result | Key Artifact / Metric |
|---|---|---|
| **Offline Regression Suite** | **64 / 64 passed** (`3.00s`) | `tests/test_*.py` |
| **Synthetic Dataset + 7-Layer LoRA SFT (`pentest-lora-v5`)** | **Completed** (`167.8 MB` adapter, `messages` format, assistant-only loss masking) | `training/checkpoints/pentest-lora-v5` |
| **Live 4-Model Docker Benchmark (`20261129-110312`)** | **20 / 20 trials completed, 0 infra errors** (`base`, `ours`, `qwen3:14b`, `qwen2.5-coder:14b`) | [COMPARISON_REPORT.md](file:///e:/model/eval/results/benchmarks/20261129-110312/COMPARISON_REPORT.md) |
| **Benchmark Export (`export_training.py`)** | **Completed** (`1` teacher win, `5` hard cases, `1` clean turn-level DPO pair) | `data/processed/trajectories/benchmark_20261129-110312/` |
| **Stage-2 Turn-Level DPO (`train_lora.py --dpo`)** | **Completed on RTX 4090** (`11.1s`, `train_loss=0.1506`, `rewards/margins=4.149`) | `training/checkpoints/pentest-lora-v5-dpo` |
| **Live Verified Pentest Pipeline (`agent/pipeline.py`)** | **Completed against live DVWA** (6 grounded Apache 2.4.25 CVE candidates extracted with `nmap` provenance, clean wall-clock handling & container teardown) | `agent/pipeline.py` |
| **Planning Eval Gate (`eval/run_eval.py planning`)** | **Completed** (`base`: `0.50/0.125/1.0/0.875/1.0`; **`v4`, `v5`, `v5-dpo` all `1.000` across all 5 metrics**) | `eval/results/metrics.json` |

---

## 2. Live Runtime Bugs Caught & Fixed During Verification

Running real containers end-to-end surfaced **10 real-world issues** that offline tests alone could not expose — all fixed and unit-tested:

1. **`masscan` crashed on Docker bridge (`host.docker.internal`)** → falls back automatically to port-aware `nmap` (`agent/runner.py`).
2. **`httpx` used HEAD-only `curl -sI`** (hid `<title>` and tech stack) → prefers Docker `projectdiscovery/httpx` (`-title -tech-detect`) with GET+`<title>` Python fallback, lifting `Service ID %` from **`16.7%` → `80.0%`**.
3. **`nmap -F` missed ephemeral Docker lab ports (`18081`/`18082`)** → `AgentContext.target_port` preserves lab port (`-p <port>,80,443,8080,8443`).
4. **Docker image pull progress flooded tool output** → `_strip_docker_pull_noise()` strips pull progress lines (`agent/runner.py`).
5. **Ephemeral `nuclei` re-downloaded ~200 MB of templates & looked at `/root/nuclei-templates`** → mounted local `data/raw/tools/nuclei-templates` at `/root/nuclei-templates:ro` with `-ud /root/nuclei-templates -duc` (`agent/runner.py`, `agent/dispatch.py`).
6. **Multi-turn Transformers VRAM spill on Windows WDDM (>24 GB)** → switched `_gen_transformers()` to `torch.inference_mode()` + per-turn `torch.cuda.empty_cache()` + 14K context compaction cap + between-model VRAM release (`agent/llm_backend.py`, `agent/loop.py`, `eval/benchmark/run_benchmark.py`).
7. **Qwen3 raw ChatML `<think>` burn & `"parameters"` key + Qwen2.5-Coder `"function_name"` key** → pre-closed `<think>\n\n</think>\n` in Ollama raw mode + broadened `robust_parse_tool_call()` (`agent/llm_backend.py`, `agent/loop.py`, `agent/chat.py`).
8. **Vulhub README `"docker compose up -d"` leaked into synthetic training payloads** → `parse_readme()` now skips `docker compose`/`docker run`/`git clone` blocks and matches `Exploit|Vulnerability Reproduce|Reproduce|PoC` headings (`training/scripts/gen_trajectories.py`).
9. **`loop.py` safe-mode brief said `"confirm it"` instead of `"SAFE scope: do NOT call run_exploit"`** → aligned live safe-mode brief with training distribution (`agent/loop.py`).
10. **`trl 1.18.2` removed `max_prompt_length` from `DPOConfig`** → signature-filtered `DPOConfig` kwargs in `training/scripts/train_lora.py`.

---

## 3. Data-Driven Next-Wave Improvement Plan

Based directly on the real trajectories from `20261129-110312`, here are the highest-leverage improvements in priority order:

### P0 — Fast Linux-Volume Nuclei Templates on Windows Docker Desktop
- **Observed bottleneck:** Even narrowed to 3 template subdirectories, Windows NTFS → WSL2 9p bind-mount caused `nuclei` to still time out at `45s` on DVWA (`[timeout after 45s]`).
- **Plan:** Create a one-time persistent Linux Docker volume (`secbench-nuclei-templates`) synced from `data/raw/tools/nuclei-templates` during setup / first run. Reading templates from Docker's native Linux ext4 volume cuts `nuclei` startup/walk latency by **10–20×** (from >45s down to ~3–6s).

### P0 — Add OWASP Web-App Assessment Trajectories (Close the CVE-Only Training Gap)
- **Observed bottleneck:** 100% of `synthetic.jsonl` comes from CVE-centric Vulhub labs. On OWASP apps (`dvwa`, `juice-shop`, `vampi`), `ours-current` ran `httpx → nmap → masscan → nuclei → cve_lookup("Apache vulnerability")` and concluded `"patched Apache"` — never investigating application-level vulnerabilities (SQLi, XSS, IDOR, auth bypass).
- **Plan:**
  1. Re-run `gen_trajectories.py --force --variants` with the fixed `parse_readme()` (zero `"docker compose up -d"` payloads).
  2. Add a dedicated OWASP / web-app synthetic + live trajectory generator (~150–250 episodes) teaching the pattern: `httpx` (detects web app / API) → `ffuf` / `nikto` (discovers routes/forms/headers) → `knowledge_lookup` (OWASP WSTG testing methodology) → safe verification / active confirmation → structured `write_report`.

### P1 — Rebuild RAG Index with NVD CPE 2.3 + Product-Aware Disambiguation
- **Observed bottleneck:** On `control:nginx-benign`, `cve_lookup("nginx 1.31.10")` returned **Nginx UI** (`CVE-2026-33027`), **NGINX Controller**, and **MediaWiki 1.31.10** (token match on `"1.31.10"`!), tricking models into reporting false positives on patched stock Nginx.
- **Plan:**
  1. Run `python scripts/run_phase.py redo-phase1_5` + `redo-phase4` so our new NVD CPE 2.3 `affected_cpes` / `cpe_products` fields are live in `fts.sqlite` and `chroma/`.
  2. Add lightweight product-name disambiguation in `agent/dispatch.py`: when a query names `<product> <version>` (e.g. `nginx 1.31.10`), demote CVEs whose CPE product is an unrelated sub-product (`nginx-ui`, `mediawiki`, `nginx_controller`).
  3. Benchmark `AGENT_RERANKER_MODEL=BAAI/bge-reranker-v2-m3` with 50/50 RRF+CrossEncoder score blending (instead of pure CE replacement) to raise both `R@1` (>0.50) and `R@10` (>0.75).

### P1 — Scale Live Benchmark + DPO Collection (`vulhub` + `owasp` + `control`)
- **Observed bottleneck:** A 5-target `safe` run produced only 1 preference pair — enough to verify `train_lora.py --dpo`, not enough to generalize.
- **Plan:** Once P0 (fast nuclei volume + fixed safe-mode brief) is in place, run a 20–30 target `--live --suites vulhub,owasp,control` benchmark comparing `ours` vs `ollama:qwen3:14b` vs `ollama:qwen2.5-coder:14b` (both `safe` and `active` modes). Expect 30–100+ clean turn-level preference pairs + teacher wins → train `pentest-lora-v6` (25% live/teacher blend) → Stage-2 DPO (`--iters 100`).

### P2 — Benign-Control Restraint with Realistic Nikto & Unrelated-CVE Noise
- **Observed bottleneck:** All 4 models suffered `false_positive_on_benign` on `nginx-benign` / `httpd-benign` once `nikto` returned 6 informational missing-header lines and `cve_lookup` returned unrelated sub-product CVEs.
- **Plan:** Add 100+ realistic `benign` training episodes containing noisy `nikto` missing-header output + unrelated `cve_lookup` hits so the model learns to verify version/product applicability before reporting or exploiting.

### P2 — Fast GGUF / `llama-server` Deployment + Constrained GBNF Tool Calls
- **Observed bottleneck:** Transformers 4-bit averaged `69–83s` per trial vs `ollama-qwen2.5-coder:14b` at `48s` (even at 14B!).
- **Plan:** Export `pentest-lora-v6` via `training/scripts/merge_and_export.py` → `Q8_0` GGUF → serve locally with `llama-server` + `AGENT_CONSTRAINED_TOOLS=1` for 2–4× faster TUI, pipeline, and live benchmarks.
