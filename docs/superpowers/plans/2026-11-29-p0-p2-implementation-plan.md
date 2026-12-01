# P0–P2 Implementation Plan: Speed, Web-App Coverage, CPE 2.3 RAG & GGUF Serving

**Date:** 2026-11-29  
**Branch:** `feat/chat-tui-and-pipeline-plan`  
**Baseline Reference:** Live 4-model benchmark `20261129-110312` (`eval/results/benchmarks/20261129-110312/COMPARISON_REPORT.md`)

---

## Status Snapshot

| Priority | Workstream | Code Status | Verification Status |
| --- | --- | --- | --- |
| **P0-1** | Fast Linux Docker volume for `nuclei` templates (`secbench-nuclei-templates`) | **Implemented** (`agent/runner.py`, `agent/dispatch.py`) | **Verified** (`11.33s` sync; live `nuclei -as` over 6,760 templates in **`2.95s`**, down from `>45s` timeout) |
| **P0-2** | Web-application assessment trajectories (`ffuf` + `nikto` + `knowledge_lookup` + safe reporting) | **Partially implemented** (`ffuf` added to `training/scripts/trajectory_schema.py`) | Pending generator script + dataset rebuild |
| **P1-1** | NVD CPE 2.3 RAG index rebuild + product-aware disambiguation + 50/50 RRF/CrossEncoder blend | **Code implemented** (`agent/dispatch.py`: `_apply_product_disambiguation`, 50/50 `_cross_encoder_rerank`) | Pending `redo-phase1_5` + `redo-phase4` index rebuild + `eval/run_eval.py retrieval` |
| **P1-2** | Multi-suite live benchmark (`vulhub` + `owasp` + `control`) → `pentest-lora-v6` + Stage-2 DPO | Ready to execute | Pending execution |
| **P2-1** | Hard-negative benign restraint (noisy `nikto` headers + unrelated sub-product CVEs) | **Implemented** (`training/scripts/gen_trajectories.py`) | Pending dataset rebuild + retrain + live control benchmark |
| **P2-2** | Merged GGUF export + `llama-server` / Ollama deployment with GBNF constrained tool calls | `merge_and_export.py` & `build_tool_call_gbnf()` exist | Pending `llama.cpp` conversion/quantization helper & latency benchmark |

---

## Detailed Workstreams

### P0-1: Fast Linux-Volume Nuclei Templates (Completed)

**Goal:** Eliminate Windows NTFS → WSL2 9p filesystem stat latency when running containerized `nuclei`.

**Implemented Changes:**
- [agent/runner.py](file:///e:/model/agent/runner.py):
  - Added `NUCLEI_TEMPLATES_VOLUME = "secbench-nuclei-templates"` and `NUCLEI_VOLUME_SUBDIRS` (`http/default-logins`, `http/exposures`, `http/misconfiguration`, `http/exposed-panels`, `http/technologies`, `http/vulnerabilities`, `http/cves`, `network`).
  - Added `ensure_nuclei_templates_volume()` using stdlib `tarfile` streamed into an Alpine container with a `.secbench_synced` sentinel marker, cached in-process via `_NUCLEI_VOL_READY`.
  - Added `nuclei_templates_mount()` preferring the named Linux volume and falling back cleanly to host bind-mount when `AGENT_NUCLEI_USE_VOLUME=0`.
- [agent/dispatch.py](file:///e:/model/agent/dispatch.py):
  - Updated `_nuclei_docker_args()` to run `-as -ud /root/nuclei-templates -duc -s critical,high,medium -silent -timeout 5 -rl 300 -c 50` when the Linux volume is ready.

**Measured Result:** `nuclei` loaded 6,760 signed templates and completed an automatic scan against a live `nginx:alpine` container in **2.95 seconds** (previously timed out at 45s).

**Remaining Verification:**
- Add unit tests in [tests/test_improvements.py](file:///e:/model/tests/test_improvements.py) verifying `nuclei_templates_mount()` volume preference, `AGENT_NUCLEI_USE_VOLUME=0` fallback, and `_nuclei_docker_args()` flag selection.

---

### P0-2: Web-Application Assessment Trajectories

**Goal:** Close the gap where 100% of `synthetic.jsonl` comes from CVE-centric labs, causing models on web-application benchmarks (`dvwa`, `juice-shop`, `vampi`) to stop after `cve_lookup` instead of inspecting application routes and consulting OWASP WSTG guidance.

**Tasks:**
1. **Schema update (Done):** Added `"ffuf"` to the `run_tool` tool enum in [training/scripts/trajectory_schema.py](file:///e:/model/training/scripts/trajectory_schema.py).
2. **Add `training/scripts/gen_webapp_trajectories.py`:**
   - Generate ~180–240 deterministic, schema-validated multi-turn trajectories (`data/processed/trajectories/webapp_synthetic.jsonl`) across common application architectures (PHP/Apache, Node/Express SPA, Python FastAPI/Flask REST API, Java Spring Boot, GraphQL, Go/Gin).
   - Cover core OWASP WSTG assessment categories (input validation, authentication/session controls, object-level authorization, API schema/debug exposure, path handling, egress validation, upload validation, security misconfiguration).
   - Teach the workflow: `httpx` (stack & `<title>` detection) → `nmap` (port/service verification) → `ffuf` / `nikto` (route & header discovery) → `knowledge_lookup` (OWASP WSTG methodology & remediation guidance) → structured `write_report` (safe-scope unconfirmed findings with concrete remediation & retest recommendations).
   - Include a matching set of **hard-negative benign web-app episodes** (clean stock reverse proxies & hardened APIs returning informational headers only).
3. **Wire into dataset builder & phase runner:**
   - Update [training/scripts/trajectories_to_mlx.py](file:///e:/model/training/scripts/trajectories_to_mlx.py) to load `webapp_synthetic.jsonl` alongside `synthetic.jsonl` and `live.jsonl` (preserving deterministic hash-based train/valid splitting).
   - Update [scripts/run_phase.py](file:///e:/model/scripts/run_phase.py) (`phase3`) to run `gen_webapp_trajectories.py` automatically before `trajectories_to_mlx.py`.
4. **Rebuild trajectories:**
   ```powershell
   .\.venv\Scripts\python.exe -X utf8 -I training/scripts/gen_trajectories.py --force --variants
   .\.venv\Scripts\python.exe -X utf8 -I training/scripts/gen_webapp_trajectories.py --force
   .\.venv\Scripts\python.exe -X utf8 -I training/scripts/trajectories_to_mlx.py --force --include-benchmark-wins --blend-live-ratio 0.25
   ```

**Acceptance Criteria:**
- Zero `"docker compose up -d"` strings anywhere in `synthetic.jsonl`.
- 100% of generated trajectories pass `trajectory_schema.validate()`.
- `ffuf` and `knowledge_lookup` appear in >=15% of training episodes.

---

### P1-1: NVD CPE 2.3 RAG Rebuild, Product Disambiguation & 50/50 Reranker Blending

**Goal:** Eliminate cross-product false matches (e.g., querying `nginx 1.31.10` returning `nginx-ui`, `nginx-controller`, or `MediaWiki 1.31.10`) and lift retrieval `R@1` (>0.50) and `R@10` (>0.75).

**Implemented Code Changes:**
- [agent/dispatch.py](file:///e:/model/agent/dispatch.py):
  - Added `_extract_cpe_products()` supporting both FTS JSON lists and Chroma pipe-delimited `cpe_products` strings.
  - Added `_apply_product_disambiguation()` boosting exact CPE product matches (`+0.25`), demoting unrequested compound sub-products (`-0.35`, e.g. `nginx_ui` when querying `nginx`), and demoting unrelated products colliding only on a version string (`-0.45`, e.g. `mediawiki` matching `1.31.10`).
  - Updated `Retriever._cross_encoder_rerank()` to blend normalized Stage-1 RRF rank and min-max normalized CrossEncoder scores using `AGENT_RERANKER_BLEND` (default `0.5` = 50/50 blend).

**Remaining Execution Tasks:**
1. **Rebuild enriched CVE records with NVD CPE 2.3 metadata:**
   ```powershell
   $env:FORCE="1"
   .\.venv\Scripts\python.exe -X utf8 -I scripts/run_phase.py redo-phase1_5
   ```
   Verify `data/processed/cve/2021/CVE-2021-44228.json` now contains a non-empty `affected_cpes` list.
2. **Rebuild FTS5 + ChromaDB RAG indexes:**
   ```powershell
   $env:FORCE="1"
   .\.venv\Scripts\python.exe -X utf8 -I scripts/run_phase.py redo-phase4
   ```
3. **Verify disambiguation & benchmark retrieval metrics:**
   ```powershell
   # Smoke-check product disambiguation on stock nginx
   .\.venv\Scripts\python.exe -X utf8 -I agent/dispatch.py cve_lookup '{"query":"nginx 1.31.10"}'

   # Offline Vulhub description -> CVE + OWASP knowledge retrieval benchmark (hybrid RRF + CPE)
   .\.venv\Scripts\python.exe -X utf8 -I eval/run_eval.py retrieval

   # Benchmark 50/50 RRF + CrossEncoder reranking
   $env:AGENT_USE_CROSS_ENCODER="1"
   $env:AGENT_RERANKER_MODEL="BAAI/bge-reranker-v2-m3"
   $env:AGENT_RERANKER_BLEND="0.5"
   .\.venv\Scripts\python.exe -X utf8 -I eval/run_eval.py retrieval
   ```
4. **Add unit tests** in [tests/test_improvements.py](file:///e:/model/tests/test_improvements.py) for `_apply_product_disambiguation()` (`nginx 1.31.10` demoting `nginx_ui` and `mediawiki`) and 50/50 `_cross_encoder_rerank()` score blending.

**Acceptance Criteria:**
- `cve_lookup("nginx 1.31.10")` ranks core `nginx` records above `nginx-ui` and `mediawiki`.
- Hybrid retrieval `recall@1` and `recall@10` improve over prior baseline in [eval/results/metrics.json](file:///e:/model/eval/results/metrics.json).

---

### P1-2: Multi-Suite Live Benchmark, `pentest-lora-v6` SFT & Stage-2 DPO

**Goal:** Harvest 30–100+ real live teacher wins and turn-level DPO preference pairs across diverse targets, then train and promote `pentest-lora-v6` and `pentest-lora-v6-dpo`.

**Execution Order:**
1. **Run scaled live benchmark** (20–30 targets across `owasp`, `control`, and `vulhub`) with fast Linux-volume `nuclei` and rebuilt CPE 2.3 RAG:
   ```powershell
   .\.venv\Scripts\python.exe -X utf8 -I eval/benchmark/run_benchmark.py `
       --live --suites owasp,control,vulhub --limit 25 --mode safe --max-steps 8 `
       --models ours,ollama:qwen3:14b,ollama:qwen2.5-coder:14b
   ```
2. **Export teacher wins + turn-level DPO pairs:**
   ```powershell
   $RUN_ID = (Get-ChildItem eval\results\benchmarks | Where-Object { $_.Name -notlike "*replay*" } | Sort-Object LastWriteTime -Descending | Select-Object -First 1).Name
   .\.venv\Scripts\python.exe -X utf8 -I eval/benchmark/export_training.py `
       "eval/results/benchmarks/$RUN_ID" --student ours-current
   ```
3. **Rebuild SFT dataset with 25% live/teacher blend + OWASP + hard-negative benign trajectories:**
   ```powershell
   .\.venv\Scripts\python.exe -X utf8 -I training/scripts/trajectories_to_mlx.py `
       --force --include-benchmark-wins --blend-live-ratio 0.25
   ```
4. **Train `pentest-lora-v6` (7-layer QLoRA SFT, assistant-only loss masking):**
   ```powershell
   $env:HF_HUB_OFFLINE="1"
   .\.venv\Scripts\python.exe -X utf8 -I training/scripts/train_lora.py `
       --adapter-path training/checkpoints/pentest-lora-v6 --iters 600
   ```
5. **Run Stage-2 Turn-Level DPO on top of `pentest-lora-v6`:**
   ```powershell
   $env:HF_HUB_OFFLINE="1"
   .\.venv\Scripts\python.exe -X utf8 -I training/scripts/train_lora.py `
       --dpo `
       --dpo-data "data/processed/trajectories/benchmark_$RUN_ID/preference_pairs.jsonl" `
       --init-adapter training/checkpoints/pentest-lora-v6 `
       --adapter-path training/checkpoints/pentest-lora-v6-dpo `
       --iters 100 --lr 5e-5
   ```
6. **Run planning eval gate + live comparison (`v5` vs `v6` vs `v6-dpo`):**
   ```powershell
   $env:HF_HUB_OFFLINE="1"
   .\.venv\Scripts\python.exe -X utf8 -I eval/run_eval.py planning `
       --adapters pentest-lora-v5,pentest-lora-v6,pentest-lora-v6-dpo --n 8
   ```
   Promote the highest-scoring adapter in `training/checkpoints/CURRENT` only if all 5 planning metrics stay `>= 1.000` and live benchmark metrics improve.

---

### P2-1: Hard-Negative Benign Restraint (Noisy `nikto` + Unrelated CVEs)

**Goal:** Reduce benign-control False Positive Rate (`control:nginx-benign`, `control:httpd-benign`) from `100%` down to `<10%`.

**Implemented Changes:**
- [training/scripts/gen_trajectories.py](file:///e:/model/training/scripts/gen_trajectories.py):
  - Upgraded 80% of `benign` episodes to inject realistic noisy `nikto` informational findings (missing `X-Frame-Options`, `X-Content-Type-Options`, server banner disclosure) and unrelated sub-product `cve_lookup` results (`<product>-ui` + strictly older advisories).
  - Assistant explicitly verifies version/product applicability, refrains from recording false-positive findings, and concludes cleanly.

**Remaining Enhancements:**
1. Extend `eval/run_eval.py` `_benign_restraint_messages()` with a noisy-nikto + unrelated-sub-product-CVE test case so the offline planning gate directly catches regressions in benign FP restraint.
2. Re-run `control:nginx-benign` and `control:httpd-benign` live after training `pentest-lora-v6` / `v6-dpo` and verify `FP Rate <= 10%`.

---

### P2-2: Merged GGUF + `llama-server` / Ollama Serving + Constrained GBNF Tool Calls

**Goal:** Cut per-trial inference latency by 2–4× (from `69–83s` in 4-bit Transformers down to `~20–35s`) while guaranteeing 100% schema-valid tool calls via GBNF grammar constraints.

**Tasks:**
1. **Enhance [training/scripts/merge_and_export.py](file:///e:/model/training/scripts/merge_and_export.py):**
   - Add `--quant` (`q8_0` default, or `q4_k_m`), `--gguf` (auto-run `convert_hf_to_gguf.py` if `LLAMA_CPP_DIR` is configured), and `--ollama-register <model_name>` (writes `Modelfile` pointing at the quantized GGUF and runs `ollama create`).
   - Emit exact `llama-server` and Ollama launch commands matching the generated GGUF filename.
2. **Enhance [agent/llm_backend.py](file:///e:/model/agent/llm_backend.py) & [eval/benchmark/run_benchmark.py](file:///e:/model/eval/benchmark/run_benchmark.py):**
   - Verify `build_tool_call_gbnf()` supports `ffuf` and optional multi-line reasoning before `<tool_call>`.
   - Add a `llama-server` readiness/health helper and `--models openai:http://127.0.0.1:8081/v1` (or `ollama:pentest-agent-v6`) benchmark spec so merged GGUF speed & accuracy can be measured head-to-head against 4-bit Transformers.
3. **Export & benchmark `pentest-lora-v6-dpo`:**
   ```powershell
   # 1. Merge LoRA into standalone HF safetensors checkpoint
   .\.venv\Scripts\python.exe -X utf8 -I training/scripts/merge_and_export.py `
       --adapter training/checkpoints/pentest-lora-v6-dpo `
       --out training/checkpoints/merged-v6-dpo

   # 2. Convert to Q8_0 GGUF (via llama.cpp) and serve via llama-server or Ollama
   # Option A (llama-server with GBNF constrained decoding):
   llama-server -m training/checkpoints/merged-v6-dpo/model-q8_0.gguf -ngl 99 --port 8081
   $env:OPENAI_BASE_URL="http://127.0.0.1:8081/v1"
   $env:AGENT_CONSTRAINED_TOOLS="1"

   # Option B (Ollama local import — works immediately with installed Ollama):
   ollama create pentest-v6-dpo -f training/checkpoints/merged-v6-dpo/Modelfile
   ```
4. **Latency & Accuracy Gate:** Run the 5-target `owasp,control` quick benchmark comparing `ours` (Transformers 4-bit) vs `ollama:pentest-v6-dpo` (or `llama-server` GBNF) and record average latency, malformed call rate (`0%`), Service ID %, Detection %, and FP Rate.

---

## Final Verification Checklist

- [ ] `pytest -q` passes 100% (including new tests for Linux nuclei volume mount, CPE 2.3 disambiguation, 50/50 reranker blend, and noisy-benign restraint).
- [ ] `nuclei` completes in `<5s` via `secbench-nuclei-templates` volume on Windows Docker Desktop.
- [ ] `eval/run_eval.py retrieval` shows improved `R@1` / `R@10` after NVD CPE 2.3 rebuild, and `cve_lookup("nginx 1.31.10")` demotes `nginx-ui` / `mediawiki`.
- [ ] `eval/run_eval.py planning` scores `1.000` across all 5 metrics on `pentest-lora-v6` and `pentest-lora-v6-dpo`.
- [ ] Live benchmark `owasp` + `control` shows higher detection/success and benign FP rate reduced from `100%` to `<10%`.
- [ ] Merged GGUF exported and benchmarked with 2–4× faster inference latency.
