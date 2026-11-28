# Security Model — Implementation Summary & Improvement Roadmap

**Date:** 2026-11-28  
**Branch:** `feat/chat-tui-and-pipeline-plan`  
**Hardware Observed:** Windows 11 · NVIDIA RTX 4090 (24 GB VRAM, actively running `pentest-lora-v4` LoRA training during this session) · macOS Apple Silicon (MLX) parity preserved.

---

## 1. Completed Work & Verified Foundations

### 1.1 Verified Pentest Pipeline (`agent/candidates.py`, `agent/proof_shapes.py`, `agent/verify.py`, `agent/report.py`, `agent/pipeline.py`)
- **Code-enforced 5-stage pipeline:** `recon` → `enumerate` → `exploit_verify` → `summary` → `report` (`make pipeline` / `agent/pipeline.py` / `/scan` in TUI).
- **Grounded candidates with provenance:** Every candidate requires non-empty `provenance`; RAG CVE expansion filters by product-token overlap to prevent cosine-neighbor floods across all 5 candidate kinds (`cve`, `misconfig`, `tls`, `endpoint`, `default_cred`).
- **Two-tier verification:**
  - **Tier-1 (`curated_detector`):** Targeted single-template `nuclei -id <template>` execution (`dispatch.run_nuclei_template`), verifying template/CVE match and falling through on tool errors rather than falsely refuting.
  - **Tier-2 (`proof_shapes.py`):** `content_retrieval` (code-owned `CONTENT_SIGNATURES` registry + generic `expect` blocklist), `oob_callback` (active-mode + `AGENT_OOB_HOST` gated), `tls_observe` (real TLS handshake or injected `handshake_fn`, never model-supplied `cipher_seen`), and `auth_attempt` (active-mode gated + invalid-credential baseline diff).
- **5-verdict report & feedback routing:** `confirmed_hard`, `confirmed_observed`, `refuted`, `inconclusive`, `skipped` (wall-clock bounded); report `evidence` is strictly captured `proof_artifact`; `write_report` is omitted from all pipeline stage prompts & allowlists.

### 1.2 70% / 30% Split-Pane TUI (`agent/tui.py`, `agent/sanitize.py`, `agent/chat.py`)
- Built on **Textual + Rich** (auto-launched on interactive TTY via `agent/chat.py` or `make chat`; `--no-tui` falls back to plain CLI).
- **Left 70% Pane:** Live reasoning stream, status updates, compact tool cards, conversation log, bottom command input, and an in-place **fail-closed Approval Card** for privileged tools (`run_exploit`, `run_command`) where `Enter` never approves and input focus is locked until explicit `y` or `n`/`Esc`.
- **Right 30% Sidebar (toggleable with `Ctrl+B`):**
  1. Detected Services / Endpoints
  2. Potential & Verified Vulnerabilities with trusted verdict badges
  3. Active Tool currently running + Stage/Task checklist (`done` / `running` / `pending` / `skipped`)
- **Terminal Injection Defense:** Two-stage `sanitize_untrusted()` strips ANSI CSI/OSC/DCS/ESC2, C0, lone `\r`, DEL, C1 (`0x80–0x9F`), and Unicode BiDi overrides (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E–U+200F`, `U+061C`); all widgets render untrusted text via `rich.text.Text` (`markup=False`) to block Rich/OSC 8 hyperlink injection.

### 1.3 Host-First Execution with Docker Fallback (`agent/dispatch.py`, `agent/runner.py`)
- `httpx`, `nmap`, and `nuclei` run **natively on the host** whenever present on `PATH`, and automatically fall back to hardened Docker containers (`projectdiscovery/httpx`, `instrumentisto/nmap`, `projectdiscovery/nuclei`) when unavailable locally.
- Loopback URLs (`127.0.0.1` / `localhost`) are rewritten to `host.docker.internal` automatically on Docker bridge fallback.

### 1.4 RAG, Runtime & Closed-Loop Training Improvements
- **Hybrid RAG (`agent/dispatch.py`):** Weighted RRF (`w_fts=0.68, w_dense=0.32, rrf_k=30`), dual-channel stopword-stripped FTS5 (`AND` over top 2–4 distinctive tokens + `OR` backfill), and expanded RAG snippets (`260 → 650` chars).
- **Runtime hardening:** Persistent `http.cookiejar.CookieJar` for stateful multi-step HTTP flows; `robust_parse_tool_call` ported into `agent/loop.py`; relaxed `same_tool_stall` for distinct-arg lookup/HTTP steps; O(1) bounded tail-window decode in `llm_backend.py:_MarkerStop`; resident LLM cache + structured report attachment in `serve/api/main.py`.
- **Benchmark & Retraining Loop:** Shared `secbench-net` Docker networking, DVWA `/setup.php` DB bootstrap, Juice Shop `/api/Challenges` post-metrics, `vuln_coverage_pct` scoring, turn-level DPO pair extraction (0 `<tool_response>` contamination), `--include-benchmark-wins` SFT folding, 7-layer LoRA targets + `--dpo` mode in `train_lora.py`, `merge_and_export.py` (HF safetensors + Ollama Modelfile + GGUF/MLX instructions), tightened Phase 8 promotion gate (`fp_restraint`, `rag_or_scan_next`), and diversified `recover` trajectories in `gen_trajectories.py`.

---

## 2. Empirical Verification & Benchmark Results

### 2.1 Automated Regression Suite (`pytest -v`)
- **54 / 54 tests passing** across 12 test files (`tests/test_*.py`), covering security invariants, pipeline stages, proof-shapes, report routing, sanitizer/TUI state reducer, host-first + Docker fallback, DPO export, and FastAPI serving.

### 2.2 Multi-Model Benchmark Harness (`--replay` across full catalog)
- **Run ID:** `20261128-104158-replay` (`eval/results/benchmarks/20261128-104158-replay/COMPARISON_REPORT.md`)
- **Catalog exercised:** 341 targets (7 OWASP apps + 2 benign controls + 332 Vulhub labs), 718 total trials recorded across models with resume verification.
- **Training export verified:** `170` sanitized teacher wins, `170` hard cases, and `170` turn-level DPO preference pairs with **0 `<tool_response>` contaminations**.
- **Live Docker / GPU Benchmark Status:**
  - RTX 4090 VRAM was actively occupied (`23.95 / 24.56 GB`) by the user's running `pentest-lora-v4` LoRA training job; Docker Desktop daemon was not started; Ollama had 0 pulled models.
  - Once `pentest-lora-v4` finishes and Docker Desktop is started, run:
    ```powershell
    .\.venv\Scripts\python.exe -X utf8 -I eval/benchmark/run_benchmark.py --live --suites owasp,control --limit 4 --mode safe --models base,ours
    ```

### 2.3 RAG Retrieval Benchmark (`eval/run_eval.py retrieval`, 269 Vulhub CVEs + 12 Knowledge queries)
Measured empirically against the full 405,350-CVE Chroma + FTS5 index (`eval/results/metrics.json`):

| CVE Retrieval (269 Vulhub desc → CVE) | Dense Semantic | Old Hybrid (50/50 RRF) | **New Hybrid (Weighted RRF + Dual-Channel FTS5)** | **Measured Lift** |
|---|---:|---:|---:|---:|
| **Recall@1** | 0.167 | 0.249 | **0.335** | **+8.6 pts (+34.5% rel)** |
| **Recall@5** | 0.335 | 0.528 | **0.628** | **+10.0 pts (+18.9% rel)** |
| **Recall@10** | 0.439 | 0.636 | **0.729** | **+9.3 pts (+14.6% rel)** |
| **MRR** | 0.242 | 0.368 | **0.457** | **+8.9 pts (+24.2% rel)** |
| **Exact CVE-ID R@1** (50-query check) | — | 0.980 | **0.980** | preserved |

- **Knowledge Retrieval Track (12 OWASP / MITRE ATT&CK / Methodology queries):**
  - Dense semantic achieved `R@1 = 1.000, R@5 = 1.000, MRR = 1.000` vs lexical-heavy hybrid `R@1 = 0.917, R@5 = 1.000, MRR = 0.944`.
  - **Immediate optimization applied:** per-collection RRF weights in `agent/dispatch.py` (`cve`: `w_fts=0.68, w_dense=0.32`; `knowledge`: `w_fts=0.35, w_dense=0.65`) so CVE queries get maximum lexical precision while conceptual playbook queries preserve dense semantic accuracy.

---

## 3. Next Implementation Sprint — Status: ALL IMPLEMENTED

All 6 high-ROI engineering upgrades have been implemented and covered by [tests/test_improvements.py](file:///e:/model/tests/test_improvements.py) (**62 / 62 tests passing**):

1. **[DONE] Stage-2 Cross-Encoder Reranker (`agent/dispatch.py`)**
   - Reranks Stage-1 top-40 RRF candidates via `sentence_transformers.CrossEncoder` (`AGENT_USE_CROSS_ENCODER=1`, default `cross-encoder/ms-marco-MiniLM-L-6-v2`, or `AGENT_RERANKER_MODEL=BAAI/bge-reranker-v2-m3`), with graceful offline fallback.
2. **[DONE] NVD CPE 2.3 Product/Version Extraction (`scripts/enrich_cve.py`, `rag/build_corpus.py`)**
   - Extracts normalized `vendor`, `product`, and `versionStart/End` bounds from NVD `configurations[].nodes[].cpeMatch[]` into `affected_cpes`, renders an `Affected CPEs:` line into `cve_corpus.jsonl`, and indexes `cpe_products` in metadata.
3. **[DONE] Sliding-Window Context Compactor (`agent/loop.py`)**
   - `compact_messages()` preserves the user brief and last 4 full turns verbatim while distilling older verbose `<tool_response>` turns to high-signal lines (open ports, HTTP status/headers, CVE IDs, matches, refusals) when context exceeds ~6K tokens (24K chars).
4. **[DONE] Default Assistant-Only Loss Masking (`training/scripts/trajectories_to_mlx.py`, `training/scripts/train_lora.py`)**
   - `trajectories_to_mlx.py` now defaults to `--format messages` (`--format text` kept for compatibility), and `train_lora.py:run_mlx()` auto-enables `--mask-prompt` whenever `train.jsonl` uses `messages` format.
5. **[DONE] Scoped `ffuf` Web Content Discovery (`agent/dispatch.py`, `agent/runner.py`)**
   - Host-first + hardened Docker container fallback (`ffuf/ffuf` with `/seclists:ro`), fixed `-mc 200,204,301,302,307,401,403 -t 20 -maxtime 60 -of json`, and `_summarize_ffuf_json()` capping output to top 30 compact hits.
6. **[DONE] FTS5 & Exact-CVE Query Optimizations (`agent/dispatch.py`)**
   - Capped FTS5 `OR` backfill to top-8 longest/most-distinctive tokens, added SQLite `PRAGMA cache_size=-65536` + `temp_store=MEMORY`, and added an exact-CVE short-circuit skipping Chroma/FTS5 when pure CVE-ID queries already satisfy `k`.

---

## 4. Strategic Decisions & Implemented Extensions

- **#1 Base Model Strategy (DECIDED — No Abliterated Models):**
  - Keep non-abliterated, steerable `NousResearch/Hermes-3-Llama-3.1-8B` as the default (already scored **1.000 across all 5 behavioral tracks** on RTX 4090 with `pentest-lora-v4` vs `0.500` valid / `0.125` recon on base).
  - Updated `eval/benchmarks/models.example.json` with non-abliterated strong multi-step reasoning candidates (`NousResearch/Hermes-4-14B`, `qwen2.5-coder:14b`, `qwen3:14b`, plus `llama-server` GGUF fast serving) for direct side-by-side comparison.
- **#2 [DONE] Two-Stage SFT → Turn-Level DPO in Phase 8 (`scripts/phase8_feedback.sh`, `scripts/run_phase.py`):**
  - Opt-in `RUN_DPO=1` merges `benchmark_*/preference_pairs.jsonl`, runs `train_lora.py --dpo --init-adapter`, and gates promotion through the same strict non-regression eval check.
- **#3 [DONE] Live/Teacher + Synthetic Blending (`training/scripts/trajectories_to_mlx.py`):**
  - `blend_live_and_synthetic()` (`--blend-live-ratio 0.25` / `BLEND_LIVE_RATIO=0.25`) upsamples live Vulhub & benchmark teacher wins (capped at 5×) to hit ~25% live/teacher mix without dropping synthetic data.
- **#4 [DONE] Constrained Tool-Call GBNF & `llama.cpp server` (`agent/llm_backend.py`, `training/scripts/merge_and_export.py`):**
  - `build_tool_call_gbnf()` constrains `llama-server` output (`AGENT_CONSTRAINED_TOOLS=1`) to optional free-text thought + schema-valid `<tool_call>{...}</tool_call>` JSON; `merge_and_export.py` prints ready-to-run `llama-server` commands.
- **#5 [DONE] Deterministic OWASP/OOB Oracles & Split Scoring (`eval/benchmark/oracles.py`, `scorer.py`, `report.py`, `run_benchmark.py`):**
  - Post-run read-only oracles for Juice Shop (`/api/Challenges`), WebGoat (`/WebGoat/service/lessonoverview.mvc`), VAmPI (`/users/v1`), and OOB callback logs; `COMPARISON_REPORT.md` splits **`Detection %`** from **`Verified %`**.
- **#6 [DONE] Optional Threat-Intel Priors (`KEV` / `EPSS`) (`agent/dispatch.py`):**
  - Subtle `_apply_intel_priors()` tie-breaker (`+0.08 * kev + 0.05 * epss`) enabled via `prioritize_intel=True` in live `h_cve_lookup`, strictly `False` by default so `eval/run_eval.py retrieval` stays unbiased.
