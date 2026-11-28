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

## 3. Next Implementation Sprint (High-ROI Engineering Upgrades)

These improvements are unambiguous engineering wins with clear expected lift and low architectural risk:

1. **Stage-2 Cross-Encoder Reranker (`BAAI/bge-reranker-v2-m3`)**
   - **Why:** Stratified FTS5 diagnostics showed **91.7%** of ground-truth CVEs already appear in Stage-1 top-40, while top-1 precision lags due to noisy BM25/MiniLM scoring.
   - **Action:** Rerank top-40 Stage-1 candidates through a local cross-encoder (`bge-reranker-v2-m3` or `ms-marco-MiniLM-L-6-v2` on CPU fallback).
   - **Expected lift:** `R@1` from ~0.35 → **0.55–0.65**, `R@5` → **0.80–0.86**.

2. **NVD CPE 2.3 Product/Version Extraction & Richer Indexing (`scripts/enrich_cve.py`, `rag/build_corpus.py`)**
   - **Why:** ~95.5% of NVD records carry structured CPE 2.3 `vendor:product:version` tuples that `enrich_cve.py` currently drops; version-range queries (`nginx 1.18.0`, `tomcat 9.0.50`) lose their strongest lexical signal.
   - **Action:** Extract normalized `vendor`, `product`, and `versionStart/End` bounds into the enriched CVE schema, append a compact CPE line to `cve_corpus.jsonl`, and add a `cpe_products` index column in `fts.sqlite`.

3. **Sliding-Window Context Compactor (`agent/loop.py`)**
   - **Why:** Multi-step engagements (12–20 steps) accumulate verbose `nmap`/`httpx`/`nuclei` outputs that crowd out early findings and raise latency/hallucination rates.
   - **Action:** Keep the system prompt, user brief, and last 4 full turns verbatim while compacting older `<tool_response>` messages into structured key-fact digests once estimated prompt tokens cross 6K–8K.

4. **Default to Assistant-Only Loss Masking in MLX/PEFT SFT (`training/scripts/trajectories_to_mlx.py`)**
   - **Why:** `--format text` computes cross-entropy loss over untrusted `<tool_response>` tokens; switching the default to `--format messages` with `--mask-prompt` (and preserving `assistant_only` loss masking in `train_lora.py`) keeps gradients strictly on agent reasoning and tool calls.

5. **Wire `ffuf` for Scoped Web Content Discovery (`agent/dispatch.py`, `agent/runner.py`)**
   - **Why:** `/seclists` is already mounted read-only in Docker, and web discovery (hidden admin/API/backup paths on OWASP apps like DVWA/Juice Shop/VAmPI) currently lacks a dedicated fast fuzzer.
   - **Action:** Add `ffuf` (host-first + containerized `ffuf/ffuf` with fixed `-mc 200,204,301,302,307,401,403 -t 20 -maxtime 60` + JSON summary parser capped to top 30 hits).

6. **Optimize Chroma + FTS5 Cold-Start Query Latency**
   - **Why:** Full 269-query CPU evaluation takes several minutes because each `OR` query over 16 tokens scans broad FTS5 posting lists and loads Chroma HNSW pages synchronously.
   - **Action:** Cap FTS5 `OR` backfill to the top 8 IDF-weighted/longest tokens, add SQLite `PRAGMA mmap_size` + `cache_size`, and skip redundant Chroma dense calls when exact CVE-IDs already satisfy `k`.

---

## 4. Strategic Proposals — `[FOR DISCUSSION]`

These items involve meaningful compute, data, or product trade-offs and should be aligned with you before implementation:

### `[FOR DISCUSSION] #1` — Base Model Upgrade on RTX 4090 (24 GB VRAM)
- **Current:** `NousResearch/Hermes-3-Llama-3.1-8B` (good tool calling, fast, fits both 16 GB Mac and 24 GB 4090).
- **Options to compare on your 4090 once `pentest-lora-v4` completes:**
  1. **`huihui-ai/Qwen3-14B-abliterated`** (4-bit QLoRA fits comfortably in 24 GB VRAM; stronger multi-step reasoning + native thinking mode, minimal refusals).
  2. **`Qwen/Qwen2.5-Coder-14B-Instruct`** (excellent structured JSON/HTTP/code synthesis; may need light refusal-override SFT).
  3. **Stay on 8B (`Hermes-3-Llama-3.1-8B`)** for fast dual-platform parity with Apple Silicon Macs and put the budget into RAG + DPO + live trajectories first.
- **Question:** Do you want the primary next fine-tune (`pentest-lora-v5`) to stay on 8B for Mac/Windows parity, or branch a 14B 4090-primary track?

### `[FOR DISCUSSION] #2` — Standardize SFT → Turn-Level DPO / ORPO as Phase 3 / Phase 8
- **Current:** Phase 3 runs SFT only; `--dpo` was just added to `train_lora.py` as an opt-in mode.
- **Proposal:** After every SFT epoch, automatically run a short turn-level DPO (or single-stage ORPO) pass over `benchmark_*/preference_pairs.jsonl` + Phase 8 rejected findings to directly penalize false positives on benign controls, skipped RAG lookups, and malformed tool calls.
- **Trade-off:** Adds ~15–25% training time and requires a small held-out validation gate (`eval/run_eval.py planning`) to verify calibration doesn't collapse refusal/report behavior.

### `[FOR DISCUSSION] #3` — Live Vulhub + Frontier Teacher Distillation Data Mix
- **Current:** Training data is 100% synthetic (`1,311` episodes from `gen_trajectories.py`; `0` live Vulhub runs so far).
- **Proposal:** Once Docker Desktop is running, generate 150–300 **live** Vulhub + OWASP trajectories (`gen_trajectories_vulhub.py` + `run_benchmark.py --live` with a strong teacher model) and train on a **25% live/teacher + 75% synthetic** blend.
- **Trade-off:** Requires ~1–2 hours of local Docker lab execution (and optional API spend if using a frontier teacher like Claude/GPT-4o, or free if using a local 14B/32B Ollama teacher).

### `[FOR DISCUSSION] #4` — Constrained Tool-Call Decoding (`xgrammar` vs `vLLM` / `llama.cpp server`)
- **Current:** Free-text generation + regex/JSON `robust_parse_tool_call` retry loop.
- **Proposal:** Enforce valid `<tool_call>{...}</tool_call>` JSON schema at the logit level using either an in-process `xgrammar` `LogitsProcessor` (Transformers) or serving the merged model via `vLLM` / `llama.cpp server` (`--backend openai_compat` with JSON grammar).
- **Trade-off:** Eliminates malformed tool calls (~100% schema adherence) and speeds up generation 2–4× with `vLLM`/`llama.cpp`, at the cost of one extra serving daemon or dependency.

### `[FOR DISCUSSION] #5` — Per-Class Deterministic Verifiers & OWASP Milestone Scoring
- **Current:** `eval/benchmark/scorer.py` combines service match, CVE/class keyword match, `vuln_coverage_pct`, and Juice Shop `/api/Challenges` post-metrics.
- **Proposal:** Add deterministic oracle checks for every OWASP app (DVWA flag/DB state, WebGoat lesson completion API, VAmPI unauthorized token/endpoint proof, and Vulhub container canary file/OOB callbacks) so live benchmark scores reflect *true verified exploitation* rather than report keyword matching.
- **Trade-off:** Requires per-app harness maintenance as upstream lab images update, but eliminates benchmark gaming.

### `[FOR DISCUSSION] #6` — Threat-Intel Priors (`KEV` / `EPSS`) as Optional Triage Flag vs Pure Eval Hygiene
- **Current:** `cve_lookup` supports `kev_only: true`, while default ranking is pure lexical+dense weighted RRF.
- **Proposal:** Add an optional `prioritize_kev_epss=True` tie-breaker in live agent triage (boosting actively exploited KEV/high-EPSS CVEs when similarity scores are close) while keeping `eval/run_eval.py retrieval` strictly prior-free so offline recall metrics remain unbiased.
- **Trade-off:** Better real-world prioritization during live engagements, while keeping retrieval benchmarks scientifically clean.
