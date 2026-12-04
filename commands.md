# Commands

Quick reference for running, testing, and driving the autonomous pentest agent on **macOS (run-only GGUF via `llama-server` / Ollama)** and **Windows / Linux (CUDA build, training & GGUF export)**.

All Python runs through the project venv with `-I` (isolated — no stray `sys.path`/env injection from the CWD). From the repo root:

```bash
# macOS (run-only setup — installs runtime venv + brew llama.cpp, skips MLX/training)
source setup.sh             # or: make mac-setup (set MAC_RAG_MODE=fts for zero-torch FTS5-only)
make doctor                 # verify llama-server/Ollama, copied GGUF, RAG snapshot, Docker
make serve-gguf             # serve training/checkpoints/**/model-*.gguf on :8081 (GBNF auto-on)
PY=.venv/bin/python
```
```powershell
# Windows PowerShell (build + CUDA training + GGUF export)
.\setup.ps1                 # Phase 0 auto-detect + activate .venv
$PY = ".venv\Scripts\python.exe"
```

---

## 1. Build / phases (Windows / Linux CUDA build box)

The build is staged `phase0 … phase10`, chained by stamp markers in `.state/`.
Both `make` (Linux/macOS) and `scripts/run_phase.py` (Windows/Linux/macOS) share `.state/`.
*(On macOS, `phase3` and `phase8` fail fast by design — train & export GGUF on Windows/Linux CUDA, then copy `model-*.gguf` + `data/processed/rag/` to macOS.)*

```bash
# macOS (run-only)
make mac-setup       # lightweight runtime venv + llama-server + Docker check
make doctor          # print backend, GGUF, RAG snapshot & Docker readiness
make serve-gguf      # start Metal-accelerated llama-server on :8081 (pass GGUF=/path/to/file.gguf)
make chat            # start interactive 70/30 TUI against llama-server / Ollama

# Linux (full build)
make help            # list targets
make list            # show which phases are done
make phase5          # run one phase (and any earlier phase not yet done)
make redo-phase6     # force a single phase to re-run
make clean-state     # forget all progress markers (keeps venv + data)
```
```powershell
# Windows PowerShell (no make/bash required)
python scripts/run_phase.py list
python scripts/run_phase.py phase0
python scripts/run_phase.py redo-phase6
python scripts/run_phase.py clean-state
```

---

## 2. Tests / sanity checks

```bash
# Offline unit & security-invariant test suite (no live target or GPU required):
$PY -m pytest -q

# Check auto-detected platform, GPU, and inference/training backend:
$PY -I agent/platform_env.py

# Exercise one tool by hand, no model in the loop:
$PY -I agent/dispatch.py cve_lookup '{"query":"CVE-2021-44228"}'
$PY -I agent/dispatch.py run_tool '{"tool":"httpx","target":"http://127.0.0.1"}' --target 127.0.0.1

# Evaluation harness (Phase 9; merges into eval/results/metrics.json):
$PY -I eval/run_eval.py retrieval                      # RAG recall@k + exact CVE lookup
$PY -I eval/run_eval.py planning --adapters pentest-lora-v10 --n 8
$PY -I eval/run_eval.py all

# Multi-model Benchmark Framework (Vulhub + DVWA + Juice Shop + WebGoat + VAmPI + Controls):
# 1. Plan-only matrix (safe default, starts no containers):
$PY -I eval/benchmark/run_benchmark.py --suites all --models base,ours
# 2. Live Docker comparison (baseline vs our model vs extra Ollama / OpenAI-compat models):
$PY -I eval/benchmark/run_benchmark.py --live --suites owasp,control,vulhub --limit 20 \
    --models base,ours,ollama:qwen3:14b --mode safe
#    (or configure eval/benchmarks/models.json from models.example.json and pass --models-file)
# 3. Resume an interrupted overnight run:
$PY -I eval/benchmark/run_benchmark.py --live --resume <run_id>
# 4. Offline replay demo (tests full harness -> COMPARISON_REPORT.md -> training export):
$PY -I eval/benchmark/run_benchmark.py --replay --suites owasp,control --limit 5
# 5. Export teacher wins, hard cases, and turn-level DPO preference pairs for retraining:
$PY -I eval/benchmark/export_training.py eval/results/benchmarks/<run_id> --student ours-current
# 6. Fold benchmark teacher wins into SFT, run DPO on preference pairs, or merge/export (Windows/Linux CUDA):
$PY -I training/scripts/trajectories_to_mlx.py --include-benchmark-wins
$PY -I training/scripts/train_lora.py --dpo --dpo-data data/processed/trajectories/benchmark_<run_id>/preference_pairs.jsonl --init-adapter training/checkpoints/pentest-lora-v10
$PY -I training/scripts/merge_and_export.py --adapter training/checkpoints/pentest-lora-v10 --out training/checkpoints/merged-v10 --quant q5_k_m --gguf

# Incremental daily KEV/EPSS/NVD refresh into enriched store + FTS5 + Chroma:
$PY -I scripts/refresh_intel.py --days 7

# Phase 10 FastAPI server (localhost by default; set AGENT_API_KEY for remote bind):
$PY -m uvicorn serve.api.main:app --host 127.0.0.1 --port 8000

# Offline verification of a findings file (no scanning):
$PY -I agent/verify.py feedback/findings.jsonl <target>
```

---

## 2b. Interactive 70/30 Split-Pane TUI & Verified Pentest Pipeline

```bash
# Interactive 70/30 TUI (Textual + Rich: 70% reasoning/status/approval card, 30% services/vulns/tasks):
make chat                                              # macOS / Linux
$PY -I agent/chat.py --target <IP>                     # Windows / cross-platform
$PY -I agent/chat.py --target <IP> --no-tui            # plain CLI fallback
# Inside the TUI: /target <host> | /mode safe|active | /scan [url] | /tools | /reset | /export | Ctrl+B sidebar

# Verified Pentest Pipeline (staged recon -> enumerate -> Tier-1/2 verify -> report):
make pipeline TARGET=<IP> URL=http://<IP>:<PORT>       # macOS / Linux
$PY -I agent/pipeline.py --target <IP> --url http://<IP>:<PORT>            # safe mode
$PY -I agent/pipeline.py --target <IP> --url http://<IP>:<PORT> --active   # active mode
$PY -I agent/pipeline.py --target <IP> --url http://<IP>:<PORT> --no-llm   # deterministic code-only
```

> **Host-first execution with Docker fallback:** `httpx`, `nmap`, and `nuclei` run natively on the host whenever installed on `PATH`, and automatically fall back to hardened Docker containers (`projectdiscovery/httpx`, `instrumentisto/nmap`, `projectdiscovery/nuclei`) when missing locally.

---

## 3. Live engagement

The agent is **not** autonomous from `make all` — phases 6/7/8 need a real
engagement you launch against an authorized, in-scope target. Pick the lab's
host/URL and (if the lab runs in Docker) the docker network it sits on.

### 3a. Point it at the lab network

```bash
export AGENT_DOCKER_NETWORK=<lab_docker_network>   # default: bridge
# optional: external-tool network for OSINT/image tools
export AGENT_EXT_NETWORK=bridge
```

### 3b. Safe run (recon → scan → enum → analysis, NO exploitation)

```bash
$PY -I agent/loop.py --target <IP> --url http://<IP>:<PORT> --max-steps 12
```

### 3c. Active run (enables exploitation — authorized scope only)

```bash
$PY -I agent/loop.py --target <IP> --url http://<IP>:<PORT> --active
```

Flags:

| Flag | Meaning |
|---|---|
| `--target <IP>` | **required** — in-scope host |
| `--url <URL>` | base URL (default `http://<target>:8080`) |
| `--active` | enable exploitation (default is safe, no exploit) |
| `--max-steps N` | cap loop iterations (default 12) |
| `--base` | use the base model, no LoRA adapter |
| `--report <path>` | write the run report to a specific path |

Outputs:
- findings → `feedback/findings.jsonl`
- the loop ends with a **Phase 7 verification pass**: each finding is labelled
  `confirmed` / `needs_review` / `false_positive`, a report is written to
  `feedback/reports/<target>_<ts>.{json,md}`, and findings are routed to
  `feedback/{confirmed,needs_review,false_positives}/`.
- the full typed trajectory → `feedback/runs/` (input to the Phase 8 retrain).

**Confirmed** requires out-of-band proof, not evidence text. For OOB-backed
confirmation set:

```bash
export AGENT_OOB_HOST=<your_collaborator_host>
export AGENT_OOB_LOG=<path_to_oob_callback_log>
```

---

## 4. Self-improving loop (Phase 8)

The agent **cannot approve its own findings** — a human reviews first.

```bash
# 1. See verified findings awaiting a decision:
$PY -I training/scripts/approve_findings.py pending

# 2. Approve (or reject) one by id:
$PY -I training/scripts/approve_findings.py set <id> approve
$PY -I training/scripts/approve_findings.py set <id> reject
$PY -I training/scripts/approve_findings.py decided     # show recorded decisions

# 3. Build the retrain set + retrain + eval-gate + maybe promote:
make phase8
#   requires >= MIN_NEW approved trajectories (default 1):
MIN_NEW=3 make redo-phase8
```

phase8 only promotes the new adapter (writes `training/checkpoints/CURRENT`) if
the eval gate shows no regression vs the current adapter; otherwise the current
one stays.

---

## 5. Adapters & Portable GGUFs

- **Windows / Linux CUDA:** `agent/loop.py` loads the PEFT adapter named in `training/checkpoints/CURRENT` (currently `pentest-lora-v10`).
- **macOS (run-only) / portable serving:** Export a merged GGUF on the CUDA box (`merge_and_export.py --quant q5_k_m --gguf` or `q8_0`), copy it to macOS, and run `make serve-gguf` (`llama-server` on `:8081` with GBNF grammar auto-enabled).

---

## 6. Common env knobs

| Var | Purpose | Default |
|---|---|---|
| `AGENT_BACKEND` | force inference backend (`openai_compat` \| `ollama` \| `transformers` \| `mlx`) | auto (`openai_compat` on Mac, `transformers` on CUDA) |
| `OPENAI_BASE_URL` | local `llama-server` or OpenAI-compatible API URL | `http://127.0.0.1:8081/v1` (local) |
| `AGENT_GGUF_PATH` | GGUF path used by `make serve-gguf` | newest `training/checkpoints/**/model-*.gguf` |
| `MAC_RAG_MODE` | macOS setup RAG deps: `hybrid` (Chroma+FTS5) or `fts` (zero-torch FTS5-only) | `hybrid` |
| `AGENT_DOCKER_NETWORK` | network scoped tools attach to | `bridge` |
| `AGENT_EXT_NETWORK` | network for external (OSINT/image) tools | `bridge` |
| `AGENT_OOB_HOST` / `AGENT_OOB_LOG` | out-of-band confirmation channel | unset |
| `AGENT_OSINT_DOMAINS` | allowlist for OSINT tool targets | unset |
| `AGENT_GIT_HOSTS` | allowlist for git-source tools | unset |
| `AGENT_IMAGE_REGISTRIES` | allowlist for image-scan tools | unset |
| `AGENT_USE_CROSS_ENCODER` | enable Stage-2 cross-encoder RAG reranking (`1`) | `0` |
| `AGENT_RERANKER_MODEL` | Stage-2 cross-encoder HF model id | `cross-encoder/ms-marco-MiniLM-L-6-v2` |
| `AGENT_CONSTRAINED_TOOLS` | attach GBNF `<tool_call>` grammar (`1` on, `0` off; auto-on for localhost `llama-server`) | auto |
| `RUN_DPO` | run Stage-2 turn-level DPO after SFT in Phase 8 (`1`) | `0` |
| `BLEND_LIVE_RATIO` | target live/teacher share in `trajectories_to_mlx.py` | `0.25` |
| `MIN_NEW` | min approved trajectories before a Phase 8 retrain | `1` |
