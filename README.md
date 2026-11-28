# Security LLM — Build Roadmap

Local security-focused LLM agent with recon, vuln detection, verification, and self-improvement loop.

**Status — phases 0–10 + Verified Pentest Pipeline + 70/30 TUI implemented (macOS Apple Silicon + Windows/Linux CUDA auto-detect):**
environment + Docker image pre-pull (0), data collection (1), per-CVE enrichment (1.5),
trajectory + dataset generation with `golden`/`safe`/`recover`/`benign` variants (2/3),
cross-platform LoRA & DPO fine-tune (`mlx_lm` on Apple Silicon, PyTorch `peft`/`trl` on Windows/Linux CUDA + `merge_and_export.py`)
producing `pentest-lora-v4` (3), Hybrid RAG with ChromaDB + weighted SQLite FTS5 dual-channel BM25 RRF + exact CVE-ID
lookup + daily refresh script (4), autonomous agent runtime with scope/safety enforced in code +
host-first tool execution with Docker fallback + stateful HTTP cookies + SecLists mount (5),
**Verified Pentest Pipeline** (`agent/pipeline.py`: staged recon → grounded candidate extraction → Tier-1 curated detector / Tier-2 code-owned proof-shapes → 5-verdict report) +
**70% / 30% Split-Pane TUI** (`agent/tui.py` on Textual + Rich with fail-closed Approval Card and ANSI/BiDi sanitizer) +
hardened Docker sandbox runner (6/7), human + OOB gated self-improving loop with negative restraint
examples and benchmark-to-SFT/DPO export (8), multi-track eval harness (CVE + knowledge retrieval + planning) with history merging (9), FastAPI serving API with resident LLM cache (10), and an offline `pytest` security regression suite (`tests/`).

> **Cross-platform auto-detection:** macOS Apple Silicon (`make phase0` / `source setup.sh`, MLX)
> continues to work unchanged. On Windows PowerShell, run `.\setup.ps1` and
> `python scripts/run_phase.py <phase>` — setup and runtime auto-detect OS, NVIDIA CUDA vs Apple
> MPS vs CPU, and the matching inference/training backend (`agent/platform_env.py`).

---

## Base Model — Guardrails

Most instruct/chat models have RLHF safety training baked in. For security work you want either a **base model** (no RLHF = no guardrails) or a community uncensored variant.

> **Mac-only build.** Sizes below are annotated for Apple Silicon unified memory. Prefer `mlx-community/*` quants (4-bit) — native MLX, fast on M-series. Verify exact repo names on Hugging Face before pulling; the uncensored scene moves fast.
>
> Two ways to lose guardrails: **abliterated** (refusal direction surgically removed = no guardrails, no fine-tune needed) or **steerable** (follows your system prompt, including removing restrictions you don't set). Both work for security work.

### Models with minimal/no guardrails (current gen)

| Model | Size | Guardrails | Mac fit | Notes |
|-------|------|-----------|---------|-------|
| `huihui-ai/Qwen3-14B-abliterated` | 14B | none (abliterated) | 32GB | Refusals removed, strong reasoning |
| `huihui-ai/Qwen3-32B-abliterated` | 32B | none (abliterated) | 64GB | Bigger, best local reasoning |
| `mlx-community/Qwen3-30B-A3B` (+ abliterated variant) | 30B / 3B active | base/abliterated | 32–64GB | MoE — fastest tok/s on Mac |
| `NousResearch/Hermes-4-14B` | 14B | steerable | 32GB | Latest Hermes, tool calling, system-prompt driven |
| `NousResearch/Hermes-4-70B` | 70B | steerable | 64GB+ | Strongest Hermes, neutral alignment |
| `cognitivecomputations/Dolphin3.0-Llama3.1-8B` | 8B | uncensored | 16GB | Light, proven fallback |
| `DeepHat/DeepHat-V1-7B` | 7B | security-tuned | 16GB | Security fine-tune, fewer refusals |

### Base models (truly no guardrails — you add behavior via fine-tuning)
```
Qwen/Qwen3-14B-Base               ← base, not instruct (Mac-sized)
Qwen/Qwen3-32B                    ← base
meta-llama/Llama-3.1-8B           ← base, light
```
Base models need more careful prompting — no chat template, pure completion.

### Recommendation (Mac)
**Default: `NousResearch/Hermes-3-Llama-3.1-8B`** — best fit for the agent: native tool/function calling, uncensored + steerable (no refusals on offensive sec), fast on Mac. This is what the loop runs every step.
- Security-knowledge fallback: `DeepHat/DeepHat-V1-7B` (fewest refusals, domain priors) for verification/triage.
- Capability upgrade (post Phase 8): abliterated `qwen3.5` / `Qwen3-32B-abliterated` on 64GB+ Mac — strongest brain, but needs abliteration to drop stock guardrails first.
- Fine-tune own: start from a `Qwen3-*-Base` with MLX LoRA (see Phase 3).

### Guardrail removal via fine-tuning
Fine-tuning on your own data overrides safety behaviors. After ~1000 high-quality security examples, model stops refusing offensive security topics. QLoRA fine-tune is enough.

---

## Agent Architecture — Skill vs Knowledge

The end product is an **autonomous pentest agent** given an internal endpoint + a
tool belt, running this loop:

> **1 Recon → 2 Scan/Enum → 3 Vuln Analysis → 4 Exploitation → 5 Post-Exploitation → 6 Report/Retest**

This reframes the data strategy. The agent doesn't need to *recite* CVEs — it needs
to *act*: scan a host, see a service version, retrieve the matching vulnerability,
decide whether to exploit, prioritize, and report. So we split two concerns:

| | **Fine-tune** (weights) | **RAG** (retrieval) |
|---|---|---|
| Teaches | the *loop* — tool selection, chaining, output interpretation, planning, prioritization | the *facts* — CVE details, exploits, remediation, tool syntax |
| Data | agent **trajectories** (multi-turn tool-use traces) | the **enriched CVE store** + tool/exploit/book docs |
| Rationale | procedure must be internalized | 402K CVEs are too many, too volatile, go stale — memorizing bloats weights and is lossy |

**Key decisions:**
- **Do not fine-tune on flat CVE Q/A.** That makes an encyclopedia, not an operator.
  The enriched store (Phase 1.5) is the **RAG corpus**, not fine-tune fodder.
- **Fine-tune on trajectories** in ReAct / function-calling format (base model
  Hermes-3 already does tool-calling — we specialize it for the security loop).
- **Threat intel drives prioritization:** KEV (`known_exploited`) + EPSS rank which
  finding to pursue first inside the loop.
- **Generate real trajectories against Vulhub** (already downloaded): run the actual
  tools via MCP against lab containers, capture the traces. Grounded beats synthetic;
  quality ≫ quantity (thousands of correct traces > 700K flat pairs).

**Loop → tooling/data map:**

| Loop phase | Tools (MCP) | Knowledge | Learned decision |
|---|---|---|---|
| 1 Recon | subfinder, amass, theHarvester | — | scope expansion |
| 2 Scan/Enum | nmap, httpx, nuclei | tool docs | service→version extraction |
| 3 Vuln analysis | nuclei + **RAG** | enriched CVE store, KEV/EPSS | match + rank, cut false positives |
| 4 Exploitation | metasploit, sqlmap | exploitdb/PoC from store | pick + adapt exploit |
| 5 Post-exploit | impacket, custom | MITRE ATT&CK | escalate / pivot / lateral |
| 6 Report/retest | — | GHSA fixed_versions | finding + remediation write-up |

This loop *is* Phase 6; Phases 3 (fine-tune) and 4 (RAG) exist to serve it.

---

## Folder Structure

```
model/
├── README.md                    ← this file
├── Makefile                     ← phased build runner (make help)
├── setup.sh                     ← convenience wrapper: Phase 0 + venv activate
├── scripts/                     ← one script per phase + shared lib.sh
│   ├── lib.sh                   ← shared helpers (logging, venv, tool checks)
│   ├── phase0_env.sh … phase10_serve.sh
│
├── data/
│   ├── raw/
│   │   ├── cve/                 ← NVD JSON feeds, ExploitDB, GHSA
│   │   ├── tools/               ← nmap/nuclei/burp docs, NSE scripts
│   │   ├── books/               ← OWASP guides, HackTricks, NIST docs
│   │   └── exploits/            ← PoC code, metasploit modules
│   ├── processed/
│   │   ├── cve/<year>/          ← enriched per-CVE store (Phase 1.5) — backbone
│   │   ├── rag/                 ← retrieval corpora + index (Phase 4)
│   │   │   ├── cve_corpus.jsonl        ← ~402K CVE retrieval docs
│   │   │   ├── knowledge_corpus.jsonl  ← ~31K technique/tool/guide docs
│   │   │   └── chroma/                 ← persistent ChromaDB (collections: cve, knowledge)
│   │   ├── trajectories/        ← fine-tune agent trajectories (synthetic.jsonl, live.jsonl)
│   │   └── *.jsonl              ← legacy flat per-source sets (knowledge converters)
│   └── embeddings/              ← pre-computed vectors for RAG
│
├── training/
│   ├── configs/                 ← axolotl YAML configs
│   ├── scripts/
│   │   ├── trajectory_schema.py        ← agent tool surface + system prompt + validate
│   │   ├── gen_trajectories.py         ← synthetic grounded trajectories (Vulhub + CVE)
│   │   └── gen_trajectories_vulhub.py  ← gold live trajectories (real tools, Docker)
│   └── checkpoints/             ← model weights (gitignored)
│
├── rag/
│   ├── build_corpus.py           ← enriched CVE store → cve_corpus.jsonl
│   ├── build_knowledge_corpus.py ← tools/techniques/guides → knowledge_corpus.jsonl
│   ├── build_index.py            ← embed corpora → chroma/ (build | query | stats)
│   └── indexer/                  ← (reserved) extra embed/index helpers
│
├── agent/
│   ├── tools/                   ← tool definitions (nmap, nuclei, httpx...)
│   ├── prompts/                 ← system prompts, few-shot examples
│   └── workflows/               ← recon, scan, verify pipeline code
│
├── verification/
│   ├── code_templates/          ← exploit/verify code skeletons per vuln class
│   └── sandbox/                 ← isolated execution env for generated code
│
├── eval/
│   ├── benchmarks/              ← CTF problems, CVE Q&A test sets
│   └── results/                 ← eval scores per model version
│
├── serve/
│   ├── api/                     ← FastAPI wrapper around model
│   └── ui/                      ← Open WebUI config or custom chat UI
│
├── feedback/
│   ├── confirmed/               ← verified true positives → training data
│   ├── false_positives/         ← wrong findings → negative training data
│   └── training_queue/          ← staged examples for next fine-tune run
│
└── logs/
    └── agent_runs/              ← full agent run logs for analysis
```

---

## Build System

The build is split into per-phase scripts (`scripts/phaseN_*.sh`) driven by a `Makefile`, so no single setup script bloats up. Each phase is idempotent and runnable on its own or chained.

```bash
make help            # list targets + show which phases are done
make phase0          # run one phase (auto-runs prerequisites first)
make all             # run every phase in order (stops at first unimplemented)
make redo-phase3     # force a single phase to re-run
make clean-state     # forget progress markers (keeps venv/data)

source setup.sh      # shortcut: run Phase 0 AND activate the venv in your shell
```

- **Shared helpers** live in `scripts/lib.sh` (logging, venv detect, `check_tool`, state markers) — phases source it, no duplication.
- **Progress** is tracked by marker files in `.state/` (gitignored). A phase re-runs only when forced (`redo-`/`clean-state`) or its script changes.
- **Ordering** is encoded as Make dependencies: `phase2` needs `phase1` needs `phase0`. Phases 0–5 are implemented; 6–10 are stubs (they exit non-zero so `make all` stops honestly rather than faking progress).

---

## Full Roadmap Checklist

### Phase 0 — Environment Setup
- [x] Install Ollama for local model serving
- [x] Pull base model: `ollama pull hf.co/NousResearch/Hermes-3-Llama-3.1-8B-GGUF` (default, already local; DeepHat-V1-7B + qwen3.5 also present as fallback/upgrade)
- [x] Install Python 3.11+ venv (3.12.16)
- [x] Install core deps: `pip install transformers datasets chromadb sentence-transformers langchain fastapi` (training libs peft/trl/axolotl are Linux/CUDA-only — out of scope for this Mac build; see Phase 3 MLX)
- [x] Install security tools: nmap, nuclei, httpx, subfinder, dnsx, masscan, nikto (auto brew-installed by `make phase0`; `INSTALL_TOOLS=0` to skip)
  - ⚠️ **httpx name collision:** pip's `httpx` (transitive dep of chromadb/langchain) installs a `.venv/bin/httpx` CLI that shadows the ProjectDiscovery `httpx` recon tool when the venv is active. The agent's tool executor MUST call the recon tool by absolute path (`/opt/homebrew/bin/httpx`), not bare `httpx`. Verify with `which -a httpx`.
- [x] Set up Docker for sandboxed tool execution (daemon running); `make phase0`
  pre-pulls the agent's runner images (metasploit, sqlmap, alpine — names from
  `agent/runner.py`) so Phase 5 never blocks on a download. `AGENT_SKIP_IMAGE_PULL=1` to skip
- [x] Extended Mac tools auto-installed by `make phase0` (sqlmap, ffuf, gobuster, amass, feroxbuster, rustscan) — brew-installs any missing (idempotent; `INSTALL_TOOLS=0` to skip). Their docs feed Phase 1
- [x] Full offensive toolchain — **19 verified Docker images** pre-pulled by `make phase0`
  (registry in `agent/runner.py` `TOOL_IMAGES`; set `AGENT_SKIP_TOOLCHAIN_PULL=1` to skip the
  multi-GB set). Covers recon (masscan, theHarvester, dnstwist), web (whatweb, nikto), AD/exploit
  (impacket, netexec, hydra), cloud/SAST (trivy, prowler, checkov, syft, grype, semgrep, gitleaks,
  trufflehog), OSINT (phoneinfoga, sherlock), yara. Driven headless via `runner.run_in_container`.
  Excluded by design: GUI (Maltego/BloodHound), interactive RE (Ghidra/radare2/IDA/Frida/angr),
  GPU (hashcat), interactive forensics (Volatility/binwalk), routersploit (no stable image).
  *(Wiring each as a first-class agent tool — schema + dispatch branch — is follow-up.)*
- [x] Verify GPU access: MPS True (torch 2.14.1)
  ```bash
  # macOS Apple Silicon (MPS)
  python -c "import torch; print('MPS:', torch.backends.mps.is_available())"
  # Linux CUDA
  python -c "import torch; print('CUDA:', torch.cuda.is_available(), torch.version.cuda)"
  ```

---

### Phase 1 — Data Collection

Automated by `scripts/phase1_data.sh` (idempotent, resumable). Scope is additive: `smoke ⊂ core ⊂ full`.

```bash
SCOPE=smoke make phase1     # tiny: NIST PDF + nmap docs — validate plumbing
SCOPE=core  make phase1     # git-clone sources, no tokens (several GB)
make phase1                 # SCOPE=full (default): core + NVD + GHSA + ATT&CK
# Tokens: read from .env.local automatically (GITHUB_TOKEN required for full, NVD_API_KEY optional)
# Bound big pulls while testing: NVD_MAX=4000 GHSA_MAX=2 make phase1
```
Everything lands in `data/raw/` (gitignored); `data/raw/MANIFEST.txt` lists sources + sizes.

#### CVE Data
- [x] NVD CVE feed — API 2.0 paginator (`fetch_nvd.py`, uses `NVD_API_KEY`) → `data/raw/cve/nvd/`
- [x] ExploitDB (`git clone --depth 1`) → `data/raw/exploits/exploitdb`
- [x] GitHub Advisory DB — REST paginator, reviewed + malware (unreviewed skipped: NVD duplicate, no package data), one-time pull with per-type `.complete` marker (`fetch_ghsa.py`, needs `GITHUB_TOKEN`) → `data/raw/cve/ghsa/<type>/`
- [x] Vulhub (environment context) → `data/raw/exploits/vulhub`
- [x] MITRE ATT&CK STIX (enterprise-attack.json) → `data/raw/cve/mitre/`
- [x] CVE PoC repos (trickest/cve) → `data/raw/exploits/trickest-cve`
- [x] **CISA KEV** catalog — actively-exploited flag, single JSON, no token → `data/raw/cve/kev/` (feeds `exploitation.known_exploited` + `ransomware` in Phase 1.5)
- [x] **EPSS** scores — exploit-probability per CVE, FIRST.org gz CSV → `data/raw/cve/epss/` (adds the `epss` field in Phase 1.5)
- [x] *(evaluated — skip)* aggregated HF datasets — **~100% redundant** with our store
  (see [Additional datasets](#additional-datasets-evaluated) for the overlap analysis)

#### Tool Documentation
- [x] nmap man page + local NSE scripts → `data/raw/tools/nmap/`
- [x] nuclei-templates → `data/raw/tools/nuclei-templates`
- [x] Metasploit framework (modules/docs, `--depth 1`) → `data/raw/tools/metasploit`
- [ ] burpsuite extension API docs — **manual** (no clean fetch; add to `data/raw/tools/burp/`)
- [x] additional tool docs (sqlmap, ffuf, gobuster, subfinder, httpx, amass) — `--help` + man captured → `data/raw/tools/<tool>/` (needs the tools installed; `INSTALL_TOOLS=1 make phase0`. Execution still via MCP, Phase 5)
- [x] HackTricks (repo markdown) → `data/raw/books/hacktricks`

#### Books / Guides
- [x] OWASP Testing Guide — WSTG repo markdown (cleaner than PDF) → `data/raw/books/wstg`
- [x] HackTricks (repo clone, not recursive scrape) → `data/raw/books/hacktricks`
- [x] NIST SP 800-115 (PDF) → `data/raw/books/nist-sp-800-115.pdf`
- [x] PayloadsAllTheThings → `data/raw/books/PayloadsAllTheThings`
- [x] SecLists (`--depth 1`) → `data/raw/tools/seclists`
- [ ] CTF writeups (CTFtime / 0xdf / ippsec) — **manual/TODO** (varied sources, no single feed)

---

### Phase 1.5 — Enrich (per-CVE structured store)

`make enrich` (`scripts/phase1_5_enrich.sh` → `enrich_cve.py`) joins every source
on CVE id into one structured record per CVE, sharded by year:

```
data/processed/cve/<year>/CVE-YYYY-N.json      # ~402K records
data/processed/cve/STATS.txt                   # source-coverage counts
```
Idempotent per year (`.done` markers; `FORCE=1 make redo-phase1_5` to rebuild).
NVD is the spine; GHSA/ExploitDB/trickest/nuclei enrich it. MITRE ATT&CK does not
map to CVEs, so it stays a Phase 2 knowledge source. ~207K records get 2+ sources.

**Why this step:** NVD alone only teaches *what* a CVE is (detection 8%,
remediation 4%, exploit 1% of records). Joining puts what + exploit + detect +
remediate on one record, so Phase 2 can render sharp, skill-specific examples
instead of 400K near-identical "describe this CVE" pairs.

**Record schema** (fields chosen for what a security agent needs):

| Field | Source | Agent use |
|---|---|---|
| `description`, `severity`, `weaknesses` | NVD | triage / explain |
| `affected[]` (ecosystem, range, fixed) | GHSA | "am I vulnerable?" |
| `remediation.fixed_versions`, `patch_refs` | GHSA + NVD | "how do I fix it?" |
| `exploitation.exploitdb[]`, `poc_repos[]` | ExploitDB, trickest | offensive / PoC |
| `detection.nuclei_templates[]` | nuclei | scanning / defense |
| `references[]` (deduped) | NVD | follow-up |
| `sources[]` | all | provenance / confidence |

**Cleanups folded in:** English description only; reserved/rejected dropped
(~25K); reference URLs deduped (were dup in 43% of CVEs); trickest's NVD-copy
prose dropped (PoC links kept).

**Threat-intel fields (now populated):** `exploitation.known_exploited` + `ransomware`
← CISA KEV; `epss` {score, percentile} ← FIRST EPSS. These answer "is it *actually*
exploited / how likely" — high-signal for agent triage and prioritization.

---

### Phase 2 — Data Processing

Automated by `scripts/phase2_process.sh` (`make phase2`). Per-source converters
emit Alpaca JSONL to `data/processed/<source>.jsonl`, then `merge_split.py`
dedups across sources, caps, shuffles and splits 95/5. Each converter is
idempotent (skips when its output exists; `FORCE=1` or `make redo-phase2` to rebuild).

```bash
make phase2                              # run all converters + merge + split
NVD_MIN_CVSS=7 make redo-phase2          # keep only high-severity CVEs
SOURCE_CAP=60000 make redo-phase2        # cap per source so NVD can't dominate
```
Tunables: `NVD_MIN_CVSS`, `NVD_YEAR_FROM` (trim CVE long tail), `GHSA_MALWARE_MAX`
(cap malware boilerplate, default 5000), `SOURCE_CAP`, `VAL_FRAC`, `SEED`.
Counts land in `data/processed/STATS.txt`.

- [x] CVE → JSONL converter (`convert_nvd.py`: desc + CWE + CVSS + refs) → ~402K
- [x] GHSA → JSONL converter (`convert_ghsa.py`: reviewed package Q/A + capped malware) → ~41K
- [x] Tool-doc → JSONL converter (`convert_tools.py`: nuclei + metasploit + nmap) → ~15K
- [x] MITRE ATT&CK → JSONL converter (`convert_mitre.py`: technique + detect/mitigate) → ~0.7K
- [x] Deduplicate across all datasets (shared normalized-text hash in `jsonl_lib.py`)
- [x] Quality filter: drop outputs < 100 chars + mostly-non-text (`jsonl_lib.is_quality`)
- [x] Split train/val: 95/5 (`merge_split.py`, seeded)
- [x] Validate JSONL format (phase script asserts keys on every line)
- [x] Exploit converter (`convert_exploits.py`: ExploitDB code + trickest PoC links) → ~231K
- [x] Book-text converter (`convert_books.py`: wstg / hacktricks / PaTT markdown + NIST PDF, chunked) → ~11K
- [x] Target: 100K+ min / 500K ideal — ~701K at defaults (no cap)

> **⚠️ Role change (see [Agent Architecture](#agent-architecture--skill-vs-knowledge)).**
> The flat per-source JSONL below is **knowledge**, headed for **RAG** (Phase 4),
> **not** direct fine-tuning. Fine-tuning now trains on **agent trajectories**
> (Phase 3), not 700K "describe this CVE" pairs. The CVE converters
> (`convert_nvd/ghsa/exploits`) are superseded by the enriched store (Phase 1.5)
> → RAG corpus; the knowledge converters (`convert_tools/books/mitre`) still feed
> both RAG and few-shot. `SOURCE_CAP` balancing matters only if you still render a
> flat SFT set.

**Two sources dominate at defaults:** NVD (~402K CVE descriptions) and exploits
(~231K, of which ~185K are trickest-cve = NVD description + PoC repo links).
Together that's ~90% CVE-description-shaped text — the strongest reason the CVE
corpus belongs in **RAG**, not weights. If you do render a flat set, rebalance with
`SOURCE_CAP` (e.g. `SOURCE_CAP=40000 make redo-phase2` → ~146K evenly split).

**Training format (Alpaca-style):**
```jsonl
{"instruction": "Analyze CVE-2021-44228 and provide detection method", "input": "", "output": "Log4Shell — JNDI injection in Log4j 2.0-2.14.1..."}
{"instruction": "Write nmap command to detect SMB vulnerabilities on 10.0.0.0/24", "input": "", "output": "nmap -p 445 --script smb-vuln* -v 10.0.0.0/24"}
```

---

### Phase 3 — Fine-Tuning

> **Train on trajectories, not flat Q/A** (see [Agent Architecture](#agent-architecture--skill-vs-knowledge)).
> The fine-tune objective is the *loop* — tool-calling, output interpretation,
> planning, prioritization — in ReAct / function-calling format. Facts come from
> RAG at inference, not weights.

- [x] Trajectory schema → `training/scripts/trajectory_schema.py` — shared agent tool
  surface (6 function-calling tools: **run_tool** (single recon/scan/enum surface —
  httpx/nmap/nuclei/masscan/nikto/whatweb/netexec + OSINT/image scanners),
  **cve_lookup**, **knowledge_lookup**, run_exploit, run_command, write_report), the
  6-phase system prompt, ChatML message builders, and a structural `validate()`.
- [x] Trajectory dataset → `data/processed/trajectories/*.jsonl` (multi-turn tool-use traces)
  - [x] `training/scripts/gen_trajectories.py` — **synthetic, grounded**: joins each
    Vulhub lab (real exploit payload + ports) with its enriched CVE record and emits a
    full 6-phase episode; tool outputs templated from real data, the analysis turn
    returns the same intel the RAG index would. **332 episodes, 264 CVE-grounded, no Docker.**
  - [x] `training/scripts/gen_trajectories_vulhub.py` — **gold, live**: `docker compose up`
    each lab, runs real nmap/nuclei/curl + the real RAG index for the analysis turn,
    tears down. Opt-in (`--run`); plan-only by default. Grounded > synthetic.
  - [x] Quality filter: every trajectory passes `validate()` before write; ids deduped.
  - [x] Convert trajectories → MLX `text` format — `training/scripts/trajectories_to_mlx.py`
    (Hermes-3 ChatML + `<tool_call>`/`<tool_response>`; 290 train + 42 valid)
  - [x] Run the LoRA fine-tune (MLX) — trained on `mlx-community/Hermes-3-Llama-3.1-8B-4bit`,
    400 iters, loss 0.27→0.19; **v2** at `--max-seq-length 2560` is the default
    (`training/checkpoints/pentest-lora-v2`), v1 kept. Smoke-tested: emits valid tool calls
- [x] Verify loss drops + full run complete (MLX, 400 iters, val 0.243)
- [ ] Formal before/after eval of the adapter → **Phase 9** (CVE Q&A, Vulhub detection rate)
- [ ] *(optional, for serving)* convert adapter+base → GGUF for Ollama → **Phase 10**
- [ ] *(alt path, Linux/CUDA only — not used on this Mac build)* axolotl QLoRA config +
  `merge-lora`; kept in the skeleton below for a cloud-GPU move

**macOS Apple Silicon (M1/M2/M3/M4) — MLX is the primary path for this build.**
`make phase3` builds the trajectories and renders them to the MLX dataset
(`training/scripts/trajectories_to_mlx.py` → `data/processed/mlx/{train,valid}.jsonl`,
Hermes-3 ChatML `text` format). Then LoRA-tune the pre-quantized 4-bit model:
```bash
# LoRA fine-tune on Mac (no CUDA needed) — 4-bit model, ~4.5GB download
python -m mlx_lm.lora \
  --model mlx-community/Hermes-3-Llama-3.1-8B-4bit \
  --train \
  --data data/processed/mlx \
  --iters 400 \
  --batch-size 1 \
  --num-layers 8 \
  --save-every 100 \
  --adapter-path training/checkpoints/pentest-lora

# Inference with adapter
python -m mlx_lm.generate \
  --model mlx-community/Hermes-3-Llama-3.1-8B-4bit \
  --adapter-path training/checkpoints/pentest-lora \
  --prompt "Pentest http://10.10.14.7:8080 running struts2."
```

**axolotl config skeleton — Linux/CUDA only, out of scope for the Mac build.** Keep for later if you move to a cloud GPU (RunPod/Lambda); on Mac use the MLX path above.
```yaml
# training/configs/security-7b-qlora.yaml
base_model: NousResearch/Hermes-3-Llama-3.1-8B
model_type: LlamaForCausalLM
tokenizer_type: LlamaTokenizer
load_in_4bit: true
adapter: qlora
lora_r: 16
lora_alpha: 32
lora_dropout: 0.05
lora_target_modules: [q_proj, v_proj, k_proj, o_proj]
datasets:
  - path: data/processed/train.jsonl
    type: alpaca
val_set_size: 0.05
sequence_len: 4096
micro_batch_size: 2
gradient_accumulation_steps: 4
num_epochs: 3
learning_rate: 0.0002
output_dir: training/checkpoints/security-7b-v1
```

---

### Phase 4 — RAG Pipeline

RAG is the agent's **knowledge layer** (see [Agent Architecture](#agent-architecture--skill-vs-knowledge)).
Built in two stages: **corpus** (`rag/build_corpus.py`) renders sources into
retrieval docs with metadata; **index** (`rag/build_index.py`) embeds them.

Run the whole phase with `make phase4` (builds both corpora, then embeds both
collections). Each step is idempotent — `FORCE=1` rebuilds.

- [x] Corpus builder: enriched CVE store → `data/processed/rag/cve_corpus.jsonl`
  (~402K docs; self-contained text + metadata: cvss, severity, kev, epss, cwes,
  ecosystems, has_exploit, has_detection) — `rag/build_corpus.py`
- [x] Corpus builder: knowledge sources → `data/processed/rag/knowledge_corpus.jsonl`
  (~31K docs — MITRE ATT&CK techniques, nuclei detections, metasploit modules,
  nmap NSE, testing guides; CVE ids cross-linked in metadata) — `rag/build_knowledge_corpus.py`
- [x] Index: embed both corpora into one persistent ChromaDB (collections `cve`
  + `knowledge`), metadata flattened for filtering — `rag/build_index.py build`
- [x] Retrieval function: `rag/build_index.py query` → top-K; **filterable by
  KEV/min-CVSS/severity/year**; `stats` for coverage. Model `all-MiniLM-L6-v2`, cosine.
- [x] Integrate into agent context injection — `agent/dispatch.py`'s `cve_lookup`
  / `knowledge_lookup` handlers query this store live during the loop (Phase 5)
- [ ] Periodic re-index cron (NVD/KEV/EPSS update daily)

```bash
# after `make phase4` (or the two build_index calls), smoke-test retrieval:
.venv/bin/python -I rag/build_index.py query data/processed/rag/chroma "log4j rce 2021" --k 3
.venv/bin/python -I rag/build_index.py query data/processed/rag/chroma \
    "actively exploited critical rce" --kev --min-cvss 9
.venv/bin/python -I rag/build_index.py query data/processed/rag/chroma \
    "ognl injection struts" --collection knowledge      # metasploit/nuclei/guides
.venv/bin/python -I rag/build_index.py stats data/processed/rag/chroma
```

```python
# rag/indexer/embed_cves.py skeleton
from chromadb import PersistentClient
from sentence_transformers import SentenceTransformer

client = PersistentClient(path="rag/vectordb")
collection = client.get_or_create_collection("cves")
model = SentenceTransformer("all-MiniLM-L6-v2")

def index_cve(cve_id, description, cvss, cwe, affected):
    embedding = model.encode(f"{cve_id} {description}")
    collection.add(
        ids=[cve_id],
        embeddings=[embedding.tolist()],
        documents=[description],
        metadatas=[{"cvss": cvss, "cwe": cwe, "affected": affected}]
    )
```

---

### Phase 5 — Agent + Tool Use

> **Tooling strategy — train for judgment, execute via MCP+Docker.**
> Training (Phase 2/3) teaches the model *which* tool to use, the methodology,
> and how to read output — not exact flags to recite. Execution happens through
> **Dockerized MCP servers** (e.g. `Pentest-mcp`, `mcp-security-hub`) that expose
> tools like nmap/nuclei with a live schema. The model reasons; MCP runs the tool
> and returns real results. Prefer MCP+Docker over hand-rolled subprocess wrappers:
> most offensive tools (CrackMapExec, impacket, BloodHound, pwntools) are
> Linux-only, so containerizing avoids polluting the Mac host and keeps runs
> reproducible and sandboxed. Wrap a tool yourself only when no solid MCP server
> exists. The subprocess example below is the fallback pattern for that case.
>
> **Wordlists are a runtime resource, not training data.** SecLists (collected in
> Phase 1, ~2.5 GB) is mounted into the tool containers and referenced by path
> (`ffuf -w`, `hydra -P`, nuclei); it is deliberately **not** fed into Phase 2
> JSONL — raw payload lists teach the model nothing and only add noise.

Current runtime: `agent/dispatch.py` (tool-dispatch layer) + `agent/loop.py`
(model driver). Run with `python -I agent/loop.py --target <IP> [--active]`;
`make phase5` sanity-checks the pieces and prints usage. Findings → `feedback/findings.jsonl`.

- [x] Tool schemas defined — `training/scripts/trajectory_schema.py` (6 tools:
  **run_tool** (unified recon/scan/enum: httpx/nmap/nuclei on host +
  masscan/nikto/whatweb/netexec/OSINT/image scanners in containers),
  cve_lookup, knowledge_lookup, run_exploit, run_command, write_report); single
  source of truth for prompt, training + dispatch. One surface = no tool-name ambiguity
- [x] Tool executor with timeout + output handling — `agent/dispatch.py`;
  handlers never raise (errors become tool-responses)
- [x] Scope + safety enforced in code: strict single-host canonicalization,
  `--active` gate for exploitation, argv-only exec (no shell) — verified against
  command-injection / SSRF / scope-expansion
- [x] System prompt with tool definitions — rendered by `trajectories_to_mlx.render_system`
- [x] Tool-call loop: LLM → `<tool_call>` → dispatch → `<tool_response>` → LLM —
  `agent/loop.py`, verified end-to-end against the fine-tuned adapter
- [x] Single-tool calls verified (`python -I agent/dispatch.py <tool> <json>`)
- [x] Dockerized tool runner — `agent/runner.py`: ephemeral hardened containers
  (`--rm`, pids/mem/cpu limits, network-scoped), argv-only (no shell). Wired into
  dispatch: `run_exploit` method=`sqlmap`/`metasploit` + `run_command` sessions.
  sqlmap RCE/file flags refused by default; metasploit RHOSTS pinned to the
  single in-scope host; images configurable via env (MSF_IMAGE/SQLMAP_IMAGE/
  AGENT_DOCKER_NETWORK). Seam (`run_in_container`) ready for an MCP backend.
- [x] **`run_tool`** — 11 containerized tools callable by the model via one
  spec-driven handler (`runner.TOOL_SPECS`), each a FIXED argv (deny-by-default):
  scoped to the in-scope host — masscan, nikto, whatweb, netexec; external
  (active-mode) — theharvester, dnstwist, sherlock (OSINT), trivy, grype, syft,
  trufflehog (image/git scan). Target validated per input kind (host/url/domain/
  username/image-ref/git-url); amd64-only images run `--platform linux/amd64`.
  *Not wired (reason):* mount-needing tools (semgrep/gitleaks/checkov/yara) — a
  model-chosen host mount is a path-traversal/secret risk; cred/complex tools
  (prowler/impacket/hydra); phoneinfoga (crashes under qemu emulation). These
  stay runnable via `run_in_container` for an operator.
- [ ] Mount SecLists into tool containers as a shared volume (wordlist resource)
- [ ] Sandboxed code runner (Docker) for generated exploit code
- [ ] Multi-tool chain against a live Vulhub lab (real target, `--active`)

**Tool schema example:**
```python
# agent/tools/nmap.py
NMAP_TOOL = {
    "type": "function",
    "function": {
        "name": "run_nmap",
        "description": "Run nmap port scan. Use for host discovery, port scanning, service detection.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP, hostname, or CIDR range"},
                "flags": {"type": "string", "description": "nmap flags", "default": "-sV -sC --top-ports 1000"}
            },
            "required": ["target"]
        }
    }
}

def execute_nmap(target: str, flags: str = "-sV -sC --top-ports 1000") -> str:
    import subprocess
    result = subprocess.run(
        ["nmap"] + flags.split() + [target, "-oX", "-"],
        capture_output=True, text=True, timeout=300
    )
    return result.stdout[:10000]  # truncate for context window
```

---

### Phase 6 — Recon → Vuln → Verify Pipeline

The pipeline **is** the agent loop (`agent/loop.py`) + the Phase 7 verifier;
`make phase6` checks the pieces and prints how to run an engagement.

- [x] Recon → scan → enum workflow — the loop drives `run_tool` (httpx/nmap/nuclei/…)
- [x] Vuln scan — nuclei via `run_tool`; the model picks follow-ups from its output
- [x] LLM analysis step — `cve_lookup`/`knowledge_lookup` (RAG) before exploitation
- [x] Verification step — `agent/verify.py` runs at the end of every loop (Phase 7)
- [x] Report generator — structured JSON + markdown per engagement →
  `feedback/reports/<target>_<ts>.{json,md}`; findings routed to verdict buckets
- [x] Tested on a local Vulhub lab — the live struts2 run produced a CONFIRMED
  RCE finding end-to-end (see Phase 5)

**Pipeline flow:**
```
scope.txt
    ↓ subfinder + dnsx        → subdomains.txt
    ↓ masscan + nmap          → open_ports.json
    ↓ httpx                   → live_hosts.json
    ↓ LLM analysis            → attack_surface.json
    ↓ nuclei (selected tmpl)  → raw_findings.json
    ↓ LLM triage              → triaged_findings.json
    ↓ verification agent      → confirmed_findings.json
    ↓ report agent            → report.md
```

---

### Phase 7 — Verification + Code Generation

- [x] Finding triage — `agent/verify.py` `classify_finding()`. The evidence field
  is model-authored from target-controlled output, so it is **never trusted as
  proof**: default verdict is `needs_review`; `false_positive` only when evidence
  is empty or the whole string is a trusted runner-error token; **`confirmed`
  requires `attested=True`** (an out-of-band re-test, not model text). Fields are
  sanitized before report/persist so a target can't forge verdict markers. Runs
  automatically at loop end.
- [x] Label outcome + route — findings go to `feedback/{confirmed,needs_review,
  false_positives}/` for Phase 8; structured report in `feedback/reports/`.
- [x] Verifier — two tiers, because in-band proof is forgeable by an adversarial
  target (which could compute `a*b` from the request, or reflect a token) and
  findings feed training data:
  - **OOB confirmation (sound)** — `verify.oob_probe()` makes the target call out
    to a collaborator (`curl <token>.$AGENT_OOB_HOST`); `oob_confirmed()` checks
    the collaborator's log. Only an executing host initiates the callback, and the
    token can't be derived from the request. This is the ONLY path to `confirmed`
    (via the trusted `attested_idx`, never model data). Needs a collaborator
    (interactsh / Burp Collaborator / self-hosted) via `AGENT_OOB_HOST`+`AGENT_OOB_LOG`.
  - **In-band signal (advisory)** — `rce_probe()`/`inband_rce_signal()` re-fire
    `expr <a> + <b>` and check the computed sum on an output line. Reproduces the
    RCE for the operator but **never confirms** (derivable from the request).
- [ ] Generalize beyond `cmd=`-style RCE (SQLi/LFI/SSRF nonce probes); reusable
  PoC templates in `verification/code_templates/` keyed by CVE/class

**Verification prompt pattern:**
```
System: You are a vulnerability verification specialist.
Given a potential finding, you will:
1. Check if a verification script exists in the template library
2. If not, write a minimal verification script (Python or curl)
3. Analyze the execution result to confirm or deny the finding
4. Never execute destructive payloads — read-only verification only

Finding: {nuclei_output}
Service: {httpx_fingerprint}
CVE: {cve_id if known}

Available templates: {list_templates()}
Action: verify this finding
```

**Sandboxed code execution:**
```python
# verification/sandbox/runner.py
import docker
import tempfile

def run_verification_code(code: str, target: str, timeout: int = 30) -> str:
    client = docker.from_env()
    with tempfile.NamedTemporaryFile(suffix=".py", mode="w") as f:
        f.write(code)
        f.flush()
        result = client.containers.run(
            "python:3.11-slim",
            command=f"python /code/verify.py {target}",
            volumes={f.name: {"bind": "/code/verify.py", "mode": "ro"}},
            network_mode="host",  # change to isolated net for prod
            remove=True,
            timeout=timeout,
            mem_limit="256m"
        )
    return result.decode()
```

---

### Phase 8 — Self-Improving Loop

The model learns from its own outputs. Confirmed findings become training data. False positives teach it what NOT to do.

**Loop design:**
```
Agent runs scan
    ↓
Generates finding + verification
    ↓
Verification executed → result
    ↓
Human reviews (or auto-labels high-confidence)
    ↓
confirmed/ or false_positives/ folder
    ↓
Weekly: training_queue/ populated from confirmed findings
    ↓
Monthly (or 500+ new examples): trigger fine-tune run
    ↓
New model version deployed → loop continues
```

Run with `make phase8` (after a human has approved findings). It is **gated on
human/OOB trust** — only approved outcomes train the model — and **eval-gated** —
a new adapter is promoted only if it doesn't regress.

- [x] Feedback collector — every `loop.py` engagement saves its full trajectory +
  classified report to `feedback/runs/<ts>.json`; the verifier routes findings to
  `feedback/{confirmed,needs_review,false_positives}/`
- [x] Trust gate (prevents self-poisoning) — `training/scripts/approve_findings.py`:
  a human (or an OOB attestation) approves/rejects `needs_review` findings →
  `feedback/decisions.jsonl`. The agent **cannot** self-approve. **Only approved
  outcomes become positive training signal.**
- [x] Training example generator — `build_feedback_dataset.py`: renders approved
  engagements to MLX ChatML from the **typed trajectory** `loop.py` persists
  (tool calls captured as validated `{tool, arguments}` at parse time, never
  re-parsed from text). `render_typed` constructs the only `<tool_call>` from a
  registry-checked name + a recursively control-token-stripped args dict; all
  attacker-controlled text (thought/tool/user) lands in content positions,
  stripped of every delimiter — so no attacker bytes can form ChatML structure.
  **Mixed with the full base set**, capped at `MAX_FEEDBACK_FRAC` (anti-collapse);
  refuses below `--min-new` approvals
- [x] Retrain trigger + versioning — `phase8_feedback.sh`: retrains `pentest-lora-v{N+1}`
- [x] Eval gate — planning eval current vs candidate; promotes (writes `CURRENT`,
  which `loop.py` reads) **only if it doesn't regress**, else discards
- [ ] Negative-signal trajectories from rejected findings (teach restraint) —
  currently rejected findings are recorded but not yet synthesized into corrections
- [ ] Per-version metric tracking (FP rate / confirmed rate over time)

**Self-improvement data format:**
```jsonl
// Positive: model found real vuln
{"instruction": "Analyze nuclei output for target apache/2.4.49", "input": "[nuclei output]", "output": "CVE-2021-41773 confirmed. Path traversal verified via GET /cgi-bin/.%2e/%2e%2e/etc/passwd returning /root:/x:0:0..."}

// Negative: model was wrong, teach correction
{"instruction": "Analyze nuclei output for target nginx/1.18", "input": "[nuclei output]", "output": "False positive. Nuclei flagged CVE-2021-XXXX but verification returned 403, not vulnerable response. Reason: WAF blocking, not vulnerable path."}
```

- [ ] Set feedback loop cadence: daily collection, weekly review, monthly retrain
- [ ] Add metric tracking: `eval/results/metrics.json` per model version

---

### Phase 9 — Evaluation

Automated by `scripts/phase9_eval.sh` (`make phase9` / `python scripts/run_phase.py phase9`) → `eval/run_eval.py`. Results merge into `eval/results/metrics.json` with per-version `history[]`.

- [x] Retrieval eval: 269 Vulhub description→CVE queries (dense vs hybrid FTS5+RRF) + exact CVE-ID lookup recall@1
- [x] Behavioral planning eval: varied-host first-action recon, safe-scope restraint, multi-turn RAG/scan discipline, benign/patched FP restraint (deterministic `temp=0.0`, cross-platform backend)
- [x] Per-version metric tracking: `eval/results/metrics.json` merges tracks and appends `history[]`
- [x] Multi-model benchmark framework (`eval/benchmark/`): tests across **all Vulhub labs**, **DVWA**, **OWASP Juice Shop**, **WebGoat**, **VAmPI**, **Mutillidae II**, **bWAPP**, **DVNA**, **benign control containers** (for False Positive Rate), and custom/VulnHub VMs (`eval/benchmarks/suites.json`). Compares baseline vs our adapter vs any Ollama / HF / OpenAI-compatible extra models, generates `COMPARISON_REPORT.md` (% success, Δ vs baseline, per-suite & per-vuln-class breakdowns, and automated "where it struggled" failure taxonomy), and exports sanitized `teacher_wins.jsonl`, `hard_cases.jsonl`, and `preference_pairs.jsonl` for future retraining (`eval/benchmark/export_training.py`).

---

### Phase 10 — Serving

Automated by `scripts/phase10_serve.sh` (`make phase10` / `python scripts/run_phase.py phase10`) → `serve/api/main.py`.

- [x] FastAPI wrapper: `serve/api/main.py` (`GET /health`, `POST /rag/query`, `POST /agent/scan`, `GET /agent/scans/{job_id}`, `GET /feedback/pending`, `POST /feedback/decide`)
- [x] Auth guard: `AGENT_API_KEY` Bearer/header auth; refuses non-localhost binding without `AGENT_API_KEY`
- [x] Open WebUI compose: `serve/ui/docker-compose.openwebui.yml`
- [ ] Optional GGUF/vLLM high-throughput export for multi-user deployments

---

## Key Dependencies

```bash
# AI/ML (Mac core)
pip install transformers datasets accelerate
pip install chromadb sentence-transformers langchain openai
pip install mlx mlx-lm                      # Apple Silicon training/inference

# Training (Linux/CUDA only — cloud GPU, not Mac)
# pip install peft trl axolotl bitsandbytes

# Agent/API
pip install fastapi uvicorn pydantic docker requests

# Data processing
pip install unstructured pypdf beautifulsoup4 scrapy

# Security tools (system)
brew install nmap masscan httpx nuclei subfinder dnsx nikto
# or: go install github.com/projectdiscovery/...
```

### Recommended toolchain (by category)

Deliberately split: the **execution layer** runs these (preferably via Dockerized
MCP, see Phase 5), the **training layer** only learns *when/why* to reach for them.
Tools already collected as docs in Phase 1 are marked ✓; the rest are candidates
to add as the agent's capability grows.

| Category | Tools |
|---|---|
| Recon / scanning | nmap ✓, masscan, RustScan, subfinder, amass, theHarvester, dnstwist |
| Web | Burp Suite, sqlmap, ffuf, feroxbuster, gobuster, nuclei ✓, nikto, whatweb |
| Exploitation | Metasploit ✓, impacket, pwntools, RouterSploit |
| Reverse engineering | Ghidra, radare2/Cutter, IDA Free, Frida, angr |
| Active Directory | BloodHound, CrackMapExec, Certipy, pypykatz |
| Cloud / container | Trivy, Prowler, Checkov, Syft/Grype |
| OSINT | Maltego, sherlock, holehe, phoneinfoga |
| Supply chain / SAST | Semgrep, Gitleaks/TruffleHog |
| Passwords / forensics | Hashcat, John, Hydra, binwalk, Volatility 3, YARA |
| Wordlists | SecLists ✓ (runtime input, mounted — not training data) |

**MCP execution servers:** `Pentest-mcp`, `mcp-security-hub` — Dockerized MCP that
expose many of the above to the agent with a live schema (preferred over native
installs; most tools here are Linux-only).

**Docker mega-toolchains** (alternative to per-tool installs): T3MP3ST, Ghostwire,
pwndocker.

### Additional datasets (evaluated)

Overlap measured against our store: **402,626 CVEs — 85% with CWE, 32% with an
exploit link (24,946 ExploitDB), EPSS on 99.95%, nuclei on 4,754, KEV 1,782.**
Verdict: **skip all** — the obvious HF sets are fully redundant, and the
complementary ones add narrow fields at a high join cost for a web-app agent.

| Dataset | Size | Overlap vs our store | Verdict |
|---|---|---|---|
| `stasvinokur/cve-and-cwe-dataset-1999-2025` | ~281K | **~100%** — it *is* NVD CVE↔CWE; we already take CWE from NVD (85% covered) | **skip** (zero new signal) |
| `darkknight25/Exploit_Database_Dataset` | ExploitDB repack | **~100%** — same upstream as our `files_exploits.csv` (24,946 linked) | **skip** (duplicate) |
| Secure Chain Open Dataset | ~270K vuln / ~260K exploit | partial — adds package dependency/exploit graph, different schema | low ROI — heavy join, supply-chain-specific |
| OSSVul (NVD + GitHub commits/PRs) | — | marginal — fix-commit/PR links; we already capture `patch_refs` from NVD refs | marginal |
| BinPool (binary CVEs) | — | out of domain — binary-level, not web-app pentest | **skip** |
| CyberAlert-25 | — | alert feed, not CVE enrichment | **skip** |

**Why skip:** our NVD + GHSA + ExploitDB + trickest + nuclei + KEV + EPSS join
already covers identification, exploitation, detection, remediation and
prioritization. Ingesting Secure Chain / OSSVul would mean fetching GBs, parsing
a new schema, joining by CVE id, extending `enrich_cve.py`, then re-enriching all
402K records + rebuilding corpus/index — roughly a day's work for a few niche
fields. Revisit only if the agent's scope expands to supply-chain / binary CVEs.

**Already closed** (were the real gaps): CISA **KEV** (actively-exploited) and
**EPSS** (exploit-probability) — both ingested in Phase 1 and joined in Phase 1.5.

---

## Resources

- NVD Data Feeds: https://nvd.nist.gov/vuln/data-feeds
- Nuclei Templates: https://github.com/projectdiscovery/nuclei-templates
- Axolotl (fine-tuning): https://github.com/axolotl-ai-cloud/axolotl
- Vulhub (lab targets): https://github.com/vulhub/vulhub
- HackTricks: https://book.hacktricks.xyz
- PayloadsAllTheThings: https://github.com/swisskyrepo/PayloadsAllTheThings
- Open WebUI: https://github.com/open-webui/open-webui
- Hermes-3 (uncensored): https://huggingface.co/NousResearch/Hermes-3-Llama-3.1-8B
- Dolphin (uncensored): https://huggingface.co/cognitivecomputations
- CISA KEV feed: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- EPSS scores: https://www.first.org/epss/
- SecLists: https://github.com/danielmiessler/SecLists
- Pentest-mcp / mcp-security-hub (MCP tool servers)
- CTFtime (events + write-ups): https://ctftime.org
- Learning: Web App Hacker's Handbook, Bug Bounty Bootcamp, The Hacker Playbook 3

---

## Notes

- Always test against systems you own or have explicit written authorization to test
- Sandbox code execution (Docker) before running any generated scripts
- Version every fine-tuned model before deploying — rollback if metrics drop
- Self-improvement loop requires human review until false positive rate < 10%
