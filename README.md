# Security LLM — Build Roadmap

Local security-focused LLM agent with recon, vuln detection, verification, and self-improvement loop.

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
│   ├── processed/               ← cleaned JSONL training files
│   └── embeddings/              ← pre-computed vectors for RAG
│
├── training/
│   ├── configs/                 ← axolotl YAML configs
│   ├── scripts/                 ← data prep, training launch scripts
│   └── checkpoints/             ← model weights (gitignored)
│
├── rag/
│   ├── vectordb/                ← ChromaDB persistent storage
│   └── indexer/                 ← scripts to embed + index data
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
- **Ordering** is encoded as Make dependencies: `phase2` needs `phase1` needs `phase0`. Phases 1–10 are stubs until implemented (they exit non-zero so `make all` stops honestly rather than faking progress).

---

## Full Roadmap Checklist

### Phase 0 — Environment Setup
- [x] Install Ollama for local model serving
- [x] Pull base model: `ollama pull hf.co/NousResearch/Hermes-3-Llama-3.1-8B-GGUF` (default, already local; DeepHat-V1-7B + qwen3.5 also present as fallback/upgrade)
- [x] Install Python 3.11+ venv (3.12.16)
- [x] Install core deps: `pip install transformers datasets chromadb sentence-transformers langchain fastapi` (training libs peft/trl/axolotl are Linux/CUDA-only — out of scope for this Mac build; see Phase 3 MLX)
- [x] Install security tools: nmap, nuclei, httpx, subfinder, dnsx, masscan, nikto
  - ⚠️ **httpx name collision:** pip's `httpx` (transitive dep of chromadb/langchain) installs a `.venv/bin/httpx` CLI that shadows the ProjectDiscovery `httpx` recon tool when the venv is active. The agent's tool executor MUST call the recon tool by absolute path (`/opt/homebrew/bin/httpx`), not bare `httpx`. Verify with `which -a httpx`.
- [x] Set up Docker for sandboxed code execution (daemon running)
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
# Tokens (optional, for full): export GITHUB_TOKEN=…  NVD_API_KEY=…
# Bound big pulls while testing: NVD_MAX=4000 GHSA_MAX=2 make phase1
```
Everything lands in `data/raw/` (gitignored); `data/raw/MANIFEST.txt` lists sources + sizes.

#### CVE Data
- [x] NVD CVE feed — API 2.0 paginator (`fetch_nvd.py`, uses `NVD_API_KEY`) → `data/raw/cve/nvd/`
- [x] ExploitDB (`git clone --depth 1`) → `data/raw/exploits/exploitdb`
- [x] GitHub Advisory DB — GraphQL paginator (`fetch_ghsa.py`, uses `GITHUB_TOKEN`) → `data/raw/cve/ghsa/`
- [x] Vulhub (environment context) → `data/raw/exploits/vulhub`
- [x] MITRE ATT&CK STIX (enterprise-attack.json) → `data/raw/cve/mitre/`
- [x] CVE PoC repos (trickest/cve) → `data/raw/exploits/trickest-cve`

#### Tool Documentation
- [x] nmap man page + local NSE scripts → `data/raw/tools/nmap/`
- [x] nuclei-templates → `data/raw/tools/nuclei-templates`
- [x] Metasploit framework (modules/docs, `--depth 1`) → `data/raw/tools/metasploit`
- [ ] burpsuite extension API docs — **manual** (no clean fetch; add to `data/raw/tools/burp/`)
- [x] HackTricks (repo markdown) → `data/raw/books/hacktricks`

#### Books / Guides
- [x] OWASP Testing Guide — WSTG repo markdown (cleaner than PDF) → `data/raw/books/wstg`
- [x] HackTricks (repo clone, not recursive scrape) → `data/raw/books/hacktricks`
- [x] NIST SP 800-115 (PDF) → `data/raw/books/nist-sp-800-115.pdf`
- [x] PayloadsAllTheThings → `data/raw/books/PayloadsAllTheThings`
- [x] SecLists (`--depth 1`) → `data/raw/tools/seclists`
- [ ] CTF writeups (CTFtime / 0xdf / ippsec) — **manual/TODO** (varied sources, no single feed)

---

### Phase 2 — Data Processing

- [ ] Write CVE → JSONL converter (instruction/output pairs)
- [ ] Write tool-doc → JSONL converter (command examples with context)
- [ ] Write book-text → JSONL converter (chunk + format)
- [ ] Deduplicate across all datasets
- [ ] Quality filter: remove short/low-quality examples (< 100 chars output)
- [ ] Split train/val: 95/5
- [ ] Target: 100K+ examples minimum, 500K ideal
- [ ] Validate JSONL format: `python -c "import json; [json.loads(l) for l in open('train.jsonl')]"`

**Training format (Alpaca-style):**
```jsonl
{"instruction": "Analyze CVE-2021-44228 and provide detection method", "input": "", "output": "Log4Shell — JNDI injection in Log4j 2.0-2.14.1..."}
{"instruction": "Write nmap command to detect SMB vulnerabilities on 10.0.0.0/24", "input": "", "output": "nmap -p 445 --script smb-vuln* -v 10.0.0.0/24"}
```

---

### Phase 3 — Fine-Tuning

- [ ] Write axolotl config: `training/configs/security-7b-qlora.yaml`
- [ ] Test run: 100 steps on small batch, verify loss drops
- [ ] Full training run (~10-20 hours on 2x A100 for 7B)
- [ ] Export merged weights: `axolotl merge-lora`
- [ ] Convert to GGUF for Ollama: `llama.cpp/convert.py`
- [ ] Push quantized version to Ollama local registry
- [ ] Run eval benchmarks before/after to measure improvement

**macOS Apple Silicon (M1/M2/M3/M4) — MLX is the primary path for this build:**
```bash
# Convert model to MLX format + quantize
python -m mlx_lm.convert \
  --hf-path NousResearch/Hermes-3-Llama-3.1-8B \
  --mlx-path training/checkpoints/hermes-mlx \
  --quantize --q-bits 4

# LoRA fine-tune on Mac (no CUDA needed)
python -m mlx_lm.lora \
  --model training/checkpoints/hermes-mlx \
  --train \
  --data data/processed/ \
  --iters 1000 \
  --batch-size 4 \
  --lora-layers 16 \
  --adapter-path training/checkpoints/security-lora

# Inference with adapter
python -m mlx_lm.generate \
  --model training/checkpoints/hermes-mlx \
  --adapter-path training/checkpoints/security-lora \
  --prompt "Analyze CVE-2021-44228"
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

- [ ] Write CVE embedder: embed all CVEs into ChromaDB with metadata (CVSS, CWE, affected products)
- [ ] Write tool-docs embedder: index all tool docs + nuclei templates
- [ ] Write retrieval function: given query, return top-K relevant chunks
- [ ] Test retrieval accuracy: "CVE for Apache Log4j RCE 2021" → returns CVE-2021-44228
- [ ] Integrate into agent context injection
- [ ] Set up periodic re-index cron (NVD updates daily)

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

- [ ] Define tool schemas (nmap, nuclei, httpx, subfinder, curl, python_exec)
- [ ] Write tool executor (subprocess wrapper with timeout + output truncation)
- [ ] Write sandboxed code runner (Docker container for generated exploit code)
- [ ] Build system prompt with tool definitions
- [ ] Implement tool call loop: LLM → tool call → result → LLM → next step
- [ ] Test single-tool calls work correctly
- [ ] Test multi-tool chain: subfinder → httpx → nuclei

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

- [ ] Write recon workflow: subdomain enum → port scan → service fingerprint → HTTP probe
- [ ] Write vuln scan workflow: select nuclei templates based on discovered services → run scans
- [ ] Write LLM analysis step: model analyzes scan results, identifies likely vulns
- [ ] Write verification step (see Phase 7)
- [ ] Write report generator: structured JSON output per finding
- [ ] Test full pipeline on local lab (Vulhub Docker targets)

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

- [ ] Build verification prompt: model receives raw finding + service info → decides real or false positive
- [ ] Build code-check step: model searches `verification/code_templates/` for existing PoC for this CVE/vuln class
- [ ] Build code-gen step: if no template found, model writes verification script (Python/curl/etc.)
- [ ] Build sandboxed executor: runs generated code in Docker container against target
- [ ] Capture execution result → feed back to model for confirmation
- [ ] Label outcome: confirmed / false_positive / needs_manual_review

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

- [ ] Write feedback collector: saves agent run + outcome to `feedback/`
- [ ] Write training example generator: converts confirmed findings → JSONL pairs
- [ ] Write false positive pairs: teach model what it got wrong + why
- [ ] Write trigger script: when queue > N examples, kick off fine-tune
- [ ] Version model checkpoints: `security-llm-v1`, `v2`, etc.
- [ ] Track metrics: false positive rate, confirmed rate per model version
- [ ] Write eval suite: fixed test set of known vulns in lab → check model still finds them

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

- [ ] Build CVE Q&A eval: 500 CVE questions with known answers → measure accuracy
- [ ] Build recon eval: lab targets with known services → measure discovery rate
- [ ] Build vuln detection eval: Vulhub containers with known CVEs → measure detection rate
- [ ] Build false positive eval: patched/safe services → measure false positive rate
- [ ] Compare v1 vs v2 vs base model on all metrics
- [ ] Track: precision, recall, false positive rate per vuln class

---

### Phase 10 — Serving

- [ ] Serve model via Ollama locally: `ollama serve`
- [ ] Or vLLM for higher throughput: `vllm serve model/path --port 8000`
- [ ] Wrap in FastAPI: `serve/api/main.py`
- [ ] Connect Open WebUI for chat interface: `docker run -d -p 3000:8080 ghcr.io/open-webui/open-webui`
- [ ] Add auth if exposing beyond localhost
- [ ] Set up agent endpoint: POST `/agent/scan` → runs full pipeline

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

---

## Notes

- Always test against systems you own or have explicit written authorization to test
- Sandbox code execution (Docker) before running any generated scripts
- Version every fine-tuned model before deploying — rollback if metrics drop
- Self-improvement loop requires human review until false positive rate < 10%
