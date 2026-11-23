# Commands

Quick reference for running, testing, and driving the autonomous pentest agent.

All Python runs through the project venv with `-I` (isolated — no stray
`sys.path`/env injection from the CWD). From the repo root:

```bash
PY=.venv/bin/python        # used throughout below
```

---

## 1. Build / phases

The build is staged `phase0 … phase10`, chained by stamp markers in `.state/`.
Make only re-runs a phase whose marker is missing or older than its script.

```bash
make help            # list targets
make list            # show which phases are done
make all             # run every phase in order (stops at first unimplemented)
make phase5          # run one phase (and any earlier phase not yet done)
make redo-phase6     # force a single phase to re-run
make clean-state     # forget all progress markers (keeps venv + data), then `make all`
```

Phases 9 and 10 are intentional stubs (`exit 1`), so `make all` stops at
phase9 by design — that is not a failure.

---

## 2. Tests / sanity checks

There is **no pytest suite**. "Tests" here are deterministic checks that need
no live target:

```bash
# Re-run a phase's sanity check (imports, wiring, a read-only tool call):
make redo-phase5           # dispatch layer + cve_lookup smoke, adapter present
make redo-phase6           # pipeline modules import OK

# Exercise one tool by hand, no model in the loop:
$PY -I agent/dispatch.py cve_lookup '{"query":"log4shell jndi"}'
$PY -I agent/dispatch.py run_tool '{"tool":"httpx","target":"127.0.0.1"}' --target 127.0.0.1

# Evaluation harness (Phase 9 logic; retrieval track needs no model):
$PY -I eval/run_eval.py retrieval                      # RAG recall@k, deterministic
$PY -I eval/run_eval.py planning --adapters pentest-lora-v4 --n 8
$PY -I eval/run_eval.py all

# Offline verification of a findings file (no scanning):
$PY -I agent/verify.py feedback/findings.jsonl <target>
```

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

## 5. Adapters

`agent/loop.py` loads the adapter named in `training/checkpoints/CURRENT`, or
falls back to `pentest-lora-v4` if that file is absent. Available:
`pentest-lora`, `-v2`, `-v3`, `-v4`.

---

## 6. Common env knobs

| Var | Purpose | Default |
|---|---|---|
| `AGENT_DOCKER_NETWORK` | network scoped tools attach to | `bridge` |
| `AGENT_EXT_NETWORK` | network for external (OSINT/image) tools | `bridge` |
| `AGENT_OOB_HOST` / `AGENT_OOB_LOG` | out-of-band confirmation channel | unset |
| `AGENT_OSINT_DOMAINS` | allowlist for OSINT tool targets | unset |
| `AGENT_GIT_HOSTS` | allowlist for git-source tools | unset |
| `AGENT_IMAGE_REGISTRIES` | allowlist for image-scan tools | unset |
| `MIN_NEW` | min approved trajectories before a Phase 8 retrain | `1` |
