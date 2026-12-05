# F00 — Development Contract (revision v1)

Task ID: `F00`. Owner: lead/integrator. Date frozen: 2026-12-05.
Git baseline: `2a5e7af` ("Phase D: CPU merge fix for 14B GGUF export, Hermes-4-14B eval & live benchmark docs").
Plan source: `dramatic_lift_improvement_plan.md` v2.1 §4/F00.

## 0. Amendment 1 — cross-family critic review (2026-12-05)

Independent cross-family critic **GPT-6 Astra** (`openai/gpt-6-astra`, reasoning high)
reviewed this contract + the re-verification record and issued:

- **Document readiness: FAIL** — not yet acceptable as the frozen governing contract.
- **Re-verification substance: INCONCLUSIVE** — core defects plausible, but several
  claims overstated.

Full record: `eval/results/improvement/F00/review-gpt6astra-v1.md`. The required remedies
below are **accepted**; `contract-v2` will incorporate them. This v1 remains a draft and
must not be treated as frozen until a v2 passes review.

| Finding (severity) | Disposition |
|---|---|
| C01 (high) — "exact" cohort identities are mutable labels, not hashes | ACCEPTED — v2 must pin base/tokenizer revisions, adapter/export hashes, and resolve the `CURRENT` pointer into the manifest |
| C02 (high) — performance figures lack denominators/run IDs; final-size wording differs (≥60-target vs ≥60 vulnerable + benign) | ACCEPTED — v2 labels historical figures "unverified" and reconciles the inventory wording |
| C03 (high) — zero-leakage split is reported, not evidenced (no dataset hashes/lineage) | ACCEPTED — v2 must attach dataset manifests/overlap audit, or qualify as reported |
| C04 (high) — containment conclusion overstates host-level protections | ACCEPTED — F00a static review already corrected; v2 narrows §7 wording |
| C05 (low) — status/provenance reconciliation | ACCEPTED — done in `STATUS.md` and `FINDINGS-REVERIFICATION.md` |
| R01–R07 (per-finding narrowing) | ACCEPTED — overstatements corrected in `FINDINGS-REVERIFICATION.md` |

Specialist Q-IDs opened by the critic (smallest discriminating tests recorded in the
review): Q-F00-01 metrics/statistics, Q-F00-02 oracle attribution, Q-F00-03 tool protocol,
Q-F00-04 retrieval, Q-F00-05 training data, Q-F00-06 containment, Q-F00-07 experimental design.

---

This contract freezes what is **known and verified** and marks what is **still open**.
It is the integrator's draft; independent critique of this contract (and of the split /
statistical design it must eventually contain) is still required before any experiment
that consumes it.

## 1. Intent

**Research-only.** No operational deployment is intended or authorized. There is no
`deployment_profile` (F00 §4 / plan §2.2 "Research promotion versus deployment"), so any
future operational deployment is **DEPLOYMENT BLOCKED** until the human project owner
supplies one. All live activity is authorized-scope lab assessment only.

## 2. Frozen cohort (exact identities)

| Role | Model | Base / quantization | Notes |
|---|---|---|---|
| **Incumbent** | `pentest-lora-v11` | `NousResearch/Hermes-3-Llama-3.1-8B`, LoRA, Q5_K_M (5.34 GB) | `training/checkpoints/CURRENT` (gitignored pointer) |
| Candidate (experimental) | `hermes4-14b-v1` | `NousResearch/Hermes-4-14B` (Apache 2.0), LoRA, Q4_K_M (8.38 GiB) | 75% Service ID, 5.6% Verified, but 11/20 `loop_stall`; v2 fixes queued |
| Raw reference | `base` | Hermes-3-8B (untrained) | — |
| Frontier teacher (reference only) | `openrouter:qwen/qwen3-coder` | hosted | not a promotion candidate |
| Frontier teacher (reference only) | `openrouter:openai/gpt-4.1-mini` | hosted | not a promotion candidate |

Superseded lineage (for provenance, not for comparison): `pentest-lora-v4/v5/v6/v6-dpo/
v7/v8/v9/v10` — see `docs/CURRENT-STATE.md` "Model lineage".

## 3. Frozen metric version (M1)

Frozen at `eval/benchmark/scorer.py` @ `2a5e7af`. Primary trial fields:
`success`, `service_identified`, `cve_matched`, `vuln_class_matched`,
`finding_reported`, `verified_confirmed`, `false_positive`, `steps`, `elapsed_sec`,
`struggles` (taxonomy). Aggregates: `success_pct`, `vuln_success_pct`,
`service_id_pct`, `cve_or_class_pct`, `detection_pct`, `avg_vuln_coverage_pct`,
`confirmed_pct`, `verified_exploit_pct`, `false_positive_pct`, `benign_trials`,
`avg_steps`, `avg_elapsed_sec`, plus `head_to_head` vs baseline.

**Known M1 defects (to be corrected by F01, then re-frozen as M2):**
- `cve_matched` is computed over `combined_report_text`, which includes the model's own
  final assistant text and reported findings — a bare CVE mention (not a supported
  finding) can set `cve_matched`/`cve_or_class_pct`/`detection_pct`.
- `evidence_grounded` short-circuits to `True` when `verified_confirmed or cve_matched`,
  i.e. a CVE-string match alone is treated as sufficient grounding without tool-output
  support — the "CVE/class-string shortcut to proof" that F01 must remove.
- `success`/`finding_reported` still mixes "reported a finding" with "verified the
  finding" (verified is separate but not required for CVE-target success).
- No distinct `RVS` vs `VTS` split, no explicit "unsupported assertion" flag, no
  informational-vs-asserted distinction (all F01 scope).

Metric version id: `M1@2a5e7af`. After F01, freeze `M2` and re-score archived traces
where they exist.

## 4. Data partitions (frozen status)

| Partition | Location | Status |
|---|---|---|
| Training | `data/processed/trajectories/` (synthetic), `data/processed/mlx_rft/` (SRFT + sanitized frontier RFT: 1614 train / 244 valid), `data/processed/mlx/` | active |
| Development | 20-target live suite: 7 OWASP + 2 benign controls + 11 Vulhub (see `eval/benchmarks/suites.json`) | active |
| Development-validation | held-out MLX/SRFT `valid` split | active |
| Sealed final (F14) | **NOT DESIGNATED** | **OPEN** — no sealed inventory exists yet (goal: ≥60 vulnerable targets across ≥6 strata + a separate benign set) |

## 5. Known contamination (recorded; F00 must close)

1. Synthetic trajectories derive from `data/raw/exploits/{vulhub,owasp,vwad}` — the same
   lineage as the development benchmark targets. `v11` used a zero-entity-leakage split,
   but the transitive leakage-group manifest is not yet written.
2. Frontier teacher wins derive from live benchmark runs on the development inventory and
   inherit its lineage (§2.3 governs any optimization use).

## 6. Statistical design / leakage groups / strata / inference clusters

**OPEN.** The formal `leakage_group` (transitive application/CVE/template lineage),
`task_stratum` (vuln/workflow class), and `inference_cluster` definitions, plus the
paired fixed-sample analysis contract, are the custodian's blocking deliverable and have
not been authored. No final L2 experiment may start until they are frozen and
independently accepted.

Initial stratum proposal (for discussion, not yet frozen): `sql-injection`,
`command-injection/RCE`, `deserialization`, `path-traversal/LFI`, `auth-bypass`,
`SSRF`, plus a separate benign set.

## 7. Scope / containment (F00a)

**NOT RUN.** Approved lab destination/address/port/operation manifest is not yet frozen.
Known isolation facts (to be verified by F00a): Docker-compartmentalized targets,
`LocalOOBServer` for OOB attestation, `host.docker.internal` for target→host loopback,
`EngagementState` scope tracking, scoped `http_request` with same-host redirects.

## 8. Budget

**UNSET.** Blocks paid API usage (openrouter teachers, GPT-6 Astra critic, any hosted
evaluation). Local resources available: RTX 4090 (24 GB VRAM), Docker Desktop (host CLI
works; not reachable from a process-confined agent subprocess — live benchmark must run
in a normal terminal). No dollar/GPU-hour cap is registered; none may be assumed.

## 9. Critic / reviewer route (honest)

- Preferred: `openrouter` / `openai/gpt-6-astra`, reasoning high → **NOT AUTHORIZED this
  session**. Cross-family critique is **BLOCKED**.
- Available: `deepseek-account/deepseek-v4-pro` (high/max) → procedural-separation only,
  same family as the implementer. Must be labeled "procedural, not cross-family".
- A gate whose acceptance requires an independent different-family critic remains
  **BLOCKED** until the human enables a different-family route and budget.

## 10. Rollback & ownership

- Baseline commit `2a5e7af` is the rollback point for any code change in this program.
- Evaluation custodian owns metric/task/split manifests and the statistical design;
  the implementer does not write labels or scoring state.
- Human owner owns: budget authorization, deployment profile, and any scope/hardware
  decision (per plan §1.4 escalation policy).
