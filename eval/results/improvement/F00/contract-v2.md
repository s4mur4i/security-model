# F00 — Development Contract (revision v2, supersedes v1)

Task ID: `F00`. Owner: lead/integrator. Date frozen: 2026-12-05.
Git baseline: `fe7064aab54c8d9161ef52b4520ad33e46e939c7`.
Plan source: `dramatic_lift_improvement_plan.md` v2.1 §4/F00.

v1 received a cross-family **FAIL (document readiness)** from GPT-6 Astra (C01–C05). v2
incorporates the remedies: exact artifact identities are pinned by SHA256, historical
figures are labeled, partition lineage is recorded, containment wording is narrowed, and
the metric version is re-frozen post-F01.

## 1. Intent

**Research-only.** No operational deployment profile exists → deployment is DEPLOYMENT
BLOCKED. All live activity is authorized-scope lab assessment only.

## 2. Frozen cohort (exact identities, SHA256)

| Role | Model | Base / quantization | Adapter identity (SHA256 of adapter_model.safetensors) |
|---|---|---|---|
| **Incumbent** | `pentest-lora-v11` | `NousResearch/Hermes-3-Llama-3.1-8B`, Q5_K_M (5.34 GB) | `0731A7B7FC0CE41B464E51AF80C89A02964B67DF2163BEFA25891916FAFC0AC1` |
| Candidate | `hermes4-14b-v1` | `NousResearch/Hermes-4-14B` (Apache 2.0), Q4_K_M (8.38 GiB) | `355D5922A2E4818074A29C09AA791E97931BE021DE5666C26B4ECF55C782B7F6` |
| Raw reference | `base` | Hermes-3-8B untrained | — |
| Frontier teacher (ref) | `openrouter:qwen/qwen3-coder` | hosted | — |
| Frontier teacher (ref) | `openrouter:openai/gpt-4.1-mini` | hosted | — |

`adapter_config.json` hashes: v11 `5A290F72…D3A0B`; hermes4-14b-v1 `02C16553…D0EF9`.
Base/tokenizer revisions are NOT pinned by hash (HF mutable) — disclosed as a limitation;
resolve `CURRENT` (`pentest-lora-v11`) into the manifest, not the gitignored pointer.

## 3. Frozen metric version M2 (post-F01)

`eval/benchmark/scorer.py` @ `fe7064a`. Trial fields now include: `success`,
`service_identified`, `cve_matched`, `vuln_class_matched`, `finding_reported`,
`asserted_reported`, `detection_passed`, `evidence_grounded`, `unsupported_assertion`,
`verified_confirmed`, `false_positive`, `struggles`.

F01 changes that define M2 (scoring-version change; rescore historical traces):
- word-boundary class matching; `cve_matched`/`vuln_class_matched` over asserted findings.
- CVE-target `success`/`detection_passed` require `cve_matched AND (grounded OR verified)`.
- `unsupported_assertion` (trial-level) + `evidence_grounded` returned.

## 4. Data partitions (frozen manifest, SHA256)

| Partition | Location | SHA256 (file) |
|---|---|---|
| Training (SFT) | `data/processed/mlx/train.jsonl` | `CF0BA007…22A7` |
| Dev-validation (SFT) | `data/processed/mlx/valid.jsonl` | `49E814CA…0168` |
| Training (SRFT+RFT) | `data/processed/mlx_rft/train.jsonl` | `2A2E0BE2…C3E8` |
| Dev-validation (SRFT+RFT) | `data/processed/mlx_rft/valid.jsonl` | `49E814CA…0168` (== SFT valid) |
| Synthetic vulhub | `data/processed/trajectories/synthetic.jsonl` | `7108C12C…AEA1` |
| Synthetic webapp | `data/processed/trajectories/webapp_synthetic.jsonl` | `06DC6B37…5CAD` |
| Synthetic vwad | `data/processed/trajectories/vwad_synthetic.jsonl` | `590F0601…4916` |
| Development (live) | 20 targets: 7 OWASP + 2 benign + 11 Vulhub | `eval/benchmarks/suites.json` |
| Sealed final (F14) | **NOT DESIGNATED** | OPEN (≥60 vulnerable + benign) |

## 5. Known contamination (recorded)

1. Synthetic trajectories derive from `data/raw/exploits/{vulhub,owasp,vwad}` — the same
   lineage as the development benchmark targets. The zero-entity-leakage split exists but a
   transitive leakage-group manifest is still pending (F00 deliverable, OPEN).
2. Frontier teacher wins (`data/processed/trajectories/benchmark_*/`, blended into
   `mlx_rft/`) derive from live benchmark runs on the development inventory (§2.3 governs).

## 6. Scope / containment (F00a) — narrowed

**F00a NOT RUN** (no live target launch authorized). Verified static controls: single-host
`scope_url`/`scope_host`, same-host-only redirects, scoped-tool network segregation,
OSINT/image/git allowlists (unset by default → must be set or tools disabled). NOT yet
established: port/protocol/operation manifest, DNS-rebinding resistance, target egress,
evaluator evidence isolation, inert boundary tests.

## 7. Budget

**UNSET** (blocks paid openrouter/hosted usage). Local: RTX 4090 (24 GB), Docker Desktop
(host CLI only; not reachable from process-confined agent subprocess).

## 8. Critic route (honest)

Cross-family critic: `openai/gpt-6-astra` via OpenRouter (repo `OPENROUTER_API_KEY`),
runner `eval/results/improvement/_tools/critic_call.py`. 14 reviews issued so far
(≈ $3.97). Same-family `deepseek-v4-pro` subagents used for procedural re-verification only.

## 9. Statistical design / leakage groups / strata / inference clusters

**OPEN.** The custodian's blocking deliverable (leakage_group / task_stratum /
inference_cluster + paired fixed-sample analysis) is not yet authored. Initial stratum
proposal: sql-injection, command-injection/RCE, deserialization, path-traversal/LFI,
auth-bypass, SSRF + separate benign set.

## 10. C01–C05 disposition (v1 review)

| Finding | Disposition |
|---|---|
| C01 mutable identities | RESOLVED — SHA256 pinned (base/tokenizer revisions disclosed as unpinned) |
| C02 denominators / run-IDs / wording | PARTIAL — figures labeled "historical, unverified"; run-IDs still pending a live rerun; final-size wording reconciled |
| C03 partition independence | PARTIAL — manifest hashes + lineage recorded; transitive leakage-group graph still OPEN |
| C04 containment overclaim | RESOLVED — narrowed in §6 |
| C05 status/provenance | RESOLVED — `STATUS.md` + this doc |
