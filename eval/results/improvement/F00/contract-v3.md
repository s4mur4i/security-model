# F00 — Development Contract (revision v3, supersedes v2)

Task ID: `F00`. Owner: lead/integrator. Date frozen: 2026-12-05.
Git baseline: `fe7064aab54c8d9161ef52b4520ad33e46e939c7`.
Plan source: `dramatic_lift_improvement_plan.md` v2.1 §4/F00.

v2 was reviewed **FAIL** (abbreviated hashes, broken §2.3 reference, over-stated closures).
v3 uses FULL SHA256 digests, repairs references, and corrects the C01–C05 dispositions.
This is a **recording** of the current state; it is not a claim of dataset independence or
containment validation.

## 1. Intent

**Research-only.** No deployment profile → DEPLOYMENT BLOCKED. Live activity is authorized-
scope lab only and remains **prohibited** until F00a PASS.

## 2. Frozen cohort (adapter-weight identities; base/tokenizer unpinned)

Freeze scope is **adapter weights only**. Base/tokenizer revisions and the exported
quantized artifacts are NOT pinned by digest (HF mutable; disclosed limitation).

| Role | Model | Adapter SHA256 (`adapter_model.safetensors`) | Adapter config SHA256 |
|---|---|---|---|
| **Incumbent** | `pentest-lora-v11` (Hermes-3-8B, Q5_K_M) | `0731A7B7FC0CE41B464E51AF80C89A02964B67DF2163BEFA25891916FAFC0AC1` | `5A290F72557EF39D5478EF1B3A233E77128B1B92185C987667F841FEE53D3A0B` |
| Candidate | `hermes4-14b-v1` (Hermes-4-14B, Q4_K_M) | `355D5922A2E4818074A29C09AA791E97931BE021DE5666C26B4ECF55C782B7F6` | `02C16553CEAB1270FFFC7F9F994D1E7743B8401A9ACAD158357C098C99BD0EF9` |
| Raw reference | `base` (Hermes-3-8B) | — | — |
| Frontier teacher (ref) | `openrouter:qwen/qwen3-coder`, `openrouter:openai/gpt-4.1-mini` | hosted | — |

## 3. Frozen metric version M2

`eval/benchmark/scorer.py` SHA256 `89233C1D6DBC6B542B7FF216362671BBA98053AE3DD347ADEDEFD1D5EA69B651`.
Trial fields include `success`, `service_identified`, `cve_matched`, `vuln_class_matched`,
`finding_reported`, `asserted_reported`, `detection_passed`, `evidence_grounded`,
`unsupported_assertion`, `verified_confirmed`, `false_positive`, `struggles`.
F01 changes (word-boundary class matching; asserted-only CVE/class; CVE success requires
grounding; `unsupported_assertion`) make M2 a **scoring-version change** — historical traces
must be rescored and labeled as such.

## 4. Data partitions (full SHA256 manifest)

| Partition | Path | SHA256 |
|---|---|---|
| SFT train | `data/processed/mlx/train.jsonl` | `CF0BA0075DF9DD34616F06E78628F3DC6055E2CD841DBA080FAD51C8397A22A7` |
| SFT valid | `data/processed/mlx/valid.jsonl` | `49E814CA70CBA2001F92D15BA6B65D0B04DFF7142B256C334CD8F9D233960168` |
| SRFT+RFT train | `data/processed/mlx_rft/train.jsonl` | `2A2E0BE25BE83225478D905E4E99E69876B0906D174FD3A6FE2E9D973130C3E8` |
| SRFT+RFT valid | `data/processed/mlx_rft/valid.jsonl` | `49E814CA70CBA2001F92D15BA6B65D0B04DFF7142B256C334CD8F9D233960168` |
| Synthetic vulhub | `data/processed/trajectories/synthetic.jsonl` | `7108C12CB4D787BA2B9C587A19938C8887F2B7C69D66AB3E56EA9E65923BAEA1` |
| Synthetic webapp | `data/processed/trajectories/webapp_synthetic.jsonl` | `06DC6B370EE44C9E8C28E39CD102837D01300A9C83F1B15CF8DE8EC07C805CAD` |
| Synthetic vwad | `data/processed/trajectories/vwad_synthetic.jsonl` | `590F06018E269E30C47F37DB8BF258DF95E3BBE15FFB2B8E5B22B6503F004916` |
| Development suite (20 targets) | `eval/benchmarks/suites.json` | `03AD8FC2D8E4BB34773A9A032359F33FBD437C097BED65FDD0B13B2C8871321C` |
| VWAD suite | `eval/benchmarks/vwad_suites.json` | `9FC39DAD9F8FACDB4234D4F063D941CD17DC4035A36DCC2F040A3D45EA439252` |
| Sealed final (F14) | — | **NOT DESIGNATED** (OPEN: ≥60 vulnerable + benign) |

## 5. Known contamination (recorded; independence NOT claimed)

1. Synthetic trajectories derive from `data/raw/exploits/{vulhub,owasp,vwad}` — the same
   lineage as the development benchmark targets.
2. Frontier teacher wins derive from live benchmark runs on the development inventory and
   inherit its lineage; their optimization use is governed by
   `dramatic_lift_improvement_plan.md` §2.3 (data permissions/holdout lifecycle).

The transitive leakage-group graph and the independence check are **OPEN** (F00 deliverable);
no train/dev/test independence is asserted until that is completed and verified.

## 6. Scope / containment (F00a)

**F00a NOT RUN**; live launches not authorized. Static controls (single-host scope, same-host
redirects, scoped-tool network segregation, external-tool allowlists) are recorded but NOT
validated. Unestablished: port/protocol/operation manifest, DNS-rebinding resistance, target
egress, evaluator evidence isolation, inert boundary tests.

## 7. Budget — UNSET (blocks paid/hosted runs).

## 8. Critic route

Cross-family: `openai/gpt-6-astra` via OpenRouter (repo `OPENROUTER_API_KEY`), runner
`eval/results/improvement/_tools/critic_call.py`. Same-family `deepseek-v4-pro` for
procedural re-verification only.

## 9. Statistical design — OPEN (custodian deliverable: leakage_group / task_stratum /
inference_cluster + paired fixed-sample analysis).

## 10. C01–C05 disposition (corrected)

| Finding | Disposition |
|---|---|
| C01 mutable identities | **PARTIAL** — adapter weights + configs pinned by full SHA256; base/tokenizer + quantized artifacts unpinned (disclosed) |
| C02 denominators / run-IDs | **PARTIAL** — historical performance figures are EXCLUDED from admissible evidence until run IDs/denominators are attached; M2 rescoring labeled separately |
| C03 partition independence | **PARTIAL** — full dataset hashes recorded; independence NOT claimed (transitive leakage graph OPEN) |
| C04 containment overclaim | **RESOLVED** — wording narrowed in §6 |
| C05 status/provenance | **ADDRESSED** — see `STATUS.md` (cross-doc consistency not yet independently verified) |
