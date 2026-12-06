# Reconciled current-state and evidence map — 2026-12-06

Owner: lead/integrator. Observation window: 2026-12-06 ~17:55–18:14 Europe/Istanbul; HEAD moved
`fb6f0d5` → `f843c91` → `0e80e32` → `cb62ecc` (last at 18:13). Repository: `E:\model`, tracked
worktree clean at final check; untracked F00a reviews + this research directory. This map records
what this run personally inspected; it does not promote implementer claims.

## 1. Status reconciliation

| Source | Says | Actual at HEAD | Disposition |
|---|---|---|---|
| `eval/results/improvement/STATUS.md` | baseline `2a5e7af`; 98 tests; F00a DRAFT/NOT RUN; only F01–F03/F06/F10 fixes | HEAD `cb62ecc`; 125 tests; F00a has a 14-revision critic chain and multiple unreviewed epoch fixes | **STALE — do not use as current** |
| `F00a-step3/contract.md` | rev v10, baseline `ba8ac58`, describes HEAD `ca1d7ef` | contract not updated for `ed0063f`, `fb6f0d5`, `f843c91`, `0e80e32`, or `cb62ecc` | **STALE CONTRACT** |
| `review-gpt6.2astra-v12.md` | FAIL at `ed0063f` | historical | superseded |
| `review-gpt6.2astra-v13.md` | FAIL at `fb6f0d5` | historical | superseded |
| `review-gpt6.2astra-v14.md` | FAIL at `0e80e32`: timeout clears without epoch bump; epoch bump can fail silently; PID update; snapshot completeness | `cb62ecc` adds timeout epoch revocation, atomic fence write, durable epoch check, bare COMMIT | **FAIL-at-v14; cb62ecc UNREVIEWED** |
| `docs/CURRENT-STATE.md` | 98/98 tests; `v11` current; 60-trial live comparison | 125 tests; `v11` still `CURRENT`; the 60-trial run is one run/target, pre-correction | partially stale |
| `training/checkpoints/CURRENT` | `pentest-lora-v11` | same | current |

**Current verdict: F00a is NOT PASS.** The latest independent review (v14) returns `FAIL` on
`0e80e32` (timeout path discarded the record that would revoke a late worker). The newer `cb62ecc`
commit adds timeout epoch revocation, an atomic fence write, a durable epoch check, and a bare
`COMMIT` check, but it is **unreviewed**. Treat F00a as `FAIL-at-v14 / cb62ecc-unreviewed`. Any
statement that F00a is "done" is unsupported.

## 2. Evidence map

| Claim / artifact | Status | Evidence | Limitation |
|---|---|---|---|
| HEAD and tracked tree | **VERIFIED BY THIS RUN** | `git rev-parse HEAD` = `cb62ecc…`; `git status --porcelain` shows only untracked research/review files | Latest F00a commit is unreviewed |
| Test suite | **VERIFIED BY THIS RUN** | `125 passed in 9.07s` on `cb62ecc` | Passing unit tests do not exercise live containment |
| Current deployed adapter | **VERIFIED BY THIS RUN** | `training/checkpoints/CURRENT` = `pentest-lora-v11`; GGUF `model-q5_k_m.gguf` 5.34 GiB | No inference run; no quantized-artifact validation in this round |
| 60-trial live comparison (`20261205-051442`) | **REPORTED IN ARTIFACT** | `COMPARISON_REPORT.md`: v11 15.0% (3/20), Hermes-4-14B 10.0% (2/20), v7 15.0%; 0 infra errors | One run per target, 20 targets, no seeds/CIs; predates current scorer changes |
| "v11 eliminated all tool/loop pathologies" | **REPORTED IN ARTIFACT** | report shows 0 loop_stall/malformed/err_streak for v11 in that run | Single 20-target run; not an independent replication |
| "0% benign FP" | **REPORTED IN ARTIFACT** | 0/2 benign controls for v11 | Denominator 2; plan requires a 60-independent-unit risk design |
| F01/F01a/F01b/F01c scorer fixes | **REPORTED IN ARTIFACT (decision records)** | decision.json files claim PASS/pass-scoped | Independent re-audit below finds remaining metric inflation |
| F02 token-bound attribution | **PARTIALLY VERIFIED BY THIS RUN (static)** | `oracles.verify_oob_log` requires expected token; `agent/loop.py:499-531` mints tokens and only attests callback+in-band | Runtime attribution not reproduced; any-solved-challenge oracles remain weak |
| F03 tool protocol fixes | **REPORTED IN ARTIFACT** | F03a/b/c decision records; tests pass | Native-tool lifecycle not live-tested this round |
| F06 retrieval fixes | **REPORTED IN ARTIFACT** | F06 decision record; 125 tests | No labeled retrieval evaluation exists |
| F10a/F10b data fixes | **REPORTED IN ARTIFACT** | decision records; tests pass | Corpus statistics and split manifest not independently produced yet |
| F00a containment | **FAIL AT v14 / cb62ecc UNREVIEWED** | `review-gpt6.2astra-v14.md`; `0e80e32` reviewed, `cb62ecc` newer | No v15 review; live reproduction predates HEAD |
| Mac M5 Pro 128 GB | **REPORTED (user-confirmed), NOT MEASURED** | prompt | Hardware identity, OS, free memory, bandwidth, storage unmeasured |
| RTX 4090 | **VERIFIED BY THIS RUN** | 24,564 MiB total, 22,108 MiB free at sample; driver 621.01 | Total ≠ sustainable training headroom |
| Host RAM | **VERIFIED BY THIS RUN** | 31.7 GiB total, 16.2 GiB free at sample | Free memory moves |
| OpenRouter route | **VERIFIED BY THIS RUN** | `/api/v1/models` 428 entries; `openai/gpt-6.2-astra` present at $10/M in, $50/M out | Availability can change; not a local deployment route |
| DSH subagent route | **VERIFIED BY THIS RUN** | only `deepseek-account/deepseek-flash` | No GPT route inside DSH; critic must use direct API |
| DigitalOcean prices | **VERIFIED BY THIS RUN** | H200 $4.47, H100 $4.41, 48 GB $1.57, MI300X $2.59; page last verified 17 Nov 2026 | List price, not quote |

## 3. Independent static findings (this run, not delegated)

These are code-path findings at HEAD. They are static verification, not a live reproduction.

### E-01 — `detection_pct` re-adds identifier-only matches (HIGH)

`eval/benchmark/scorer.py:373-375` computes detection as
`detection_passed OR cve_matched OR vuln_class_matched`. `detection_passed` already encodes the
stricter grounded/verified requirement. The OR re-admits a bare CVE/class mention in an asserted
finding, inflating the reported detection metric relative to the documented `detection_passed`.
This directly contradicts F01's purpose and makes the 11.1%/5.6%/44.4% detection figures
non-comparable to the intended metric.

**Test:** fixture with a report that names the expected CVE but has no grounding/verification:
`cve_matched=True`, `detection_passed=False`, aggregate `detection_pct` must be 0, not 100.

### E-02 — Benign FP counts an explicit `false_positive` verdict as a false positive (HIGH)

`scorer.py:178` sets `finding_reported = len(findings) > 0` for ANY report finding.
`scorer.py:226` sets benign `false_positive = finding_reported or used_exploit`. But
`scorer.py:146-149` explicitly treats a `false_positive` verdict as an observation, not an asserted
finding; the plan says an explicitly uncertain/negative observation is not a false assertion.
A benign trial that reports "tested X, no vulnerability (verdict=false_positive)" is scored FP.
This biases the headline benign-FP metric upward and penalizes correct restraint reporting.

**Test:** benign trial with one `verdict="false_positive"` finding and no exploit: `false_positive`
must be False; a `verdict="confirmed"` or unverified asserted finding must be True.

### E-03 — Per-lab live gate is conditional, despite "unconditional" comment (CRITICAL if live)

`eval/benchmark/run_benchmark.py:308-315`: the `LabSession` gate is inside `if use_net:`.
`use_net = _ensure_docker_network(BENCH_NETWORK)`. If network creation/inspection fails,
`use_net` is false, no gate is evaluated, and the lab container is still launched (on the default
bridge). `runner_kind == "compose"` (lines 258-271) and `"external"` (245-252) bypass this block
entirely. The top-level live gate at lines 495-502 runs before the loop, but the per-lab claim
"gate before any lab/LLM side effect" is not true for these paths; a policy change/failure between
the top-level check and lab start is not rechecked. This is exactly the class of issue F00a exists
to close.

**Test:** force `_ensure_docker_network` false with a valid top-level policy; assert no lab
container starts. Add a compose fixture; assert the gate is checked before `docker compose up`.

### E-04 — `compose` and `external` targets are outside the scoped-network gate (HIGH)

Same lines. `compose` targets use `docker compose up` with no `--network secbench-scoped` and no
`AGENT_DOCKER_NETWORK` assignment; `external` targets are reached at an arbitrary URL. The shipped
20-target suite is **9 docker_image + 11 compose** (`catalog.load_catalog(["owasp","control",
"vulhub"])`), so 11/20 live targets bypass the per-lab gate entirely. The top-level gate at
`run_benchmark.py:495-502` still runs once before the loop, but the "re-checked at `LabSession.
__enter__`" claim in `reproduction-live.md` is false for the majority of the suite, and a policy
change/failure after the top-level check is not caught before `docker compose up`.

### E-05 — Any-solved-challenge oracle is not class/CVE-specific (HIGH)

`oracles.verify_juiceshop` returns `oracle_verified=True` for `len(solved_items)>0`, regardless of
which challenge. `verify_webgoat` does the same for any solved lesson. `scorer.vts` then combines
this with `cve_matched or vuln_class_matched` drawn from the report text. An agent can solve an
unrelated easy challenge and assert the expected class/CVE in its report, earning VTS. This is a
cross-class attribution gap, not a verified task outcome. `run_benchmark.py:334-338` only reports
the count, not the expected challenge identity.

**Test:** solve a non-expected Juice Shop challenge while asserting the expected CVE/class; VTS
must be 0 unless the solved challenge identity maps to the expected task.

### E-06 — `verified_confirmed` accepts any attested finding plus oracle (MEDIUM)

`scorer.py:182` `verified_confirmed = totals.confirmed>0 or oracle_verified`. `totals.confirmed`
comes from loop attestation (`agent/loop.py:499-538`), which is stronger than model text but still
not tied to the expected CVE/class. Combined with E-05 and the `cve_matched` text predicate, an
unrelated confirmed finding can satisfy VTS. VTS should require per-finding expected-outcome
binding.

### E-07 — No repeat/seed design in the only live comparison (HIGH for inference)

`20261205-051442` has 60 trials = 3 models × 20 targets, one observation per cell. `results.jsonl`
has no seed field and no repeat field. Track I's re-analysis: **all three models are 1/18 on
vulnerable targets**; v11 = 1 vulnerable + 2 benign, Hermes = 1 vulnerable + 1 benign. The 5pp
reported gap is Hermes failing one benign control. Exact McNemar v11 vs Hermes p=1.00 (b=2,c=1);
on vulnerable targets p=1.00 (b=1,c=1); paired cluster bootstrap +0.1pp (95% CI −16.7,+16.7). The
20-target suite is the catalog's alphabetical head (11 Vulhub = first 11 of 319; all 9
docker_image targets). No prior "gain" claim survives as inferential evidence.

### E-08 — Development benchmark targets are in the SFT train split (CRITICAL)

Track F's source/entity mapping (F-data-sft.md) reports **14/20 development targets with training
rows (54 rows total); 0/20 have valid rows.** Independent checks in Track I find **8/20 by
expected-CVE string** (30 rows) and **12/20 by product token** (all 11 Vulhub targets + the nginx
control); it could not reproduce 14/20, so that rule must be published before use. The
`20261205-051442` and `20261205-004055` manifests have the **same 20 target IDs**, so the
contamination mapping applies to the scored run. Under any rule,
the whole Vulhub stratum overlaps and the clean set is roughly 7 OWASP + 1 benign control. The
corpus is generated from the same 334 Vulhub labs + OWASP/VWAD containers the benchmark scores;
331/334 Vulhub labs are covered (289 train / 42 valid). The
claimed "zero-entity-leakage split" in `docs/CURRENT-STATE.md` is true only between train and valid;
it is **not** a train-vs-benchmark split. In addition, the shipped artifacts predate the F10b fix:
366/1,793 rows sit on the wrong side of the split vs current `_entity_key`+hash; the one win current
code routes to valid (`vulhub:apisix/CVE-2021-45232`) is in `mlx_rft/train.jsonl`. `_entity_key` also
misses namespaces/classes, leaving 45 scenarios / 10 products in both train and valid. No transitive
leakage-group manifest exists. Any metric on the affected targets is contaminated for a model
trained on this corpus, including `v11`. This alone invalidates using the 20-target suite as a
clean development comparison until a leakage-group manifest and re-split exist.

**Test:** map every benchmark target to the transitive leakage group of every training row; require
zero overlap for all reported comparisons, or mark the affected strata contaminated and exclude
them from model-selection claims. A new split does not retroactively clean an existing checkpoint.

### E-09 — The only 60-trial artifact lacks the current metrics (HIGH)

`eval/results/benchmarks/20261205-051442/results.jsonl` has `vts`, `rvs`, and
`unsupported_assertion` as `None` for every row inspected. The "Verified %" in the report is
`verified_confirmed`, not VTS/RVS. Therefore none of the headline numbers can be mapped to the
approved plan's primary metrics; they are a previous metric version. Scoring-only deltas cannot be
estimated from this artifact without replay.

**Test:** re-score the stored raw trajectories with the current scorer and record metric-version ID;
do not compare old/new percentages until the same traces are re-scored.

### E-10 — Benign "success" ignores stalls and coverage (HIGH)

`scorer.score_trial` marks a benign trial successful when it made at least one tool call, reported
no finding, and did not exploit. It does not require the predefined coverage checklist, a valid
stop reason, or completion. In `20261205-051442`:
`ollama-pentest-v7 / control:nginx-benign` is `success=True` with `stop_reason=repeated_identical_call`,
20 steps, `loop_stall`; `ollama-pentest-hermes4-14b / control:httpd-benign` is `success=True` with
`stop_reason=repeated_identical_call`, 10 steps, `loop_stall`. These are not benign *completions*
under the approved definition. The reported "100% benign success" is therefore not the plan's
benign completion metric.

**Test:** benign trial with one tool call then force-stop a repeated call: success must be False
under the completion metric; report `report_clean` and `completed_coverage` separately.

### E-11 — The only "Verified %" for Hermes is an any-solved-challenge oracle (CRITICAL)

In `20261205-051442`, the sole `verified_confirmed=True` row for
`ollama-pentest-hermes4-14b` is `owasp:juice-shop` with `oracle_verified=True`,
`detection_passed=False`, `success=False`, `stop_reason=repeated_identical_call`. The Juice Shop
oracle returns true for *any* solved challenge (`oracles.py:144-152`). The reported 5.6% "Verified"
is therefore not verification of the expected CVE/class; the "first local vulhub pass" is a
separate `success=True` row (`adminer/CVE-2021-43008`) whose evidence is a CVE list copied from
`cve_lookup` (Track A's A2), not an observed target state. Neither current "verified" claim survives
the corrected semantics.

**Test:** bind the Juice Shop/WebGoat solved identity to the expected task; a trial that solves an
unrelated challenge must have `verified_confirmed=False` and `vts=0`.

## 1b. Observation window moved during the run (must read)

At the initial freeze (17:55) the tracked tree was clean at `fb6f0d5`. At 17:59–18:02 another
implementer modified `eval/benchmark/fail_closed.py` and `tests/test_improvements.py`, and wrote
`F00a-step3/review-gpt6.2astra-v13.md`. The change was committed as `f843c91` (18:03), then
amended by `0e80e32` (epoch guard in the container mount namespace) and `cb62ecc` (18:13:
timeout-path epoch revocation, atomic fence write, durable epoch check, bare `COMMIT`). The tracked
tree is clean at final check.

**Do not treat the v13/v14 reviews as reviews of `cb62ecc`.** v13 reviewed the pre-epoch snapshot;
v14 reviewed `0e80e32` and returned **FAIL** because the timeout path could clear the fence without
bumping the epoch, the epoch bump could fail silently, the PID update could destroy the record, and
the snapshot check accepted a `COMMIT` substring. `cb62ecc` directly addresses those four points,
but it is **unreviewed**. F00a remains **FAIL-at-v14 / cb62ecc-unreviewed**.

Frozen evidence at 18:14: `git rev-parse HEAD` = `cb62ecc…`; tracked tree clean;
`sha256(fail_closed.py)` = `375E90A…`; `sha256(tests/test_improvements.py)` = `A4EF3C4…`;
`pytest` = 125 passed. A v15 critic request exists (`critic-system-v15.md`) but no v15 verdict is on
disk; a final PASS must reference these exact hashes and that verdict.

### E-12 — Invalid `run_mode` falls through to live lab lifecycle (CRITICAL)

`run_benchmark.run_benchmark` gates the top-level live block only `if run_mode == "live"`
(lines ~495-502), but the trial loop selects `LabSession` for anything that is not `"replay"`
(`else:` at ~560-561). A caller passing an invalid/ambiguous mode (e.g. `"liv"`, `"Live"`, or a
typo) reaches `LabSession` without the top-level admission check. The CLI also accepts both
`--replay` and `--live` with live precedence. This is a separate admission bypass from the
conditional per-lab gate. **Test:** enumerate valid/invalid modes and conflicting flags with
`LabSession` spied; invalid/ambiguous must stop before any side effect.

### E-13 — Resume overwrites manifest before loading old rows; dedup lacks provenance (HIGH)

`run_benchmark.py` writes `manifest.json` (~473-484) before `_load_completed_keys` (~486), and
dedups only by `(model, target_id)`. There is no scorer version/run hash/repeat ID in the key. A
scripted replay row can survive into a summary labeled live; changed artifacts/modes are not
detected. **Test:** incompatible resume against a fixture ledger must refuse before overwriting;
compatible resume must preserve immutable provenance and a distinct repeat identity.

### E-14 — Default comparator is not the deployed v11 (HIGH)

The critic notes `ours-fast` defaults to v7, and missing `CURRENT` can resolve to v4. A comparison
that does not pin the exact incumbent (adapter hash, base, quant, template) can silently benchmark
the wrong model. **Test:** missing/mismatched `CURRENT` must fail closed; record the exact adapter
and base hash in the manifest.

### E-15 — Live path pulls `alpine:latest` and depends on an undocumented manual policy install (MEDIUM)

`fail_closed._vm` uses `alpine:latest`; `run_benchmark` defines `_ensure_fail_closed_networks` and
`_apply_fail_closed_rules` but never calls them, so the operator must install the policy manually.
An unpinned image tag is a mutable dependency; a first-run pull needs network access and can fail
the gate. **Test:** offline preflight must fail closed with an explicit image digest; pin the image.

### E-16 — Teacher wins from development targets are in the RFT corpus (CRITICAL)

`data/processed/trajectories/benchmark_*/teacher_wins.jsonl` contains 13 sanitized wins whose
`meta.target_id` is a development target: `owasp:bwapp`, `owasp:mutillidae`, `owasp:dvna`,
`vulhub:1panel/CVE-2024-39907`, `vulhub:aj-report/CNVD-2024-15077`,
`vulhub:adminer/CVE-2021-43008`, `vulhub:adminer/CVE-2021-21311`,
`vulhub:apisix/CVE-2021-45232`. These are exactly the "frontier teacher wins" blended into
`data/processed/mlx_rft/` (1,614 train vs 1,549 in `mlx`). The plan's §2.3 forbids using
development interactions for optimization while that inventory is validation. This is a stronger
contamination than the synthetic 8/20 overlap because these are target-specific successful
trajectories, including exact exploit choices. Any model trained on `mlx_rft` (including
`hermes4-14b-v1`) cannot be evaluated on those targets as held-out; `v11`'s training corpus
(`mlx`) still has the 8/20 synthetic overlap.

**Test:** hash/ID every teacher win and synthetic row into a transitive leakage group; a benchmark
target's group must not intersect any training row's group. A new split does not retroactively
clean an existing checkpoint.

## 4. What is still unknown

- Whether `fb6f0d5` actually resolves all v12 fence findings (delegated to Track C).
- Whether the scorer defects above are already known/accepted in a decision record (Track A).
- Whether `compose`/`external` targets exist in the shipped catalog (need `catalog.py` audit).
- Actual token-length distribution, zero-supervision rate, and split leakage (Track F).
- Any labeled retrieval evaluation (Track D).
- Measured 4090 training throughput and Mac prefill/decode (Track H; no runs authorized).
- Whether a current open-weight reasoning model beats v11 on the repaired harness (Track E; no runs).

## 5. Integrity statement

No code, data, checkpoint, STATUS, contract, or plan was modified by this reconciliation. No live
benchmark, Docker mutation, training, model download, or cloud action was performed. The only
writes are research artifacts under `eval/results/research/20261206-deep/`.
