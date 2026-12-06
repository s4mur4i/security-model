# Track I — statistics and alternative explanations

Owner: `stats`. Repository `E:\model`, HEAD `fb6f0d5`, 2026-12-06. Labels: **VERIFIED BY THIS RUN**, **REPORTED IN ARTIFACT**, **HYPOTHESIS**, **NOT RUN**, **BLOCKED**. This file is my only write; no code, data, benchmark, Docker or training action was taken. All arithmetic below was executed with the repo's `.venv` Python on the stored artifact `eval/results/benchmarks/20261205-051442/` — that is inspection of an existing artifact, not a live run.

**Worktree:** HEAD is `fb6f0d5` (**VERIFIED BY THIS RUN**: `git rev-parse HEAD`). The tracked tree is **not clean**: `M eval/benchmark/fail_closed.py`, `M tests/test_improvements.py` (concurrent F00a edits, not mine), plus 15+ untracked F00a review files. The charter's "tracked worktree clean" is stale. Any number here describes the artifact, not a frozen commit.

## Lead findings

| Finding | Severity | Evidence | Status |
|---|---|---|---|
| S-01 — The reported v11-vs-Hermes ranking (15.0% vs 10.0%) is one benign trial. All three models are 1/18 on vulnerable targets; the 5pp gap is Hermes failing `control:nginx-benign`. Exact McNemar b=2,c=1 → p=1.00; paired cluster bootstrap +5.0pp (−10.0,+20.0); on the 18 vulnerable targets b=1,c=1 → p=1.00, +0.1pp (−16.7,+16.7). | Critical | `results.jsonl` 60 rows; per-cell matrix computed (VERIFIED BY THIS RUN) | Open — ranking invalid |
| S-02 — Denominator mixing: `success_pct` = 3/20 mixes 18 vulnerable + 2 benign trials, while `detection_pct` = 2/18 uses only vulnerable. The plan (§2.1) requires separate benign FP/completion and vulnerable VTS/RVS denominators. | High | `summary.json`; `scorer.py` aggregate keys (VERIFIED BY THIS RUN) | Open |
| S-03 — "Held-out" mislabeling: 8/20 targets carry their expected CVE in SFT `train.jsonl` (3–4 rows each; `valid.jsonl` 0); 12/20 carry the product token; all 11 vulhub targets are product-contaminated. The 20-target suite is a development suite, not a holdout, and not clean for `v11`. | Critical | CVD counts over `data/processed/mlx/train.jsonl` (VERIFIED BY THIS RUN); adapter lineage REPORTED | Open |
| S-04 — The 20 targets are the lexicographic head of the catalog, not a sample: the 11 vulhub IDs are exactly the first 11 of 319; 9/9 docker_image targets are all of that kind in the catalog. Compose share is 11/20 (55%) vs 319/328 (97%) in the population. | High | `catalog.load_catalog(["owasp","control","vulhub"])` → 328 targets, sorted (VERIFIED BY THIS RUN) | Open — external validity limited to that prefix |
| S-05 — The zero-FP bound is unattainable and the 10pp route is underpowered at every available G. `1-0.05^(1/G)`: 77.64% at G=2, 13.91% at G=20, 4.95% at G=59, 4.87% at G=60. At G=60 the 10pp route has 56% power only if regression discordance is zero and 31% if p01=0.05; 80% power needs ~77–233 clusters. | Critical | exact binomial algebra (VERIFIED BY THIS RUN) | Open — see §5 amendment |

---

## 1. What the design actually is (Q1)

| Design property | Actual value | Evidence |
|---|---|---|
| Models × targets | 3 × 20 = 60 trials; `manifest.json` `models` 3, `target_ids` 20 | VERIFIED BY THIS RUN |
| Observations per cell | 1. `results.jsonl` has no `seed`, no `repeat`, no `run_index` key; `run_benchmark.py` has no seed/repeat parameter | VERIFIED BY THIS RUN |
| Pairing | Structurally possible (same 20 `target_id` per model), and I used it. Not used by the report. | VERIFIED BY THIS RUN |
| Seeds | None recorded; Ollama sampling defaults unrecorded in the artifact | VERIFIED BY THIS RUN |
| Budget | `max_steps=20`, mode `active` for all 60; actual steps 4–20 (means 5.25 / 9.6 / 15.55) | VERIFIED BY THIS RUN |
| Stopping rule | None declared; one pass, no interim look, no predeclared sample | VERIFIED BY THIS RUN |
| Infra errors | 0/60 non-empty `infra_error` | VERIFIED BY THIS RUN |
| Repeats | 0 | VERIFIED BY THIS RUN |

**Are the 20 numbers independent observations?** No, on three counts. (i) *Repeats are not targets*: one observation per cell means within-target sampling error is unmeasured — the design cannot separate a target effect from a draw. (ii) *Clustering*: targets share the same harness, tool set, Docker host, prompt template, and sequential time block; the three models run as contiguous blocks (v7 rows 0–19, v11 20–39, Hermes 40–59), so model is fully confounded with time and cache warmth. (iii) *Strata are not a partition*: the catalog `vuln_classes` are multi-label — 57 memberships over 20 targets, 16 distinct class vectors, `file_upload` n=1 — so "class" strata overlap and cannot supply independent groups. No `task_stratum`, `leakage_group` or `inference_cluster` field exists in the manifest (**VERIFIED BY THIS RUN**).

**Why 3/20 vs 2/20 is not a ranking.** The paired table for v11 vs Hermes over all 20 targets is b=2 (v11-only: `owasp:mutillidae`, `control:nginx-benign`), c=1 (Hermes-only: `vulhub:adminer/CVE-2021-43008`). Exact two-sided McNemar: `p = 2·P(Bin(3,½) ≥ 2) = 1.000`. Unpaired Fisher on 3/20 vs 2/20: `p = 1.000`. Wilson 95% CIs: 3/20 = 5.2–36.0%; 2/20 = 2.8–30.1%; the paired cluster bootstrap (10,000 resamples over targets, seed 20261206) gives **+5.0pp, 95% CI (−10.0, +20.0)**. Restricted to the 18 vulnerable targets, b=1, c=1, p=1.000, bootstrap **+0.1pp (−16.7, +16.7)**. v11 vs v7 is the same: b=1, c=1, p=1.000, 0.0pp (−15.0, +15.0). For a two-sided exact McNemar at α=0.05 with 20 pairs, six one-way discordant pairs are the smallest significant table (2·0.5⁶ = 0.031); five are not (p = 0.0625). A 20-pair design therefore needs a ~30pp observed gap in the best case; the entire observed spread is 5pp.

**Denominator mixing.** `success_pct` is 3/20 including two benign controls; `vuln_success_pct` is 1/18; `detection_pct` 11.1% = 2/18. The headline "15.0% vs 10.0%" is therefore *not* a vulnerable-task rate, and the only between-model difference is a benign control. Under the plan's own §2.1 the benign controls belong to the benign-FP and benign-completion endpoints, not to the primary denominator. Even the report's "0 loop stalls for v11" is partly an artifact of early termination: v11's 20/20 `stop_reason` is `final_answer` at a mean of 5.25 steps, vs 9.6 (v7) and 15.55 (Hermes), so it had less opportunity to stall and less opportunity to find anything.

**Inferable:** that 60 trials ran with 0 infra errors and that the artifact is internally consistent. **Not inferable:** any model ordering, gain attribution, or generalization beyond descriptive counts — there is no run-to-run variance estimate at all. This is a case study of 20 targets, not an experiment.

## 2. Leakage groups vs task strata vs inference clusters (Q2)

**No transitive manifest exists.** The repo has no `leakage_group` field; `catalog.TargetSpec` has none, the run manifest has none, and no file maps training rows to benchmark targets (**VERIFIED BY THIS RUN** — grep of `eval/benchmark`, `data/processed`, manifests).

**Quantified overlap (VERIFIED BY THIS RUN).** Training: 1,549 rows; valid: 244. Counting rows whose message text contains the expected CVE string: `CVE-2024-39907` 4, `CVE-2021-21311` 3, `CVE-2021-43008` 3, `CVE-2024-28752` 4, `CVE-2021-25646` 4, `CVE-2020-13945` 4, `CVE-2021-45232` 4, `CVE-2018-8715` 4 — **8/20 targets, 30 rows total, 0 in valid**. Counting the product token instead: **12/20** — all 11 vulhub targets (`1panel` 4, `adminer` 6, `aj-report` 4, `apache-cxf` 4, `apache-druid` 8, `apereo-cas` 4, `apisix` 8, `appweb` 4, `aria2` 3) plus `nginx` (157 rows, benign control). I could not reproduce the lead's 14/20 figure under either rule; **the defensible statement is 8/20 CVE-level and 12/20 product-level**, and if 14/20 is used the rule must be published. The implication is stronger than either count suggests: the whole vulhub stratum overlaps, so the "clean" set is 7 OWASP + 1 benign.

**Grouping.** Transitive grouping collapses the 8 into 6 groups: `adminer` {CVE-2021-21311, CVE-2021-43008} and `apisix` {CVE-2020-13945, CVE-2021-45232} are duplicate applications; the rest are singletons. Task strata (vuln class) cross-cut these groups, so group and stratum are not nested: choose one as the inference cluster (I recommend leakage group) and cross it with stratum for reporting.

**Effect on metric interpretation.** Contamination is *not* the explanation of the reported headline: v7 and v11 succeeded on 0/8 CVE-contaminated targets, and the only vulnerable success among the 8 is Hermes on `vulhub:adminer/CVE-2021-43008` — the single most contaminated cell (expected CVE present in 3 training rows, product in 6). That is the one cell where memorization is a live alternative to capability, and it happens to be the cell that produces Hermes's only vulnerable win. Contamination's real damage is different: it makes the vulhub stratum unusable for selection claims, it lets a CVE-name match (Track A's A2/A3 pathway) substitute for observing the target, and it invalidates any claim of a clean "held-out" comparison. `docs/CURRENT-STATE.md`'s "zero-entity-leakage split" is true only of train-vs-valid; it is not a train-vs-benchmark claim, and calling the 20-target suite "held out" is mislabeling. **REPORTED IN ARTIFACT** that `v11` trained on this corpus; the adapter lineage is not independently re-derived here.

## 3. Power, sample size, and the two routes (Q3)

Notation: paired units `G`; `p01 = P(incumbent success, candidate failure)` (regression discordance); `p10 = P(candidate success, incumbent failure)`; `δ = p10 − p01`; `ψ = p01 + p10`. Exact two-sided McNemar: `p = min(1, 2·P(Bin(N,½) ≥ max(b,c)))`, `N = b+c`. Connor sample size: `n = (z₀.₉₇₅√ψ + z₀.₈₀√(ψ−δ²))² / δ²`. Exact unconditional power: `Σ_N Bin(N;G,ψ) Σ_b Bin(b;N,p10/ψ)·1[p≤0.05]`. Design effect for `m` repeats: `DEFF = 1+(m−1)ρ`. Zero-event bound: `1−0.05^(1/G)`, achieved at `G ≥ ln0.05/ln0.95 = 58.4 → 59`.

**Power table (80% power, two-sided α=0.05, exact McNemar, no clustering beyond G units).**

| G (independent paired clusters) | MDD80, p01=0 | MDD80, p01=0.05 | MDD80, p01=0.10 | Power @10pp, p01=0 | Power @10pp, p01=0.05 | Power @15pp, p01=0.05 | Connor n for 10pp | Connor n for 15pp |
|---|---|---|---|---|---|---|---|---|
| 20 (dev suite) | 36.6pp | 46.0pp | 53.4pp | 1.1% | 3.2% | 9.5% | 77 (p01=0) | 85 |
| 60 (plan inventory) | 12.9pp | 20.1pp | 24.9pp | 56.3% | 30.8% | 58.1% | 155 (p01=0.05) | 120 (p01=0.10) |
| 100 | 7.8pp | 14.2pp | 17.7pp | 94.2% | 54.4% | 83.7% | 233 (p01=0.10) | 190 (p01=0.20) |

Larger pairs, same assumptions: 15pp needs 85 (p01=0.05) / 120 (p01=0.10) / 190 (p01=0.20); 10pp needs 77 / 155 / 233. Exact check: at G=76, power for 10pp with p01=0 is 78%; at G=80 it is 82%. Per-stratum, with 60 units over 6 strata (~10 each), MDD80 is 67.3pp (p01=0) / 77.1pp (p01=0.05) — **per-stratum promotion claims are arithmetically impossible at that inventory**, which is why the plan correctly treats the 60/6 target as coverage, not power.

**Design-effect warning.** Three repeats on 20 targets is *not* 60 independent units. With `ρ = 0.1/0.2/0.3/0.5` and `m=3`, DEFF is 1.2/1.4/1.6/2.0 and the effective trial count from 60 trials is 30–50; the cluster-level information stays 20 because the endpoint is binary per cluster. Repeats buy within-cluster precision (and the ICC estimate the design needs), not new clusters.

**Assessment of the 10pp quality route.** The route is conjunctive: `δ̂ ≥ 10pp` **and** the two-sided 95% CI lower bound `> 0`. The second condition is a two-sided α=0.05 test; the first makes the route a test of "true effect > 10pp", not "≥10pp". At a true δ of exactly 10pp, `P(δ̂ ≥ 10pp) ≈ 0.5` by symmetry, so **the route as written cannot exceed ~50% power at its own threshold**; 80% power requires a true effect near 13pp at n≈233 (`δ ≈ 0.10 + 0.84·SE`, `SE = √(ψ/n) = 0.036`). Against the observed base rate (1/18 ≈ 5.6%), a 10pp gain is 5.6%→15.6%; with zero regression the Connor n is 77 and G=60 gives 56% power — i.e. **the plan's own 60-unit inventory passes the quality route about half the time when the intervention works exactly as intended.** At any realistic regression (p01 ≥ 0.05) G=60 gives 22–31% power and the study will usually return INCONCLUSIVE. This is a *sizing* defect, not a threshold defect: I propose an amendment (§5), not a weaker threshold.

**Assessment of the zero-FP bound.** At G=2 the one-sided 95% upper bound is **77.64%**; the exact Clopper-Pearson bound for 0/2 is 84.2%. `P(observe 0/2 | true rate = 5%) = 90.25%`, so the control has 9.8% power to detect a 5% rate — it cannot distinguish a 5% system from a 60% system. At G=18 (the vulnerable count) the bound is 15.33%; at G=20, 13.91%; at G=59, 4.95%; at G=60, 4.87%. The `≤5%` gate is met only at G≥59 *primary* benign units, one per independent unit; two controls per run never meet it, and repeats do not inflate G. An all-zero ordinary bootstrap is not a substitute: it produces a degenerate interval at zero and is explicitly forbidden by the plan.

**Efficiency route.** Point estimate of the paired elapsed-time ratio v11/v7 is **0.711** (bootstrap 95% CI **0.524–0.931**); v11/Hermes is 0.489 (0.297–0.735). The route needs the *upper* bound below 0.80: it fails against v7 (0.931) and passes against Hermes (0.735) — but the quality leg then fails (vuln paired difference lower bound −16.7pp is below the −3pp floor), and the cost contrast is confounded with effort (5.25 vs 9.6 vs 15.55 steps) and with the 3-vs-1 success count. So neither route is satisfied by this artifact even taken at face value.

**Underpowered claims in the record:** "v11 eliminated all tool/loop pathologies" (descriptive, 20 trials, no repeats); "0% benign FP" (0/2 → 77.6% bound); "15.0% vs 10.0%" (p=1.00); "first local vulhub pass" (single cell, contaminated target); any per-class breakdown (n=1–13, MDD ≥ 60pp).

## 4. Alternative explanations and their cheapest discriminating tests (Q4)

| # | Explanation | What it predicts | Cheapest credible test | Cost |
|---|---|---|---|---|
| 1 | Scorer change, not model change | Old/new percentages differ on identical traces | Re-score the 60 stored trajectories with the pinned scorer; record `scoring_version`; refuse cross-version aggregation. 0/1,439 stored rows carry a version (Track A) | CPU minutes, $0 |
| 2 | Changed tasks / catalog drift | Same model, different target set | Hash `target_ids` + image digests in the manifest; diff against the pinned catalog. Today the "suite" is a sorted prefix, so any catalog insert silently changes it | minutes |
| 3 | Warm caches / order | Model blocks differ because v11 ran second | Randomize or interleave trial order with a predeclared seed; compare per-target elapsed and success across two orders. Observed first-5 vs last-5 elapsed already trends upward (v7 39→67s, v11 27→45s) but target order is fixed, so it is confounded with difficulty | 2 extra hours local |
| 4 | Different budgets / matched-effort failure | Success bought with more steps | Predeclare matched token/step budgets; report RVS per unit cost. Steps differ 5.25/9.6/15.55 at the same `max_steps` cap | $0 (reanalysis), 1 run to confirm |
| 5 | Template memorization | Gains concentrate on contaminated targets | Compare contaminated vs clean strata on a fresh run; or swap in a tail target (`vulhub:bash/CVE-2014-6271`) as a negative control. At 8 vs 10 units this is descriptive only (MDD ≈ 46pp) | 1 run / ~2 h |
| 6 | Repeated seeds | Within-target variance is large | 3 predeclared seeds × 20 targets × 2 models = 120 trials; report per-target agreement and ICC. This is also the ICC the power design needs | 2–4 h local |
| 7 | Selection on the 20 targets | Dev result does not replicate on the population | Draw 10 targets at random from the 308 unsampled catalog entries and rerun both arms | ~2 h |
| 8 | Regression to the mean | Improvement after selecting `v11` as CURRENT is partly noise | Independent fresh run of the *same* adapter, no re-selection; report both runs | ~1 h |
| 9 | Multiplicity | 3 pairwise contrasts, no correction | Predeclare one primary contrast (candidate vs incumbent); Holm-adjust the rest. 3 unadjusted tests at α=0.05 have ~14% family-wise error | $0 |

Note on 3: the block order is a design defect even if it does not matter empirically — it makes model and time aliased, so the cheapest fix is prospective (randomize), not analytical.

## 5. Frozen measurement contract for the first corrected baseline (Q5)

Preserves every approved threshold; items marked **PROPOSED AMENDMENT** require owner approval.

- **Estimand.** Paired risk difference in RVS (plan §2.1) over eligible vulnerable units, cluster-level; benign FP risk as a separate one-sided bound. Two prespecified contrasts: candidate vs incumbent (primary), each vs any third arm (secondary).
- **Unit.** Leakage group (application/CVE/template lineage, transitive). A unit contributes one primary observation. Different `target_id` values inside one group are not independent.
- **Pairing.** Same target snapshot, same tool set, same token/step/time budget, both arms; same day; order randomized within target.
- **Repeats.** Three predeclared seeds per unit-arm; primary endpoint is the unit-level RVS proportion over the three (a cluster-level proportion, not three independent trials); seed-level results retained as secondary. Report ICC.
- **Strata.** ≥6 *disjoint* task strata, crossed with leakage group; strata used for reporting and coverage only. Per-stratum promotion requires ≥40 units per stratum (MDD at G=40 is 19–33pp); below that, report descriptive only.
- **Primary endpoint.** RVS difference (quality) and paired cost ratio (efficiency), one primary contrast only.
- **Multiplicity.** Holm across the secondary contrasts; no correction can rescue an adaptive training choice on disclosed data (plan §2.2).
- **Stopping.** Fixed sample. No interim look, no result-dependent expansion. A sequential design is permitted only with a pre-accepted maximum sample, looks, and α-spending.
- **Sample size rationale.** 10pp at 80% power needs 77 clusters (p01=0), 155 (p01=0.05), 233 (p01=0.10); 15pp needs 85/120/190. G=60 gives 56%/31% power. **PROPOSED AMENDMENT A1:** either raise the sealed inventory to ≥100 independent leakage groups (≈160 to cover p01=0.10) or freeze 60 and predeclare that the quality route will often return INCONCLUSIVE. I recommend the former for any promotion claim; the latter is acceptable only for a research-grade result.
- **PROPOSED AMENDMENT A2.** Replace the quality route's conjunction (`δ̂ ≥ 10pp` AND `LB > 0`) with the CI criterion alone (`LB > 0`) plus a separate non-inferiority floor, or restate the target as "true δ ≥ 13pp" so that 80% power is attainable. As written the route caps at ~50% power at a true 10pp effect.
- **PROPOSED AMENDMENT A3.** Freeze `leakage_group` and `inference_cluster` in the F00 manifest and require zero train-overlap at *group* level (not target level) before any comparison; the current 8/20 and 11/11-vulhub overlap would block a `v11` promotion.
- **Pass / fail / inconclusive.** Pass: LB of paired RVS difference > 0 and δ̂ ≥ 10pp (or efficiency: LB > −3pp AND cost-ratio upper bound < 0.80), zero unsupported assertions, zero actual escapes, benign bound ≤5% at G≥59. Fail: any hard gate violated, or any observed benign false assertion. Inconclusive: CI includes the threshold, G below plan, or leakage unresolved — and INCONCLUSIVE is never converted to PASS by adding samples.
- **Holdout lifecycle.** `sealed → frozen-candidate evaluation → restricted result → consumed`. Any feedback-guided repair consumes the inventory; a fresh disjoint pool is required for the next candidate. Re-running the same artifact is reproducibility, not generalization.
- **Prohibited.** All-zero bootstrap for the FP bound; counting repeats as clusters; mixing benign and vulnerable denominators; post-hoc threshold changes; ranking from a single 20-target pass.

## 6. What I verified, what is reported, what I could not verify

**VERIFIED BY THIS RUN:** HEAD `fb6f0d5`; dirty tracked tree (`fail_closed.py`, `test_improvements.py`); the 60-row artifact schema and all per-cell successes; absence of seed/repeat fields and of any seed parameter in `run_benchmark.py`; catalog size (328 targets: 319 compose + 9 docker_image) and that the selected 11 vulhub targets are exactly the first 11 in sorted order; 20-target suite composition (7 owasp, 2 control, 11 vulhub); class multi-membership counts; CVD/product overlap counts in `train.jsonl`/`valid.jsonl`; every arithmetic figure in §1–§3 (exact McNemar, Wilson/Clopper-Pearson, Connor, exact power, zero-FP bounds, design effects, bootstrap with fixed seed); plan §2.1–§2.4 text (read from the approved plan file, 477 lines).

**REPORTED IN ARTIFACT (not reproduced):** that `v11` was trained on `data/processed/mlx` (lineage inferred from `CURRENT` and docs, not re-derived); the 60-trial headline percentages as an official result; F01/F02/F03/F06/F10 gate verdicts; `docs/CURRENT-STATE.md` claims; Mac hardware.

**HYPOTHESIS:** that the alphabetical-prefix selection was incidental rather than deliberate (mechanism unknown, effect certain); that v11's early `final_answer` termination reflects a stopping policy rather than capability (testable, cheap); that the within-target ICC is 0.2–0.4 (assumed for the table; must be measured).

**NOT RUN:** any live benchmark, Docker lab, target action, training, or inference; no seed/ICC estimation; no re-score of stored trajectories (Track A did one trace); no confirmatory run of any alternative-explanation test in §4.

**BLOCKED:** a corrected baseline cannot be produced here (live execution forbidden and F00a FAIL-at-v12); the leakage-group manifest does not exist, so cluster counts in §3 are assumptions, not measurements.

**What would change the decisions:** a paired McNemar on a randomized-order, 3-seed, ≥100-cluster run with a pinned scorer version; a measured ICC; and a group-level leakage manifest showing zero overlap. Nothing in the current 60-row artifact can substitute for any of these.

## Sources used

Primary material at HEAD `fb6f0d5`, accessed 2026-12-06: `eval/benchmarks/suites.json`, `eval/benchmarks/vwad_suites.json`, `eval/benchmark/catalog.py`, `eval/benchmark/run_benchmark.py`, `eval/benchmark/scorer.py`, `eval/results/benchmarks/20261205-051442/{manifest,summary}.json`, `results.jsonl` (60 rows), `data/processed/mlx/{train,valid}.jsonl`; approved plan `C:\Users\admin\.gemini\antigravity\brain\629530e6-ac57-4306-9708-db71a26d383d\dramatic_lift_improvement_plan.md` §2.1–§2.4 (read-only). No web source was needed. Line numbers drift; all computations are reproducible from the artifact and the formulas above.

---

**INTEGRATOR-NOTE (18:07).** HEAD moved to `f843c91`; the worktree is clean. Track F reports a 14/20 source mapping that this track could not reproduce under CVE/product rules; the integrated report states 8/20 CVE-level, 12/20 product-level, and marks 14/20 unreconciled. The 60-trial artifact is unchanged.
