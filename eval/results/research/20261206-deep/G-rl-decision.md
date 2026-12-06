# Track G — preference learning and RL decision

Owner: `rl-design`. Commission: 2026-12-06, repository `E:\model`, HEAD `fb6f0d5`.
Method: static repository inspection plus primary-paper formulations; this track ran no training,
no rollouts, and no live benchmark. Evidence labels follow the charter. Headline:
**do not run DPO, preference optimization, or online RL now.** Optimizing today's reward would
teach the model to *report* success more confidently, not to *produce* it.

## 0. Decision tree (read this first)

```
START: Is there a deterministic, task-bound, leakage-clean pass/fail reward,
       measured against a frozen corrected baseline?
|
+-- NO  (true at HEAD) ----------------------> BRANCH A: NO RL / NO PREFERENCE OPT
|                                              fix verifier, splits, baseline; then re-enter
|
+-- YES
    |
    +-- Is the residual gap plausibly data-limited or harness-limited?
        |  YES ------------------------------> BRANCH B: SFT + offline RFT
        |                                       (rejection-sample successes; no
        |                                        policy gradient, no reference policy)
        |  NO (policy-limited, reproducible)
        |
        +-- Are there >=50 validated pairs drawn from the CURRENT policy,
            or graded partial-credit preferences?
            |  YES --------------------------> BRANCH C: preference optimization
            |                                   (DPO with a *correct* frozen reference,
            |                                    or ORPO/SimPO reference-free)
            |  NO  ---------------------------> stay in B; a binary verified reward
            |                                   makes preference optimization redundant
            |
            +-- Is a contained, resettable rollout environment available with
                >=1k affordable attempts and >=200/day throughput?
                |  YES -----------------------> BRANCH D: online RL (GRPO-family with
                |                               verifiable reward, KL-anchored)
                |  NO  ------------------------> stay at C
```

The first split is not hypothetical: the verifier admits unrelated oracle solves and unbound
attestations (E-05/E-06), detection is inflated by an identifier-only OR (E-01), the development
suite overlaps the SFT corpus (E-08), and the only comparator is provisional. Branch A is the only
defensible branch today.

### Five-row comparison (what each option would actually cost)

| Option | Exact objective (see §2) | What it needs that we lack | Evidence at HEAD | Verdict now |
|---|---|---|---|---|
| SFT (+SRFT masking) | `L = -Σ_t m_t log π_θ(y_t\|x,y_<t)` | clean, leakage-free data; pinned baseline | `train_lora.py:57-119`; 1549/244 rows, 187/31 masked | keep as the workhorse; no reward needed |
| RFT / rejection sampling | sample `K`, keep `V(x,y)=1`, then SFT | trustworthy `V`; `K×` inference budget | `mlx_rft` = `mlx` + 65 teacher-win rows; no student-rollout path | **best next training step, gated on E1** |
| DPO / ORPO / SimPO | pairwise log-ratio (or odds/margin) loss | ≥50 honest pairs; correct reference policy | 13 live pairs total, max 4/run; reference = base model (`dpo_trainer.py:989-995`) | BLOCKED, and not only by count |
| KTO | unpaired desirable/undesirable logistic loss | reliable per-sample labels; reference policy | no label store (`feedback/` = `.gitkeep`) | BLOCKED |
| PPO / GRPO-family online RL | `E[r] - β KL`, group-relative advantages | dense/delayed verifiable reward, rollout farm, KL control | none built; reward untrusted; F00a FAIL | NOT RUN; not justified |

## 1. What is actually implemented today

**SFT — working, guarded, and the only path with non-collapse evidence.**
`train_lora.py` has MLX (`run_mlx`, 177-224) and CUDA/PEFT QLoRA (`run_peft`, 227-373) backends.
Loss is assistant-only: `mask_labels_to_assistant` (57-101) builds `<|im_start|>assistant … <|im_end|>`
spans, sets `labels=-100` elsewhere, preserves the EOS, and returns `None` for zero-supervision
records instead of silently training full-prompt autoregression (91-96). SRFT mistake masking
keeps a failed step in context but out of the loss (`trajectories_to_mlx.py:138-155`; 187/1549
train rows and 31/244 valid rows carry masks). Assumptions: teacher text is correct, prompt
distribution matches deployment, and cross-entropy is a sufficient proxy for verified success.
Failure modes seen in-repo: MLX late-step NaN collapse (guard at 157-174) and truncation dropping
supervision (now rejected). CUDA defaults: LoRA r=16/alpha=32, lr 2e-4, cosine, seq 3072.

**RFT — only offline teacher distillation, not student rejection sampling.**
`data/processed/mlx_rft/train.jsonl` has 1614 rows versus 1549 in `mlx`; a row-hash diff found
exactly 65 extra trajectories, produced by `export_training.py` teacher-win export, not by sampling
the student and filtering with a verifier. There is no `--rft` code path. Our "RFT" cannot discover
a strategy the teacher never showed, and it inherits the teacher's distribution and any export
leakage.

**DPO — implemented, but the reference policy is wrong and the data cannot reach the gate.**
`run_dpo` (376-486) requires `prompt/chosen/rejected` (390-405), hard-refuses below
`MIN_DPO_PAIRS` default 50 (409-414), and sets `beta=0.1`, lr `5e-6`, `max_steps=--iters`, prompt
cap 2304 (459-475). With `--init-adapter` the model is a PeftModel; with a fresh LoRA,
`peft_config` is passed. In both cases `ref_model` stays `None`, so TRL 1.18.2 (installed;
`dpo_trainer.py:989-995`) computes reference log-probs with the adapter disabled — **the reference
is base Hermes, not the SFT adapter**. Both `pentest-lora-v5-dpo/ref/` and `-v6-dpo/ref/` contain a
copy of the SFT adapter, but no code path reads it, writes it, or names it (`ref_adapter_name`
appears nowhere in the tree). Those directories are orphaned. The objective actually optimized is
relative to base, which mixes "be a good pentester" with "differ from base" in one gradient.

**Pair supply and the 50-pair block.** The claim "DPO is blocked below 50 pairs" is **TRUE at
HEAD**: the threshold is consistent across `train_lora.py:409`, `phase8_feedback.sh:61`, and
`run_phase.py:236`. The binding constraint is supply. Across all eight
`data/processed/trajectories/benchmark_*` runs I counted 0+0+0+3+1+3+2+4 = **13 pairs, max 4 in
any run**; `docs/CURRENT-STATE.md:205-213` still says "7", stale in both directions. One latent
path exists: a replay export has **63** pairs
(`eval/results/benchmarks/20261128-104158-replay/exported_training/preference_pairs.jsonl`), but no
trigger globs `exported_training/`, so only `benchmark_*` is merged. Pair construction
(`export_training.py:132-162, 205-265`) takes the *teacher's* prefix up to the first action
divergence and pairs the teacher's next turn against the student's — so `rejected` was never
generated from that prefix. That is an off-policy counterfactual, with no length control, no
dedupe, no label audit, and no decontamination.

**Operator feedback — the loop is empty.** `feedback/` holds only `.gitkeep`; no
`decisions.jsonl`, no `runs/`. `build_feedback_dataset.py` exits 2/3. RLHF-from-operator-approvals
has zero data; the "approved only, never model-claimed" rule (12-18, 266-279) is sound but never
exercised.

**v6-DPO collapse.** `docs/CURRENT-STATE.md:136` reports "`v6-dpo` collapsed tool-calling on 7
pairs". No benchmark manifest contains a `-dpo` model and no report mentions DPO, so this is
**REPORTED IN ARTIFACT only, not reproduced**; the mechanism is HYPOTHESIS. Earlier, `v5-dpo` was
reported "completed" in 11.1 s with `train_loss=0.1506, rewards/margins=4.149` on **one pair** —
a saturated margin on one example is overfit, not training success.

### Findings (charter schema)

**G1 — DPO reference is base, not SFT.** *Evidence:* `train_lora.py:443-455,476-482`;
`dpo_trainer.py:989-995`; orphan `ref/` dirs. *Hypothesis/mechanism:* the KL anchor was meant to be
the SFT policy; anchoring to base rewards "un-SFT-ness" and intensifies on tiny pair sets.
*Change:* pass `ref_adapter_name` (or a frozen `ref_model`) = SFT adapter; unit-test that
`ref_logps` come from the adapter. *Benefit:* HYPOTHESIS, correctness not gain. *Experiment:*
synthetic 2-step pair where the SFT adapter prefers `chosen`; assert reference matches. *Pass:*
assertion holds, loss finite; *fail:* reference equals base. *Rollback:* flag-gate the new path.
*Confidence:* high (static). *Changes if:* a config we missed sets the reference.

**G2 — the 50-pair gate is right; supply and honesty are the real problem.** *Evidence:* 13 live
pairs, 63 replay pairs in an unread directory, doc says 7. *Hypothesis:* 50 is a proxy; the true
need is ≥50 independent, current-policy, verifier-consistent comparisons, which 20 development
targets cannot supply. *Change:* keep the block, do not lower it, quarantine the replay pair file.
*Confidence:* high. *Changes if:* ≥50 pairs arrive from an independent suite with a clean verifier.

**G3 — "RFT" is teacher distillation.** *Evidence:* 65-row diff; no sampling-and-filter path.
*Hypothesis:* right first use of teacher data, but it cannot test whether the student's own failure
modes are fixable. *Change:* rename to "teacher-win SFT" in docs. *Confidence:* high.

**G4 — pairs are selected-on-success and then asked a pairwise question.** *Evidence:*
`export_training.py:205-265`; `_action_signature` ignores thought wording (124-130).
*Hypothesis:* chosen and rejected differ in prefix, plan, and style, so DPO learns whatever
separates this teacher from this student; at n≤4 that is a random direction. *Change:* prefer
binary RFT while reward is binary; if pairs are ever used, resample the rejected turn from the
student given the teacher prefix. *Experiment:* 20 hand-verified "chosen strictly better" pairs;
current pipeline should agree on ≥18. *Confidence:* medium-high.

**G5 — no operator-feedback or judge signal exists.** *Evidence:* `feedback/` empty;
`approve_findings.py` unused. *Change:* defer; do not build a judge. *Confidence:* high.

**G6 — reward trust is the binding constraint (§3).** *Evidence:* `scorer.py:182,219-221,243-246`;
E-01/E-05/E-06/E-08. *Hypothesis:* optimizing it raises assertiveness and unrelated-oracle
exploitation. *Change:* verifier audit first. *Confidence:* high.

## 2. Methods — precise objectives and assumptions

Notation: `x` prompt, `y` response, `π_θ` policy, `π_ref` frozen reference, `V∈{0,1}` verifier,
`β` KL/temperature coefficient.

**SFT.** `L_SFT(θ) = -E_{(x,y)~D} Σ_t log π_θ(y_t | x, y_<t)`. Assumes demonstrations are
near-optimal and i.i.d. with deployment; no reward, reference, or exploration; per-token credit is
exact. Cheapest and already guarded; failure modes are teacher-error imitation, exposure bias, and
leakage.

**RFT / rejection sampling.** Sample `y^(k) ~ π_old(·|x)`, `k=1..K`; keep
`D+ = {(x,y): V(x,y)=1}`; minimize `L_SFT` on `D+`. Assumes `V` is correct, positives are
reachable, and successes are not vanishingly rare. No reference, no KL, no critic; exploration =
temperature and `K`; credit = "whole trajectory good", which fits our trajectory-level verifier and
≤12-step episodes. Rollouts cost `K×` inference and `K×` environment resets — the dominant cost.
Hacking is amplified `K`-fold; collapse risk is diversity collapse and benchmark overfit. This is
the correct first training step because our reward is binary and trajectory-level.

**DPO.** `L_DPO = -E log σ(β[ log(π_θ(y_w|x)/π_ref(y_w|x)) - log(π_θ(y_l|x)/π_ref(y_l|x)) ])`,
implicit reward `r_θ(x,y)=β log(π_θ(y|x)/π_ref(y|x))`. Assumes Bradley-Terry preferences, a fixed
reference, and pairs comparable to the policy. Needs `π_ref` (ours is wrong, G1) and a second
forward pass per pair. No exploration; sequence-level credit. Length bias: the ratio sums over
tokens, so unequal-length pairs get different gradient magnitudes. Hacking: pushes down everything
about `y_l`, including shared correct syntax; tiny pair sets invert tool-call format (v6-dpo).

**IPO.** `L_IPO = E[ ( log(π_θ(y_w|x)/π_ref(y_w|x)) - log(π_θ(y_l|x)/π_ref(y_l|x)) - 1/(2β) )² ]`.
Targets a finite margin instead of infinity, exactly the tiny-data failure mode; still needs a
reference and pairs.

**KTO.** Unpaired. Desirable `y`: `L = 1 - σ(β log(π_θ(y|x)/π_ref(y|x)) - δ)`; undesirable:
`L = 1 - σ(δ - β log(π_θ(y|x)/π_ref(y|x)))`, with KL target `δ` and separate weights. Fits
"this engagement was good/bad" labels, but needs a reference, a calibrated `δ`, and balanced labels.

**ORPO.** `L_ORPO = L_SFT + λ·L_OR`, `L_OR = -log σ(log(odds_θ(y_w|x)/odds_θ(y_l|x)))`,
`odds_θ(y|x) = π_θ(y|x)/(1-π_θ(y|x))`. Reference-free and single-stage — attractive precisely
because it sidesteps G1. Assumes the SFT term keeps the model on distribution; λ and length
normalization are the tuning surface.

**SimPO.** `r_SimPO(x,y) = (β/|y|) Σ_t log π_θ(y_t|x,y_<t)`;
`L = -log σ(r_SimPO(y_w) - r_SimPO(y_l) - γ)`. Reference-free and length-normalized (attacks DPO's
length bias); `γ` and `β` interact.

**RLHF / PPO.** Reward model by Bradley-Terry: `L_RM = -E log σ(r_φ(x,y_w) - r_φ(x,y_l))`; then
`max_θ E_{y~π_θ}[ r_φ(x,y) - β KL(π_θ(·|x) ‖ π_ref(·|x)) ]` with clipped surrogate
`L_PPO = E[ min(ρ_t Â_t, clip(ρ_t, 1-ε, 1+ε) Â_t) ]`, `ρ_t = π_θ(a_t|s_t)/π_θold(a_t|s_t)`,
`Â_t` from GAE with a learned value function. Needs a judge/verifier reward, a critic, and online
rollouts; four models in memory. Judge bias, length bias, and hacking are live; KL is the only brake.
RLAIF keeps this objective and replaces `r_φ` with a model judge (preference-labelled or
rubric-prompted); the reward then inherits the judge's verbosity/sycophancy bias and its own
prompt-injection surface (target-controlled tool text appears in the transcript).

**GRPO and agent-RL variants.** Sample `G` outputs per prompt; `Â_i = (r_i - mean(r))/std(r)`;
clipped objective, no critic. DAPO adds clip-higher, dynamic sampling (drop all-0/all-1 groups),
token-level loss, and an overlong penalty. GSPO uses a sequence-level ratio
`s_i = (π_θ(o_i|x)/π_θold(o_i|x))^{1/|o_i|}`. Dr.GRPO removes std division and length
normalization because they bias toward long, low-variance responses. All assume verifiable,
well-scaled reward and high rollout throughput; multi-turn variants add turn- or step-level
shaping, which is where format-only compliance enters as reward hacking.

Do not merge names: "DPO+GRPO" is not an objective. If two losses are combined, state the joint
loss and a compatible off-policy correction.

## 3. Is the reward trustworthy? No.

`vts = (not benign) and verified_confirmed and (cve_matched or vuln_class_matched)`
(`scorer.py:245`), with `verified_confirmed = confirmed>0 or oracle_verified` (`:182`). The
predicates are the problem: `oracle_verified` for Juice Shop/WebGoat means "any challenge solved"
(E-05), `confirmed` is attestation not bound to the expected CVE/class (E-06), `cve_matched` is
text matching, and `detection_passed` is re-OR'd with bare identifier matches (`:219-221`, E-01). A
policy trained on this can solve an easy unrelated challenge and assert the expected CVE, write a
confident report naming the right CVE, or exploit target-controlled text the verifier reads. The
reward is sparse and delayed — live v11 success is 3/20 (REPORTED), so ~15% positive with a single
terminal bit over 12 steps — and the distribution is contaminated: the SFT train corpus mentions
`CVE-2024-39907` 24×, `CVE-2021-21311` 26×, `CVE-2021-43008` 11×, `CVE-2021-45232` 24×, while the
valid split has 0 of each (VERIFIED BY THIS RUN). Any "held-out" dev target from that suite is not
held out.

**Verdict:** current proof semantics are **not strong enough to optimize against**. A trainable
reward needs a per-task expected-outcome predicate bound to a specific artifact or interaction
(expected CVE *and* the exact token-bound OOB callback or challenge ID), negative controls that
must not fire, and a leakage-grouped split.

## 4. Gates, branches, and costs (all costs HYPOTHESIS)

**G0 (prerequisite, no GPU).** F00a PASS on the frozen config; F05 provisional baseline pinned with
scorer SHA; leakage manifest excluding all 20 development targets from training; verifier fixes for
E-01/E-05/E-06; replay audit (E1) at ≥95% agreement with hand labels on 30 trials and zero false
positives on ≥20 negative controls. If G0 fails → Branch A. Cost ~3-5 engineering days, $0 GPU.
Information value: highest — every later number depends on it.

**G1 (tiny RFT pilot, Branch B).** Needs G0 plus ≥100 student-verified successes or ≥60
teacher-verified wins outside the leakage groups. Arms: frozen v11 vs SFT-on-keepers; 300-600 rows,
400-600 steps, seq 3072, LoRA r=16. Cost HYPOTHESIS: 2-4 h training on the 4090 (throughput
unmeasured; Track H owns it); 60-90 rollouts × 3-6 min = 3-9 h wall; ≈1 local GPU-day or 4-8 h
rented 4090 at roughly $0.30-0.60/h (≈$3-5). Information value: medium — answers whether success
mass is reachable by sampling, which DPO cannot answer.

**G2 (preference optimization, Branch C).** Only with ≥50 validated current-policy pairs with
matched prefixes and a demonstrated non-data-limited gap. Fix G1 or use ORPO/SimPO. One
predeclared β/λ/γ, not tuned on evaluation. ≈0.5 GPU-day. Information value: low-medium — with a
binary verifier, RFT dominates; preferences add value only for graded quality (recovery, restraint,
phrasing).

**G3 (online RL, Branch D).** Only if G1/G2 show a policy-limited gap, reward density ≥30% or
well-shaped, ≥200 rollouts/day demonstrated, and KL control with a frozen reference. Not runnable
today: F00a FAIL, reward untrusted, 20 targets cannot support group sampling. Cost HYPOTHESIS:
≥1k rollouts at 3-6 min ≈50-100 GPU-hours plus environment overhead; a rented H200 at the listed
$4.47/h is $200-450 per iteration and is not justified by expected information.

**No-RL branch is the recommendation.** (1) Reward untrusted (§3); (2) no corrected baseline or
leakage-free split; (3) signal supply is 13 pairs and ~65 teacher wins, too small for any
preference/RL estimator; (4) cheaper alternatives (data cleanup, inference-time search and model
selection, harness fixes) are not exhausted; (5) RL adds collapse, format-loss, and length-bias
failure surfaces exactly where the project's regressions already live.

## 5. Smallest decisive experiments

**E1 — verifier audit (first; no training).** Replay the 60 stored trials of
`eval/results/benchmarks/20261205-051442` through the current scorer plus a 30-trial hand-labelled
audit. Arms: as-is scorer vs task-bound verifier (expected CVE/class ∧ exact token-bound
callback/challenge ID). Splits: 20 development targets treated as contaminated; group by leakage.
Metrics: per-trial agreement with hand labels, control false positives, and the delta between
`verified_confirmed` and task-bound success. Fixed 60 trials, no optional continuation. Pass: ≥95%
agreement and 0 FP in ≥20 controls. Fail: <90% or any control FP. Inconclusive: 90-95%. Rollback:
none (read-only). Cost: ~1-2 engineering days, $0 GPU. Highest information value per dollar, since
it can invalidate the entire reward.

**E2 — RFT feasibility pilot (only after E1 PASS).** Paired fixed-sample. Collection: 30
leakage-clean targets × 2 rollouts = 60 attempts. Evaluation: same 30 targets, 1 attempt each, plus
10 benign controls. Arms: v11 frozen vs SFT-on-keepers. Primary: task-bound VTS. Guards: benign FP,
unsupported assertions per report, tool-call validity, steps, cost per verified success.
Power note: `n ≈ (z_{1-α/2}+z_{1-β})² · p_d / δ²`; with `p_d≈0.25`, δ=0.15, α=0.05, 80% power
→ `n≈87` paired units, so 30 targets is a feasibility test, not a 15-point claim; predeclare that.
Stopping: futility after 30 paired units with ≤0 net verified successes, any control FP, or a
mid-run verifier failure. Pass: ≥2 net additional verified successes, equal benign FP, no protocol
regression. Fail: negative delta or any guard regression. Inconclusive: CI includes 0 — retain v11,
do not promote. Rollback: new directory only; `CURRENT` rewritten on pass; revert is a one-line
pointer change plus deleting the candidate.

**E3 — preference optimization (only after E2, ≥50 honest pairs).** Arms: SFT reference,
SFT+DPO with the corrected frozen reference (G1), SFT+ORPO or SimPO. One predeclared β/λ/γ. Same
90-unit evaluation plus a length-control check (mean tokens; correlation between length delta and
margin). Pass: primary endpoint improves with no benign-FP or length-drift regression. Fail: any
regression, or margin saturates without held-out gain. Rollback as E2. Do not run this on the
replay 63-pair file.

## 6. What I could not verify

- "Approved plan sections 2 and Phase E" were not on disk. I used
  `docs/deep-research-master-prompt.md` §7 and the F13 crosswalk
  (`eval/results/improvement/REMAINING-PLAN.md:123-124`). If Phase E holds binding gates, this
  artifact may omit them; the parent should reconcile.
- No live benchmark, training run, or rollout was reproduced; throughput and cost figures are
  HYPOTHESIS (Track H owns measurement).
- The v6-dpo collapse is REPORTED IN ARTIFACT; no stored run, log, or manifest proves it.
- No DPO run logs exist on disk; "11.1 s / margin 4.149 on one pair" is REPORTED in
  `docs/superpowers/plans/2026-11-29-live-benchmark-improvement-plan.md`.
- E-05/E-06 are static code readings, not live exploits; Track A audits proof semantics.
- Teacher-output licence/terms for training use were not checked.
- TRL's exact `ref_adapter_name` behaviour was inferred from `ref_model=None` plus PEFT source, not
  executed.

## Sources (primary; not fetched this run — access date 2026-12-06)

DPO arXiv:2305.18290; IPO arXiv:2310.12036; KTO arXiv:2402.01306; ORPO arXiv:2403.07691; SimPO
arXiv:2405.14734; PPO arXiv:1707.06347; InstructGPT arXiv:2203.02155; GRPO arXiv:2402.03300; DAPO
arXiv:2503.14476; GSPO arXiv:2507.18071; Dr.GRPO arXiv:2503.20783; RLAIF arXiv:2309.00267;
Constitutional AI arXiv:2212.08073; RFT arXiv:2308.01825; STaR arXiv:2203.14465. Installed TRL
source inspected: `.venv/Lib/site-packages/trl/trainer/dpo_trainer.py`.

Applicability limit: these establish objective forms, not transfer of reported gains to an 8B QLoRA
pentest agent with a ~15%-success, partially verified reward on a 24 GB GPU. Every numerical
expectation above is HYPOTHESIS; no source was re-fetched in this run.

---

**INTEGRATOR-NOTE (18:07).** The approved plan is available at
`C:\Users\admin\.gemini\antigravity\brain\629530e6-ac57-4306-9708-db71a26d383d\dramatic_lift_improvement_plan.md`
(477 lines); this track's "not on disk" caveat is resolved. HEAD moved to `f843c91`. The integrated
report accepts the no-RL branch and adds the v2 critic's single reconsideration trigger.
