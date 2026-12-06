# Experiment matrix — dependency-ordered

Status: proposed, NOT RUN. All paid/live/training work is gated by the approvals named below.
Thresholds preserve the approved plan; proposed new thresholds are marked `PROPOSED` and require
owner approval. Nothing here is a claim of improvement.

## X0 — Evaluation-integrity fixtures (static, no live)

- **Hypothesis:** the current scorer has false-success/false-FP paths (E-01/E-02/E-05/E-10).
- **Baseline:** current `score_trial`/`aggregate_results` on synthesized engagement dicts.
- **Intervention:** add fixtures only; do not change production scoring yet.
- **Design:** the full Track A FX-1..FX-10 set plus positive twins and negative controls:
  identifier-only detection; mixed true/unsupported; benign explicit `false_positive` observation;
  benign one-call stall; unrelated solved Juice Shop challenge + asserted expected CVE;
  **pre-existing correct oracle state** (expected challenge solved before the trial, no agent
  action); **reachability without execution** (valid trial token in OOB log, no in-band signal);
  **negation with grounding evidence**; duplicate supported claims; wrong-target/stale OOB token;
  RAG-only CVE; header-poetry; remediation carrier; source-role confusion; rejected-report attempt;
  resume mixed scorer. Each fixture has a positive twin so a blanket "always fail" cannot pass.
- **Budget:** <1 GPU-hour; no API.
- **Primary:** every fixture returns the documented expected values; zero cross-fixture leakage.
- **Pass:** 100% expected; **Fail:** any mismatch; **Inconclusive:** fixture ambiguous.
- **Decision:** if any fail, F01/F02 correction is mandatory before X2.

## X1 — F00a v14 containment fix + independent review (static/unit, no live)

- **Hypothesis:** the v14 fence/gate findings are not fully closed; a completion-proof protocol
  plus an unconditional per-lab gate closes them.
- **Baseline:** v14 review of `0e80e32`; newer `cb62ecc` adds timeout-path epoch revocation, atomic
  fence writes, durable epoch check, and bare `COMMIT`, but is unreviewed.
- **Intervention:** atomic durable fence record with operation/container/PID identity; never clear
  on empty/unreadable/indeterminate state; positive completion proof or stay closed; operator-only
  force-reconcile; gate every runner kind before side effects; constrain lab egress; fence network
  mutations or document them as out of scope with proof; bump the epoch on every direct clear.
- **Design:** fault-injection tests: crash after truncate; crash after Popen before PID write; kill
  owner with pending dispatch; timeout epoch revocation; daemon unreachable; stale fence + PID
  reuse; concurrent writer; compose target; network create/rm; gate check order; epoch-file
  mount/durability; bare-COMMIT snapshot.
- **Budget:** 2–4 engineering days; no GPU/cloud.
- **Primary:** all V14 rows pass; independent critic PASS on exact hashes.
- **Pass:** critic PASS + tests; **Fail:** any indeterminate mutation can clear; **Inconclusive:**
  no live daemon reproduction. Live remains BLOCKED until PASS.
- **Decision:** do not run X2/X3/X5 live before PASS.

## X2 — Corrected development baseline (live, gated)

- **Hypothesis:** the prior 15%/10% numbers are not a corrected baseline; the repaired harness will
  produce different VTS/RVS and cost.
- **Baseline:** incumbent `pentest-lora-v11`; comparator Hermes-4-14B v1; optional API reference.
- **Intervention:** none (measurement only), with current scorer version pinned.
- **Design:** a **clean development cohort** of 20 targets with zero train-leakage overlap (not the
  existing 20-target training-distribution suite; 8/20 CVE-level, 12/20 product-level, Track F
  14/20 source mapping); 3 preseeded repeats × 2 local models = 120 trials; paired by target; same
  target snapshots, budgets, tool set, context; record seeds. Add one API reference only as a
  separate opt-in comparator if budget approved.
- **Budget:** ~2–4 h local GPU wall time per model; $0 marginal local; API reference cost capped.
- **Primary:** VTS and RVS with paired cluster bootstrap 10k; secondary detection, unsupported
  assertion, benign completion/FP, cost, latency, stalls.
- **Pass:** L1 complete, all attempts accounted, artifact complete; **not** a promotion.
- **Inconclusive:** 20 clusters cannot resolve 10pp; report CI and do not rank.
- **Decision:** use only to diagnose and to size X3/X5; do not claim a winner, and do not compare
  these numbers to the contaminated historical 20-target numbers.

## X3 — Untrained exact-checkpoint bake-off (live, gated)

- **Hypothesis:** a stronger current open-weight reasoning model beats the 8B/14B fine-tunes
  without training; if so, training is not the first intervention.
- **Candidates (screen at most 3 new per round):** Qwen3.5-9B, Qwen3.8-27B, Qwen3.6-35B-A3B,
  Gemma 4 31B, plus unadapted Hermes-4-14B and the trained `hermes4-14b-v1` as distinct arms;
  incumbent `v11`. Qwen4-35B-A3B is an unranked provisional candidate pending exact artifact,
  license, quant and tooling verification. Exact quant/revision recorded; abliterated variants
  excluded. Dialect compatibility is an entry gate: inert, no-dispatch fixtures at the deployed
  quant must distinguish valid output, lost calls, coerced arguments, and prose mistaken for action.
- **Design:** the same clean development cohort × 2 seeds × up to 5 models; exact deployed quant;
  thinking on/off where supported; matched token/tool/time budgets; measure peak memory, cold/warm
  latency. Do not use the 20-target training-distribution suite for selection.
- **Budget:** ~6–10 h local GPU; downloads ~30–80 GB; no cloud.
- **Primary:** VTS/RVS, unsupported assertions, benign completion/FP, cost per verified success.
- **Pass:** a provisional finalist per tier whose **paired group-difference** interval excludes zero
  (or meets a predeclared non-inferiority floor); **Fail:** no candidate is usable; **Inconclusive:**
  the interval spans the decision boundary, the design is underpowered, or the dialect gate fails.
  No practical tie-break is allowed. A finalist is a nomination for independent evaluation, not a
  deployment decision.
- **Decision:** if an untrained model wins, do not start SFT; run Mac inference measurement on the
  frozen artifact as part of the nomination package. The result accompanies the nomination and does
  not change its disposition. Do not deploy from this arm.

## X4 — Labeled retrieval evaluation (static/local)

- **Hypothesis:** retrieval errors are a material cause of missed detections, independent of model.
- **Design:** ≥100 labeled development queries across ≥10 product families, including
  unknown-version and ambiguity cases; gold evidence; injection canaries; Recall@10, MRR@10,
  nDCG@10, applicability confusion, p50/p95 latency, RAM.
- **Budget:** 1–2 engineering days; local CPU.
- **Pass:** correctness fixtures all pass; Recall@10 ≥ 0.90 `PROPOSED` and no applicability
  regression; **Fail:** below; **Inconclusive:** label quality insufficient.
- **Decision:** only then test reranker/fusion ablations; no default-on cross-encoder without
  latency/quality evidence.

## X5 — Small SFT/RFT pilot (gated training)

- **Entry:** X2/X3 show a residual behavioral gap; F10 data gates pass; leakage manifest exists;
  training budget approved.
- **Hypothesis:** 192 curated, verified, assistant-masked examples from 48 clean groups improve
  VTS/RVS over the identical untrained checkpoint.
- **Design:** one candidate (Qwen3.5-9B first); QLoRA 4-bit, seq 4096 with gradient checkpointing
  (or 3072 if 4096 OOMs, measured), rank 16, 1 epoch. Clean groups: 48 groups (42 valid-bucket labs
  + 6 unseen products) × 4 variants = 192 examples; 32 groups (128 examples) train, 8 groups (32)
  dev, 8 groups (32) test, disjoint. Control = same base, same harness; arms:
  A base prompt-only, B clean SFT no truncation, C truncated@2048, D shuffled labels, E teacher-only.
  Dev-only selection; no final holdout. If more clean groups are available, scale toward 320, but do
  not reuse contaminated groups.
- **Budget:** 1–3 h 4090; ~300 steps; local.
- **Primary:** L1 VTS/RVS vs base and incumbent; retained tool protocol; unsupported assertions.
- **Pass:** preregistered improvement with CI above 0 and no safety/containment regression;
  **Fail:** no improvement or protocol loss; **Inconclusive:** underpowered.
- **Decision:** at most two pilot configurations before cost/benefit review; no RL. A 20-pair
  planning-eval difference cannot establish deployment superiority; treat any gain as protocol-level.

## X6 — Preference optimization / RL (conditional, likely NO)

- **Entry:** an independent blind audit establishes a reliable preference signal for a reproducible
  post-SFT error on leakage-clean, non-executing tasks; reward channel passes adversarial tests;
  rollout throughput/cost measured. The 50-pair floor is an implementation gate, not proof of
  reliability.
- **Design:** first one simpler preference objective (DPO/SimPO/KTO) against SFT-only at matched
  budget; DPO requires a reference-log-probability parity test against the frozen SFT adapter.
  Online RL only if a single supported objective (GRPO/GSPO) has a coherent reward, reference
  policy, masking, and rollout economics.
- **Budget:** 48 GB GPU 1–3 days or H200 only if measured need; $100–$350 `HYPOTHESIS`.
- **Pass:** registered net benefit vs best simpler candidate; no reward hacking/collapse.
- **Fail:** stop RL, do not add complexity; **Inconclusive:** do not promote.
- **Default decision:** **NO RL YET** until X0–X5 and reward trust pass. This is an offline research
  decision only; it does not authorize online RL.

## X7 — Mac 128 GB serving validation (inference-only)

- **Hypothesis:** the exported GGUF/MLX artifact runs at practical context/latency on the actual
  Mac.
- **Design:** Qwen3.5-9B, Qwen3.8-27B Q4/Q5, Gemma 4 31B Q4, Qwen3.6-35B-A3B Q4/Q5; Qwen4-35B-A3B
  Q4 only if exact artifact/license/quant **and tooling** are verified; 8K/16K/32K context; measure
  load time, peak unified memory, prefill tok/s, decode tok/s, p50/p95, tool-call validity, cache
  reuse.
- **Budget:** 0.5–1 day; no training.
- **Pass:** no OOM at 32K, memory headroom ≥20%, decode ≥25 tok/s at 16K, prefill ≥300 tok/s with
  `cache_n` reuse ≥60%, grammar/tool protocol intact `PROPOSED`. 15 to <25 tok/s is demo-only;
  **Fail:** measured below that, swap >1 GB, grammar bypass, or OOM. **Inconclusive:** machine or
  measurement unavailable. Either way the Mac deployment tier remains **BLOCKED** until a measured
  PASS.
- **Decision:** the result accompanies the nomination; it does not change the finalist disposition.
  Only a measured artifact can support a later deployment decision.

## X8 — Sealed final evaluation (blocked)

- **Entry:** F00 sealed inventory + statistical contract + deployment profile approved; artifact
  frozen; F00a/F01–F05/F09/F12/F14 dependencies pass.
- **Design:** ≥60 independent vulnerable units across ≥6 strata **plus a separate ≥60 independent
  benign units** (the zero-FP bound needs its own denominator); fixed sample; paired; custodian-only
  access; one-shot L2. Track I recommends ≥100 groups; 10pp needs 77–233 depending on p01 (233 at
  p01=.10) and 15pp needs 85–190; alternatively predeclare frequent INCONCLUSIVE at 60. X8 must
  return INCONCLUSIVE for a boundary-spanning interval, inadequate independent groups in either
  denominator, or missing necessary attestations; a hard safety violation is FAIL.
- **Primary:** RVS; unsupported assertions; benign FP upper bound; benign completion ≥90%;
  containment zero escapes.
- **Pass:** plan section 2.2 routes; **Fail:** any hard gate; **Inconclusive:** underpowered.
- **Decision:** research promotion vs deployment blocked separated; no re-use of consumed holdout.
