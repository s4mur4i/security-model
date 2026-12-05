# Remaining Work Plan — post-static-fix phase (rev 2, after GPT-6.2 Astra review)

Owner: lead/integrator. Date: 2026-12-05. Git baseline: `3397d84` (pushed).
Parent: `dramatic_lift_improvement_plan.md` v2.1.

> **Review disposition (GPT-6.2 Astra, `openai/gpt-6.2-astra`): FAIL for live execution.**
> Incorporated here: (1) "now unblocked" narrowed — Docker TCP is an *access* fix, not a
> containment proof; (2) full F00–F14 crosswalk incl. F07/F08/F11; (3) explicit F04/F05
> dependencies; (4) measurement design moved BEFORE the decision-bearing baseline; (5) F05
> pinned + provisional; (6) F14 independence/release rule; (7) exit decisions for follow-ups.

State: 10 fixes PASS-gated (F10a/b, F02, F01a/b/c, F03a/b/c, F06), F00 contract v3
(document-readiness PASS), F00a planning drafted, **108 tests passing**. Docker TCP socket
is enabled — this restores *access*, not containment.

## 0. Full crosswalk (F00–F14)

| ID | Title | Status |
|---|---|---|
| F00 | freeze contract / cohort / metric / split ownership | PASS (document readiness); leakage graph + stats design + sealed-final OPEN |
| F00a | minimum containment before live activity | NOT RUN (planning drafted) — BLOCKING all live runs |
| F01 | scorer semantics | PASS (F01a/b/c); structured evidence linkage deferred (F01-deeper) |
| F02 | oracle attribution | PASS (token-bound) |
| F03 | tool protocol | PASS (F03a/b/c); outbound native tools + JSON-aware thought-strip deferred |
| F04 | tool/lab readiness + reset | NOT RUN (needs F00a) |
| F05 | corrected baseline + harness repair | NOT RUN (needs F00a + measurement freeze) |
| F06 | retrieval correctness | PASS (mis-anchor + ordering); NEW-2 ranking deferred (needs labels) |
| F07 | state ledger + progress-aware stopping + resource accounting | NOT RUN |
| F08 | scoped execution + browser containment (optional) | NOT RUN (needs F02 + threat model) |
| F09 | model selection bake-off | NOT RUN (conditional on budget/hardware) |
| F10 | training/data correctness | PASS (F10a/b) |
| F11 | sequence/memory optimization feasibility | NOT RUN (needs F10) |
| F12 | data harvest + SFT/RFT pilot | NOT RUN (needs F05 gap + F02 + F10 + F11 + budget) |
| F13 | preference/RL (only if justified) | NOT RUN (conditional) |
| F14 | quantization + macOS + release | NOT RUN (needs all deps) |

## 1. Live gates (access restored; execution still gated)

### F00a — minimum containment (BLOCKING)
- Status: NOT RUN. Docker TCP is an access fix only; containment is unproven until the
  inert matrix passes on the frozen config.
- Prereq: operator freezes concrete scope (hosts/ports/operations), fail-closed external-tool
  policy, evaluator isolation matrix. Then run `F00a/boundary-tests.md` fixtures.
- Done: authorized access works AND untrusted roles are observably denied management-plane /
  prohibited-destination / evaluator-data access (Q-CONTAIN-01); zero violations in the tested
  matrix (not "universal containment"); independent critic PASS on exact config hashes.
- Next: operator supplies frozen scope values; execute fixtures.

### F04 — tool/lab readiness + reset
- Prereq: F00a PASS. Each check maps to its prerequisites; F01a/b/c + F03a/b/c gate evidence
  is bound to the tested revision (unused paths marked N/A with reason).
- Done: each target starts + passes functional readiness + returns to a reference fixture
  state on each of 3 reset cycles (not merely 3 starts); fallback/blocked distinct from PASS.

### F05 — corrected baseline + harness repair
- Prereq: F00a PASS **and** the measurement contract frozen (see §3 — it must precede, not
  follow, this baseline).
- Pin: scorer (SHA256), protocol, fixtures, references, run config. Label the baseline
  PROVISIONAL if any metric-affecting change lands later; specify which comparisons must rerun.
- Done: L0/L1 pass; baseline (v11 vs base vs one API ref) independently recomputed within
  tolerance; no superiority claim from 8 fixtures. Test "a valid evidence ID attached to an
  unsupported claim" is rejected.

## 2. Static follow-ups

### F01-deeper — structured evidence linkage
- **step 2 DONE (PASS, rev 2).** Per-finding evidence reference (`_obs` = last non-report tool
  result) flows loop→report→scorer; per-claim grounding is scoped to it (fallback to global).
  `_obs` stripped from persisted artifacts. GPT-6.2 Astra reviewed 2× → PASS. 115 passed.
  `F01-deeper-step2/decision.json`.
- Remaining: affirmative-vs-negated mention (a stricter evidence standard), plus the labeled-set
  measurement if full claim-linked verification is pursued.

### F06 NEW-2 — retrieval ranking
- **DONE (PASS, rev 2).** `_apply_product_disambiguation` now scores by tier (product match
  as primary key), so appended exact-product CVEs surface above compound/unrelated candidates.
  GPT-6.2 Astra reviewed 2× → PASS. 110 passed. `F06-NEW-2/decision.json`.
- **Deferred:** labeled retrieval set (≥100 queries) → Recall@10/MRR@10 for measured promotion.

### F03c-followup — JSON-aware thought-stripping
- **DONE (PASS, rev 4).** `_strip_tool_call` returns the reasoning prefix before the first
  `<tool_call>` (unambiguous; call args can never leak). GPT-6.2 Astra reviewed 4× → PASS.
  108 passed. `F03c-followup/decision.json`.

### F03b-followup — outbound native tools
- **DONE (PASS, rev 2).** `AGENT_NATIVE_TOOLS=1` sends `tools`/`tool_choice` for cloud
  backends (default off); native `tool_calls` rendered to ChatML by F03b. GPT-6.2 Astra
  reviewed 2× → PASS. 109 passed. `F03b-followup/decision.json`.

### F07 — state ledger + progress-aware stopping + resource accounting
- **DONE (PASS, step 1 + step 2).** `tool_counts` returned; attestation probes recorded in the
  ledger (not model-attributed); non-consecutive no-progress loops (identical signature 3+×
  across the engagement) warn once then stop. GPT-6.2 Astra reviewed → PASS. 116 passed.
  `F07-step1/decision.json`, `F07-step2/decision.json`.
- Remaining: separate L1 ablations (deferred).

### F08 — scoped execution + browser containment (optional)
- Status: NOT RUN (needs F02 + reviewed threat model). Deny-by-default egress, no host
  mounts/socket, protected evidence channel. Any escape fails + disables the feature.

## 3. Measurement + ownership (must precede the decision-bearing baseline)

- Freeze before the first decision-bearing comparison: partitions, leakage groups, pairing,
  inference unit, endpoints, failure/missing-run rules (Q-MEASURE-01).
- Statistical design (leakage_group / task_stratum / inference_cluster + paired fixed-sample
  analysis): custodian-owned, independently accepted before data collection.
- Sealed-final inventory (F14): frozen + access-controlled before any candidate can use it
  for selection.
- Budget: dollar/GPU-hour caps registered before paid runs.
- Deployment profile: only if operational release intended (else research-only).

## 4. Conditional phases (budget/hardware)

### F09 — model bake-off: dev-validation comparison; at most one provisional finalist per
tier; no L2 access.

### F11 — sequence/memory optimization feasibility: needs F10; measured peak memory ≤90%
device; tolerances preregistered.

### F12 — SFT/RFT pilot: needs F05 gap + F02 + F10 + F11 + budget; training-partition-only;
checkpoint selection (not final-only).

### F13 — preference/RL: needs an SFT/RFT-identified residual problem; predeclared entry AND
exit/stop condition; "not pursued" is a valid outcome.

### F14 — quantization + macOS + release: freeze artifact/deployment profile/acceptance
thresholds/benign-set/L2 policy before unsealing; **independence** requires a documented
family comparison (candidate vs reviewer) yielding an unambiguous eligibility decision
(Q-INDEP-01) — plan review is not artifact sign-off; GPT-6.2 Astra cannot sign if it (or its
family) is the candidate. Separate research-only completion from operational release.
