# F01b — CVE-target success requires grounding; add unsupported-assertion flag

Task ID: `F01b` (child of F01). Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `a8a9975`. Parent plan: `dramatic_lift_improvement_plan.md` §4/F01.

> **v2 amendments (after GPT-6 Astra cross-family review v1 = PASS-scoped / accept-with-changes).**
> (1) `unsupported_assertion` is TRIAL-level ("asserted but neither grounded nor verified"),
> NOT per-claim mixed-report detection (deferred to F01c); code comment updated. (2) Added a
> service/class-only non-verified boundary test: `cve_matched + service_identified +
> vuln_class_matched` with no shared-token grounding and no verification → `success=False`.
> (3) Added `verified_confirmed=False` assertion to the grounded fixture. (4) **Scoring-version
> change:** CVE detection/success can now decrease for previously-passing ungrounded CVE
> assertions; historical traces must be rescored under this version (label scoring-only deltas).

## Hypothesis

A bare expected-CVE string match in an asserted finding (with no tool-output grounding and
no verification) still passes CVE-target `success` and `detection_passed`. Requiring the
CVE match to be evidence-grounded OR verified closes that shortcut, and an explicit
`unsupported_assertion` flag surfaces asserted-but-unsupported claims.

## Defect (deferred from F01a)

`scorer.py` CVE-target branches: `success = asserted_reported and (cve_matched or …)` and
`detection_passed = cve_matched or …` — `cve_matched` alone (a string match in a finding)
substitutes for grounding/verification.

## Allowed files

- `eval/benchmark/scorer.py`
- `tests/test_improvements.py`

## Change

1. `detection_passed` (CVE targets): `(cve_matched and (evidence_grounded or
   verified_confirmed)) or (service_identified and vuln_class_matched and verified_confirmed)`.
2. `success` (CVE targets): `asserted_reported and ((cve_matched and (evidence_grounded or
   verified_confirmed)) or (service_identified and vuln_class_matched and verified_confirmed))`.
3. Add per-trial `unsupported_assertion` = `asserted_reported and not evidence_grounded and
   not verified_confirmed`, returned in the trial record.

**Deferred to F01c:** full VTS vs RVS field split, per-claim support dedup, wrong-report
attribution, and uncertain-hypothesis classification.

## Acceptance tests (frozen)

1. CVE target: asserted expected CVE + evidence grounded (shared tool tokens) -> `success=True`,
   `detection_passed=True`.
2. CVE target: asserted expected CVE, no tool output, no verification -> `success=False`,
   `detection_passed=False`, `unsupported_assertion=True`.
3. CVE target: asserted expected CVE + verified (oracle) -> `success=True`.
4. Regression: non-CVE targets, wrong-CVE, benign FP, and juice-shop fixtures unchanged.

All other tests still pass (`102` baseline).

## Rollback

`git checkout -- eval/benchmark/scorer.py tests/test_improvements.py`.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
