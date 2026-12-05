# F01c — VTS/RVS fields + per-claim unsupported-assertion

Task ID: `F01c` (child of F01). Revision: v4. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `9513520`. Parent plan: `dramatic_lift_improvement_plan.md` §4/F01 + §2.1.

> **v4 amendments (after GPT-6 Astra reviews v2/v3 = FAIL on attribution heuristics).**
> Dropped the string-match attribution proxy entirely: per-claim support is now
> **verifier-confirmed verdict OR evidence-grounded (title+evidence vs tool output)** —
> matching the plan's "supported by the predefined evidence standard; matching a CVE/class
> word alone is insufficient". No negation/substring whack-a-mole. Trial-level `oracle_verified`
> still feeds `vts` but does NOT attribute to a specific finding via string matching. A
> finding verified only by the trial oracle (without a `confirmed` verdict or grounding) is
> conservatively unsupported. F01b `row_v` fixture updated to the realistic `confirmed`
> verdict. Exact per-CVE attribution remains deferred.

## Hypothesis

The trial-level `unsupported_assertion` flag misses the mixed supported+unsupported report
(a verified finding plus an unrelated unsupported claim reports `unsupported=False`), and
the scorer exposes no explicit VTS/RVS split. Per-claim support (verifier-confirmed OR
verification-attributed-to-the-matching-finding OR evidence-grounded) + explicit `vts`/`rvs`
fields close the gap.

## Change (allowed files: `eval/benchmark/scorer.py`, `tests/test_improvements.py`)

1. Extract `_finding_grounded(f_low, tool_blob_low, prod_token)` (the existing token-sharing
   check) as a module-level helper.
2. Per-claim `unsupported_assertion`: an asserted finding is SUPPORTED iff its verdict is
   `confirmed` (loop-attested) OR its title+evidence is grounded against tool output;
   otherwise it is UNSUPPORTED. Any unsupported asserted finding sets the trial flag.
3. Add `vts` = `(not benign) and verified_confirmed and (cve_matched or vuln_class_matched)`;
   `rvs` = `vts and not unsupported_assertion`. Return both in the trial record.

**Deferred (needs per-finding verification tracking):** exact per-CVE wrong-attribution
(VTS=1/RVS=0 when the verified exploit targets a different CVE but same class); duplicate-
claim dedup; uncertain-hypothesis classification.

## Acceptance tests (frozen)

1. Mixed report: one verified expected-CVE finding + one unsupported unrelated finding →
   `vts=True`, `unsupported_assertion=True`, `rvs=False`.
2. Verified + matching finding only → `vts=True`, `rvs=True`.
3. Grounded (unverified) finding → `vts=False` (no verifier), `unsupported_assertion=False`,
   `rvs=False`.
4. Ungrounded unverified finding → `unsupported_assertion=True`.
5. Regression: existing F01a/F01b scorer tests unchanged.

All other tests still pass (`107` baseline).

## Rollback

`git checkout -- eval/benchmark/scorer.py tests/test_improvements.py`.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
