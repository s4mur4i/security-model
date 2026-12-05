# F07 (step 2) — non-consecutive no-progress loop detection

Task ID: `F07-step2`. Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `19ef4b3`. Parent: `REMAINING-PLAN.md` §2 (F07 remainder).

> **v3 amendment (after GPT-6.2 Astra review v2 = FAIL).** When the CONSECUTIVE guard nudges a
> signature that is already at/above the budget threshold (3rd occurrence), it also marks that
> signature as warned, so the next occurrence stops regardless of ordering. Added the reverse
> A B A A B A trace (warning at step 4, stop at step 6) and the step count for the first trace.

## Hypothesis

The existing stall guards only catch a call repeated CONSECUTIVELY (`repeated_identical_call`)
or the same tool hammered consecutively (`same_tool_stall`). A no-progress loop that
ALTERNATES between tools with identical arguments (A→B→A→B→A…) evades both. Tracking each
call signature's total count catches this: 3rd occurrence nudges once, 4th aborts.

## Change (allowed files: `agent/loop.py`, `tests/test_improvements.py`)

Add `sig_counts` (a `Counter`) incremented per call signature; after the consecutive guard,
if a signature has been issued 3+ times across the engagement, inject one pivot nudge, then
abort with the existing `repeated_identical_call` stop reason on the next occurrence. Distinct
arguments produce distinct signatures, so iterative same-tool exploration is unaffected.

## Acceptance tests

1. `cve(log4j)` at steps 1,3,5,7 (with other tools between) stops with
   `repeated_identical_call` at step 7.
2. Three DISTINCT `cve_lookup` queries do NOT trip the guard (final_answer).

## Reviewer route

GPT-6.2 Astra (`openai/gpt-6.2-astra`, OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
