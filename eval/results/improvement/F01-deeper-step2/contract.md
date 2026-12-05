# F01-deeper (step 1) — evidence-scoped grounding

Task ID: `F01-deeper-step2`. Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `205243b`. Parent: `REMAINING-PLAN.md` §2 (F01-deeper).

> **v2 amendments (after GPT-6.2 Astra review v1 = INCONCLUSIVE).** `_obs` (target-controlled
> tool output) is now STRIPPED from persisted artifacts (report JSON/MD + Phase 8
> `findings.jsonl`) and kept only in the in-memory report passed to the scorer. Added a
> loop→scorer test (the observation flows `loop → generate_report → finding` and the scorer
> grounds against it). Confirmed `_clean(None)` → `""`, so legacy findings fall back to global.

## Hypothesis

`_finding_grounded` compares a finding's text against the WHOLE tool output, so a finding can
be "grounded" by a token in an unrelated observation. Linking each finding to the SPECIFIC
tool observation it references (`_obs`), and grounding the per-claim check against that
observation, prevents cross-observation false grounding.

## Change (allowed files: `agent/loop.py`, `agent/verify.py`, `eval/benchmark/scorer.py`, `tests/test_improvements.py`)

- `loop.py`: track the most recent NON-report tool result as `last_observation`; when
  `write_report` is recorded, attach `rec["_obs"] = last_observation`.
- `verify.py` `generate_report`: pass `_obs` through the sanitized finding (truncated to 2000).
- `scorer.py`: the per-claim `unsupported_claim` check grounds each finding's identity
  against `f["_obs"]` (scoped) when present, falling back to the whole tool output when absent.

This is a structural step toward claim-linked evidence; it does NOT by itself resolve
affirmative-vs-negated mention (a further evidence standard is still needed).

## Acceptance tests

1. A finding whose evidence matches the GLOBAL tool output but NOT its own `_obs` is
   `unsupported` (scoped rejects cross-observation grounding).
2. A finding whose evidence matches its OWN `_obs` is supported.
3. Regression: existing 112 tests unchanged (findings without `_obs` fall back to global).

## Reviewer route

GPT-6.2 Astra (`openai/gpt-6.2-astra`, OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
