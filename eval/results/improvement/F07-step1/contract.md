# F07 (step 1) — resource accounting + state-ledger completeness

Task ID: `F07-step1`. Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `622d55f`. Parent: `REMAINING-PLAN.md` §2 (F07).

> **v2 amendments (after GPT-6.2 Astra review v1 = FAIL).** Attestation probe turns now use a
> distinct `role` (`"attestation"` / `"attestation_result"`), NOT `"assistant"`/`"tool"`, so the
> scorer's model-usage metrics (`used_exploit`, `premature_exploit`, `tool_seq`) are NOT
> polluted by loop-authored probes. Added an active-mode test asserting the probe is recorded
> with the distinct role and is NOT attributed to the model's `run_exploit` usage.

## Hypothesis

The engagement telemetry misses (a) an explicit per-tool invocation count (`tool_counts`) and
(b) the ACTIVE-mode attestation probes (`run_exploit` for in-band RCE and OOB callback) in the
`typed` state ledger. Recording both makes the "state ledger + resource accounting" F07 exit
criteria explicit and complete.

## Change (allowed files: `agent/loop.py`, `tests/test_improvements.py`)

- Add `tool_counts` (a `Counter`) incremented on every `disp(...)` call that RETURNS — main
  loop and attestation probes (a dispatch that raises is not counted) — and return it in the
  engagement dict.
- Record the attestation `run_exploit` dispatches (in-band `_fire` and OOB probe) in `typed`
  with the distinct roles `"attestation"` (the dispatch) and `"attestation_result"` (the
  result), so they are in the ledger but not attributed to the model's tool use.

This is step 1 of F07. The "no-progress loop detection" and "separate L1 ablations" sub-items
are NOT part of this change (the loop already has consecutive same-call / same-tool / error
streak guards).

## Acceptance tests

1. Safe-mode engagement with a fake LLM returns `tool_counts == {"cve_lookup": 2, "knowledge_lookup": 1}`.
2. Regression: existing 110 tests unchanged (attestation probes are recorded, not removed).

## Reviewer route

GPT-6.2 Astra (`openai/gpt-6.2-astra`, OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
