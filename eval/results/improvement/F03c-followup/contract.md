# F03c-followup — JSON-aware thought-stripping

Task ID: `F03c-followup`. Revision: v4. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `b86fde3`. Parent: `REMAINING-PLAN.md` §2.

> **v4 amendments (after GPT-6.2 Astra reviews v2/v3 = FAIL on block-removal edge cases).**
> Simplified to a single, unambiguous semantic: `_strip_tool_call` returns the reasoning text
> BEFORE the first `<tool_call>` (everything from the first `<tool_call>` onward is the call,
> parsed separately). This eliminates all "which closer / trailing junk / quoted delimiter"
> ambiguity — call arguments can never reach the thought. The loop is single-call-per-turn, so
> no real prose is lost.

## Hypothesis

`loop.py` strips the tool call from the assistant turn with `TOOLCALL_RE.sub`, which
truncates at the first `}` — so a `}` inside an argument string leaves call fragments in the
`thought` text (which reaches `typed` → the scorer's `service_identified`). A JSON-aware
removal span fixes this.

## Change (allowed files: `agent/loop.py`, `tests/test_improvements.py`)

`_strip_tool_call(text)` returns the trimmed reasoning text BEFORE the first literal
`<tool_call>` (or the trimmed whole text when no `<tool_call>` is present). Use it for both
the malformed-recovery salvage and the valid-turn `thought`.

## Acceptance tests

1. `_strip_tool_call('Think.\n<tool_call>{"name":"cve_lookup","arguments":{"query":"use } and {"}}</tool_call>')`
   → `"Think."` (no `}` fragment).
2. Regression: existing loop/parser tests unchanged.

All other tests still pass (`108` baseline).

## Reviewer route

GPT-6.2 Astra (`openai/gpt-6.2-astra`, OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
