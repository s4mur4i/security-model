# F03c — JSON-aware tool-call extraction (`}` in string values)

Task ID: `F03c` (child of F03). Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `83918b5`. Parent plan: `dramatic_lift_improvement_plan.md` §4/F03 (deferred from F03b).

> **v2 amendments (after GPT-6 Astra review v1 = INCONCLUSIVE/accept-with-changes).**
> (1) Added a direct `parse_tool_call` brace regression (not just `robust_parse_tool_call`).
> (2) Verified `_parse_call_obj` never raises (returns None for non-dict bodies before any
> field access), so moving it outside the `try` is exception-safe. (3) First-tag selection and
> trailing-junk tolerance are equivalent to the prior regex `search`/`json.loads` behavior.
> (4) Legacy `TOOLCALL_RE` thought-stripping still truncates at `}` — documented limitation,
> not fixed here.

## Hypothesis

The tagged tool-call extraction uses the non-greedy regex `\{.*?\}`, which truncates at the
first `}` — so a JSON string value containing `}` (e.g. a query/payload) breaks the call.
Replacing the regex extraction with `json.JSONDecoder.raw_decode` makes the tagged path
JSON-aware (correctly handling nested braces and `}` inside strings).

## Change (allowed files: `agent/loop.py`, `tests/test_improvements.py`)

`parse_tool_call` locates `<tool_call>`, then `raw_decode`s the JSON object from the tag's
tail (after `lstrip`) and delegates to `_parse_call_obj`. The legacy `TOOLCALL_RE` is kept
only for thought-stripping in the loop (not parsing).

## Acceptance tests (frozen)

1. `robust_parse_tool_call('<tool_call>{"name":"cve_lookup","arguments":{"query":"use } and { braces"}}</tool_call>')`
   → `("cve_lookup", {"query": "use } and { braces"})`.
2. Regression: all existing parser fixtures (tagged/unclosed/bare/flat/non-object) unchanged.

All other tests still pass (`108` baseline).

## Rollback

`git checkout -- agent/loop.py tests/test_improvements.py`.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
