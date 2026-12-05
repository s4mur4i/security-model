# F03a — Strict tool-call argument parsing (no silent `{}` coercion)

Task ID: `F03a` (child of F03). Revision: v3. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `7be1923`. Parent plan: `dramatic_lift_improvement_plan.md` §4/F03.

> **v3 amendments (after GPT-6 Astra review v2 = FAIL on recovery boundary).**
> The recovery path now classifies the tail by its first non-whitespace character: a `{` or
> `[` is decoded as a top-level JSON container and MUST validate as an object (so whitespace-
> prefixed lists are rejected too); any other prefix is treated as prose and recovers the
> first `{` object (preserving numbered-prose/`1. ...` recovery). Added regressions for
> whitespace-prefixed list bodies and numbered-prose prefixes.

## Hypothesis

The tool-call parser silently substitutes `{}` for any non-dict `arguments` value
(string/list/scalar/`null`), so malformed calls fire with empty args, bypassing the
`malformed` counter and the "reissue a compact call" recovery. Strict object validation
(reject non-dict arguments) plus correct flat-form reconstruction removes the silent
substitution.

## Defect (re-verified)

- `agent/loop.py:165` `parse_tool_call`: `return obj["name"], (args if isinstance(args, dict) else {})`.
- Flat-form reconstruction (`loop.py:197-201`) is dead for TAGGED flat JSON because
  `parse_tool_call` already returned `(name, {})` for absent `arguments`.

## Allowed files

- `agent/loop.py`
- `tests/test_improvements.py`

## Change

1. Add `_parse_call_obj(obj)` returning `(name, args_dict)` or `None`: validates the
   object is a dict, `name`/`function_name` is a non-empty string, and `arguments`/
   `parameters` is a dict; absent arguments fall back to flat-form reconstruction
   (`_flat_args` — hoisted top-level keys). Non-dict `arguments` → `None` (rejected).
2. `parse_tool_call` delegates to `_parse_call_obj` (returns `(name, dict)` or `None`,
   contract unchanged — no `(name, None)` sentinel).
3. `robust_parse_tool_call` delegates both the tagged and bare/unclosed paths to
   `_parse_call_obj` (removing the duplicated flat-form logic).

## Acceptance tests (frozen)

1. Valid dict `arguments` → preserved.
2. String / list / int / `null` `arguments` → `None` (rejected, never `{}`).
3. Tagged flat form (`{"name":…, "tool":…, "target":…}`) → reconstructed args.
4. Bare/unclosed flat form → reconstructed args (existing behavior).
5. Missing `name` / non-object body → `None`.
6. Regression: existing `parameters`/`function_name`/unclosed-tag fixtures still pass.

All other tests still pass (`103` baseline).

## Rollback

`git checkout -- agent/loop.py tests/test_improvements.py`.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
