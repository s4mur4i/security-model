# F03b — Handle native tool_calls in the API adapter (no silent drop)

Task ID: `F03b` (child of F03). Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `fd74fb4`. Parent plan: `dramatic_lift_improvement_plan.md` §4/F03.

> **v2 amendments (after GPT-6 Astra review v1 = FAIL).** (1) Escaped protocol-significant
> `<`/`>` as `\u003c`/`\u003e` in the rendered JSON (embedded `<tool_call>`/`</tool_call>`
> cannot break the framing). (2) Skip non-dict call/`function` entries instead of raising.
> (3) Reconciled the argument rule: non-dict/string arguments → `{}`; missing name / non-dict
> entries → skipped. (4) Documented residual: a literal `}` inside a string value still
> truncates the non-greedy `\{.*?\}` regex (a pre-existing ChatML text-protocol limitation,
> not F03b-specific); `finish_reason="tool_calls"` with no call array is a silent-empty
> residual.

## Hypothesis

`_gen_openai_compat` reads only `message.content`; a backend returning native
`message.tool_calls` (with `content=None`) is silently dropped as an empty final answer.
Rendering native `tool_calls` into ChatML `<tool_call>` text lets the existing loop parser
handle them — no silent drop, no full native-tool rewrite.

## Defect (re-verified)

`agent/llm_backend.py:347`: `content = message.get("content") or ""` — native `tool_calls`,
`tool_call_id`, and `finish_reason` are all ignored. `chatml_to_messages` maps tool turns to
`user` role (text protocol), so native tool-call responses are outside the adapter's model.

## Allowed files

- `agent/llm_backend.py`
- `tests/test_improvements.py`

## Change

1. Add module-level `_native_tool_calls_to_chatml(tool_calls) -> str`: render OpenAI-style
   `{id,type,function:{name,arguments}}` calls into ChatML
   `<tool_call>{"name":…,"arguments":{…}}</tool_call>` blocks (arguments may be a JSON
   string; non-dict/non-string → `{}`). Invalid/missing-name calls are skipped.
2. `_gen_openai_compat`: when `message.tool_calls` is present, append the rendered ChatML
   to `content` before `trim_turn` (never silently drop a native call).

**Documented scope (deferred):** the adapter does NOT yet SEND `tools`/`tool_choice`, and
the loop executes only the FIRST tool call per turn (single-call-per-turn by design).
Backend matrix: local = GBNF ChatML; cloud/OpenRouter = prompted ChatML text; native
tool_calls responses are now rendered (accepted), not requested.

## Acceptance tests (frozen)

1. Valid native tool_call → rendered ChatML with `name` + parsed `arguments`.
2. `arguments` as a JSON string → parsed into a dict; invalid JSON string / non-dict → `{}`.
3. Multiple native calls → multiple ChatML blocks (loop takes the first).
4. Missing `name` / non-dict call or `function` entry → skipped (empty output).
5. `_gen_openai_compat` integration: a mocked response with `tool_calls` + empty `content`
   returns the rendered ChatML (not `""`).
6. Embedded `<tool_call>`/`</tool_call>` in an argument value is escaped (`\u003c`/`\u003e`)
   and round-trips through the parser.

All other tests still pass (`104` baseline).

## Rollback

`git checkout -- agent/llm_backend.py tests/test_improvements.py`.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
