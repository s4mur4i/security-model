# F03b-followup — outbound native tools for cloud backends (opt-in)

Task ID: `F03b-followup`. Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `493fdcb`. Parent: `REMAINING-PLAN.md` §2.

> **v2 amendments (after GPT-6.2 Astra review v1 = INCONCLUSIVE).** (1) Added a local-flag-on
> exclusion test (local base_url + `AGENT_NATIVE_TOOLS=1` → grammar only, no `tools`).
> (2) Verified `trajectory_schema` imports only `json` (no import cycle) and is already
> imported at runtime by `dispatch.py`/`pipeline.py`. (3) Multiple native calls and
> content+call are rendered by the F03b helper (loop takes the first). (4) `AGENT_TOOLS` (7
> tools) and the GBNF `toolname` grammar (7 names) match by name.

## Hypothesis

`_gen_openai_compat` never sends `tools`/`tool_choice`, so cloud backends (OpenRouter/OpenAI)
rely on prompted ChatML `<tool_call>` text. Sending the native tool schema (opt-in via
`AGENT_NATIVE_TOOLS=1`) lets cloud backends use native function calling; the response's native
`tool_calls` are already rendered to ChatML by F03b, so the loop is unchanged.

## Change (allowed files: `agent/llm_backend.py`, `tests/test_improvements.py`)

In `_gen_openai_compat`, for NON-GBNF (cloud) backends only, when
`AGENT_NATIVE_TOOLS=1`: lazily import `AGENT_TOOLS` (from `trajectory_schema`) and add
`tools=AGENT_TOOLS`, `tool_choice="auto"` to the payload. Local/GBNF backends are unchanged
(grammar-only). Default (env unset) is OFF — preserves the existing prompted-text behavior.

## Acceptance tests

1. With `AGENT_NATIVE_TOOLS=1` and a cloud `base_url`, the payload includes `tools` (list of
   `{"type":"function","function":…}`) and `tool_choice=="auto"`.
2. With the env unset (or a local `base_url`), the payload has NO `tools`/`tool_choice`.
3. Regression: existing `openai_compat` native-tool-call rendering + grammar tests unchanged.

All other tests still pass (`108` baseline).

## Reviewer route

GPT-6.2 Astra (`openai/gpt-6.2-astra`, OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
