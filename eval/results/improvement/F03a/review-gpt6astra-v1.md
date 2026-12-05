# Independent critic review

- model resolved: `openai/gpt-6-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 2656, "completion_tokens": 6154, "total_tokens": 8810, "cost": 0.3408925, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 2653, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.3408925, "upstream_inference_prompt_cost": 0.0331925, "upstream_inference_completions_cost": 0.3077}, "completion_tokens_details": {"reasoning_tokens": 4660, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

## 1. OVERALL VERDICT: INCONCLUSIVE

**The core validation change looks correct, but resolve the robust-fallback boundary question below before accepting v1.** No code was executed.

## 2. FINDINGS

### F1 — MEDIUM, unresolved: fallback may reinterpret a non-object body as a call
**Ref:** `robust_parse_tool_call`, `raw_decode(tail[brace:])`; frozen acceptance test 5.

`_parse_call_obj` correctly rejects lists and other non-dict objects. However, rejection by `parse_tool_call` does not terminate robust parsing: it proceeds to the recovery path.

Consider:
```text
<tool_call>[{"name":"run_tool","arguments":{}}]</tool_call>
```

If the omitted `tail`/`brace` preparation finds the first `{`, recovery decodes the **nested object**, not the outer list, and returns a call. That would violate “non-object body → None.”

The diff omits the relevant preparation lines, so this is **a conditional finding, not a claimed reproduced failure**. Such behavior could predate this patch, but it remains relevant to the frozen acceptance criterion. The added list-of-strings test does not discriminate this case.

**Remedy:** Run Q-F03a-01 below. If it fails, preserve top-level/tag boundaries during recovery instead of recovering an object from inside a rejected non-object body. Retain support for complete JSON inside an unclosed tag.

### F2 — INFO: name-only calls produce empty arguments; acceptable under this contract
**Ref:** `_flat_args`, `_parse_call_obj`.

Yes:
```python
_parse_call_obj({"name": "run_tool"}) == ("run_tool", {})
```

Both argument keys are absent, and flat reconstruction has no remaining keys. Consequently, a caller dispatching accepted calls would dispatch this one with empty arguments.

This is **not silent coercion of a non-dict argument value**. The frozen contract permits absent arguments to use flat reconstruction and does not require a nonempty argument dictionary or tool-specific required-field validation. On that contract, accepting it is reasonable; required-field validation belongs downstream.

This changes the previous **bare-form** behavior, whose `if flat:` check rejected empty reconstruction. Tagged name-only calls already produced `{}`.

**Remedy:** Add an explicit regression test documenting the intended behavior. Treating missing required tool fields as malformed would require an additional policy, not merely this fix.

### F3 — INFO: selected-name validation is sufficient for the stated contract
**Ref:** `name = obj.get("name") or obj.get("function_name")`.

- No valid, nonempty JSON string is falsy.
- A selected non-string `function_name` is rejected.
- `not isinstance(name, str)` alone would allow `""`, but the actual condition also checks `not name`.
- Whitespace-only strings pass; the contract says **nonempty**, not nonblank.
- A falsy invalid primary value, such as `0`, can yield to a valid `function_name`. A truthy non-string primary value is selected and rejected.

Thus the **returned name** is always a nonempty string. The code does not independently validate both supplied alias fields, but the frozen contract does not clearly require that.

**Remedy:** No blocking change. Add alias/empty-name cases to document the selection policy.

### F4 — INFO: argument-key precedence is correct
**Ref:** `_parse_call_obj` argument selection.

Precedence is based on **key presence**, matching the previous selection rule:

1. Present `arguments` wins.
2. Otherwise, present `parameters` wins.
3. Otherwise, reconstruct flat arguments.

For example:
```json
{"name":"run_tool","arguments":null,"parameters":{"tool":"httpx"}}
```
is rejected. There is no fallback to `parameters` or hoisted keys after invalid `arguments`. Conversely, valid `arguments` wins even if `parameters` is invalid.

**Remedy:** Add this both-keys-present case as a regression test.

### F5 — LOW: the added tests do not cover several important branches
**Ref:** `test_tool_call_parser_rejects_non_object_arguments`.

The new test covers useful positive and negative cases, including Boolean arguments. It does not directly exercise `parse_tool_call`, argument-key conflicts, invalid `parameters`, alias validation, name-only reconstruction, or the nested-object/non-object recovery boundary.

**Remedy:** Add focused cases for those branches. Existing fixtures may cover some valid aliases and unclosed tags, but their contents and results were not supplied.

### Recovery and second-call handling

The retained `raw_decode` mechanism supports **complete JSON objects** without closing tool tags, and bare complete objects. It does not repair truncated JSON.

`JSONDecoder.raw_decode` decodes one JSON value and stops at its end. It does **not** merge or consume a subsequent `<tool_call>` after a complete first object. Ignoring its returned end position permits trailing material; it does not make that material part of the decoded object.

However, **selection before decoding is a separate issue**. Depending on the omitted `tail`/`brace` logic, recovery could start inside a nested object or potentially in a later tag. That is not decoder over-consumption. Exact boundary behavior remains unverified.

### Caller compatibility

Successful returns remain `(nonempty_string, dict)`, and failures remain `None`; no `(name, None)` sentinel was introduced. Therefore, callers conforming to the existing API remain **return-shape compatible**.

The source of `pipeline.py:136`, `chat.py`, and `tui.py` was not supplied. I cannot independently certify their `None` handling or malformed-counter integration.

## 3. Independently verified versus unverified

**Verified by static inspection:**
- Explicit non-dict arguments are rejected by the shared helper.
- Flat reconstruction excludes the four reserved keys.
- Tagged and recovery paths delegate validation to the helper.
- Argument precedence and selected-name validation behave as described.
- The public return shape is unchanged.

**Unverified:**
- Runtime test results, including the 103-test baseline.
- Existing `parameters`, `function_name`, and unclosed-tag fixtures.
- Omitted regex and recovery-boundary preparation.
- Actual caller handling and downstream dispatch/recovery behavior.

## 4. Specialist question

**Q-F03a-01 — Does robust recovery preserve the outer JSON type?**

Smallest discriminating regression:
```python
text = '<tool_call>[{"name":"run_tool","arguments":{}}]</tool_call>'
assert loop.robust_parse_tool_call(text) is None
```

**Required result:** `None`, under frozen acceptance test 5.

If recovery searches for the first `{` inside the list, the expected failure mode is returning `("run_tool", {})`. That is a conditional prediction, not an observed result.

## 5. Recommendation: accept-with-changes

Add the discriminating boundary regression and targeted precedence/API tests. Fix recovery boundaries if Q-F03a-01 fails, and verify the named callers and existing suite before final acceptance. The visible shared-helper implementation otherwise addresses the stated coercion and tagged-flat-form defects.
