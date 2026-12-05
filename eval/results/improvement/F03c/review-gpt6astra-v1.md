# Independent critic review

- model resolved: `openai/gpt-6-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 1490, "completion_tokens": 4024, "total_tokens": 5514, "cost": 0.2198175, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 1487, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.2198175, "upstream_inference_prompt_cost": 0.0186175, "upstream_inference_completions_cost": 0.2012}, "completion_tokens_details": {"reasoning_tokens": 2587, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

## 1. OVERALL VERDICT

**INCONCLUSIVE — recommend accept-with-changes, conditional on resolving the non-object/recovery checks and adding a direct-parser regression test.**

The extraction change is sound for a valid tagged JSON object, including braces inside strings. However, the supplied diff omits the helper, recovery implementation, and stripping regex needed to establish all requested compatibility properties. No blocking defect is conclusively demonstrated.

## 2. FINDINGS

### F1 — MEDIUM: Non-object handling depends on an unseen helper; exception containment changed

**Ref:** `agent/loop.py::parse_tool_call`, `_parse_call_obj`

**Concern:** `raw_decode` accepts any JSON value—not just objects. Thus, scalar and array bodies now reach `_parse_call_obj`.

- If `_parse_call_obj` explicitly returns `None` for non-dicts, strict parsing still rejects those bodies correctly.
- Its implementation is not supplied, so that rejection cannot be independently confirmed.
- Importantly, `_parse_call_obj(obj)` moved **outside** the `try`. Any exception it raises now propagates; previously, exceptions from that helper invocation were caught.

For an array body, returning `None` and letting `robust_parse_tool_call` attempt recovery is a reasonable separation of responsibilities. But it requires the helper to return normally. The recovery implementation is also absent, so its resulting behavior cannot be verified.

**Remedy:** Inspect the helper’s type guard and non-raising behavior. If those guarantees are absent, explicitly reject non-dicts and preserve the previous exception containment. Verify that array recovery remains baseline-equivalent.

### F2 — MEDIUM: The added test does not isolate the changed extraction path

**Ref:** `tests/test_improvements.py::test_tool_call_parser_rejects_non_object_arguments`

**Concern:** The new assertion satisfies the frozen acceptance example, but calls only `robust_parse_tool_call`. Recovery could make that assertion pass even if `parse_tool_call` remained broken.

**Remedy:** Add the same brace-containing assertion directly against `parse_tool_call`. Retain the wrapper assertion. This provides discriminating coverage of the actual change.

### F3 — LOW: Retained thought stripping has an unresolved, pre-existing limitation

**Ref:** Legacy `TOOLCALL_RE` and its `TOOLCALL_RE.sub` use in the loop

**Concern:** Successful JSON-aware parsing does not repair regex-based removal of the call from the thought text. If the regex truncates as described, stripping can leave argument fragments or closing tags in the extracted thought.

The exact residual text cannot be determined without the regex and stripping call site. Non-greedy regexes can also backtrack depending on their suffix, so the complete pattern matters.

Leaving this regex unchanged is **explicitly permitted by the frozen contract**; therefore, this is not by itself a scope violation or a newly introduced stripping regression. Whether the remaining limitation is acceptable depends on how the thought text is subsequently used.

**Remedy:** Verify and document the actual stripping result. If clean thought extraction is required, use a JSON-aware removal span in a separately scoped change, rather than assuming the parser fix addresses stripping.

### F4 — LOW: Malformed-content compatibility is not fully established

**Ref:** `agent/loop.py::parse_tool_call`, opening-tag selection and ignored decode endpoint

**Concern:** Two boundary behaviors warrant comparison:

1. A valid JSON prefix followed by junk is accepted because the returned endpoint is ignored. Although `json.loads` rejects trailing junk in its input, the old implementation supplied only a regex capture—not the entire tag body. Consequently, the diff does **not** establish that this is newly looser.
2. The new code commits to the first opening tag. With a malformed/non-object first tag and a valid second tag, it does not search again. An object-shaped legacy regex might instead have selected the later call.

**Remedy:** Compare these cases against baseline before claiming malformed-content behavior is unchanged. Do not require stricter closing-tag validation without checking the frozen unclosed-call compatibility requirement.

## 3. INDEPENDENTLY VERIFIED VS. UNVERIFIED

### Verified by static inspection and JSON decoder semantics

- **Leading whitespace:** `_TOOLCALL_OPEN_RE` consumes whitespace, and `.lstrip()` additionally ensures decoding starts at the JSON value. The redundancy is harmless.
- **Trailing `</tool_call>`:** `raw_decode` stops at the end of the first JSON value. The closing tag remains outside that value and does not cause a decoding error.
- **Multiple valid calls:** For a valid first object, decoding stops at that object’s end; it does **not** consume a subsequent independent `<tool_call>`.
- **Braces inside strings and nested objects:** Decoding is JSON-aware rather than brace-delimited.
- **Delegation and exceptions:** Decoded values are delegated unchanged; the helper invocation is now outside the exception handler.
- **Scope:** The supplied patch changes only the two allowed files and adds the frozen wrapper acceptance assertion.

### Unverified

- `_parse_call_obj`’s rejection of scalar/list bodies and whether it can raise.
- Actual recovery behavior for tagged arrays.
- Exact legacy regex behavior and downstream use of extracted thoughts.
- Baseline equivalence for all existing parser fixtures.
- Whether the new test or the full baseline suite passes.

**No code was executed, and no runtime results are claimed.**

## 4. SPECIALIST QUESTIONS / SMALLEST DISCRIMINATING TESTS

| Q-ID | Specialist check | Smallest discriminating test |
|---|---|---|
| **Q-F03c-01** | Does the changed path itself fix the bug? | Run the frozen brace-containing example directly through `parse_tool_call`, expecting the specified tuple. |
| **Q-F03c-02** | Do non-object bodies return normally, allowing recovery? | Assert `parse_tool_call('<tool_call>[]</tool_call>') is None`; repeat with body `0`. Then compare `robust_parse_tool_call` on a tagged array containing one valid call against baseline. |
| **Q-F03c-03** | Does legacy stripping leave call fragments? | Apply the actual `TOOLCALL_RE.sub("", text)` to the frozen brace-containing tagged call alone; inspect whether any non-whitespace remains. |
| **Q-F03c-04** | Did first-tag selection change compatibility? | Compare baseline and revision on `<tool_call>0</tool_call><tool_call>{"name":"cve_lookup","arguments":{}}</tool_call>` through both parser entry points. |

A whitespace-prefixed, two-valid-call case should additionally confirm that only the first call is returned.

## 5. RECOMMENDATION

**Accept-with-changes:** add direct-parser regression coverage and resolve the helper/recovery compatibility questions before acceptance. Retaining the legacy stripping regex is contract-compliant, but its remaining limitation should be explicitly acknowledged rather than represented as fixed.
