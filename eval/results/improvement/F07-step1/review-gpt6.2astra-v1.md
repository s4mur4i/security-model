# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 2122, "completion_tokens": 1427, "total_tokens": 3549, "cost": 0.078294, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 2119, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.078294, "upstream_inference_prompt_cost": 0.021214, "upstream_inference_completions_cost": 0.05708}, "completion_tokens_details": {"reasoning_tokens": 810, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

**1. Overall verdict: FAIL (contract gap).** Hold acceptance until the contract distinguishes tool use by the engagement from tool use by the model. The counter implementation looks correct on the paths shown.

**2. Findings**

| Severity | Reference | Concern | Remedy |
|---|---|---|---|
| High | `contract.md`, Change; `agent/loop.py`, both probe ledger appends | If the model never calls `run_exploit` but attestation does, an unfiltered `used_exploit = any(...)` over `typed` changes from false to true. That is correct for “did the engagement dispatch it?” but not for “did the model choose it?” It can affect `false_positive` or `premature_exploit` **if** their scorers use that predicate. The scorer code is not supplied. | Define which actor each metric measures. Check the actual scorer predicates against that definition before accepting score comparisons. |
| Medium | `agent/loop.py`, `thought="attestation"` | The marker is readable to a reviewer, but it occupies a thought field and the turn still has `role="assistant"`. Nothing shown reserves that thought value against a model-authored turn. | Use loop-assigned provenance for attribution rather than filtering on thought text. |
| Medium | `tests/test_improvements.py::test_run_engagement_resource_accounting` | The new test asserts the specified safe-mode counts but exercises neither probe site. It would still pass if either probe stopped contributing counts or ledger entries. | Add a mocked active-mode case with no model-authored `run_exploit`. Assert counts for both probes, ordered call/result pairs, and the intended distinction between engagement use and model use. |
| Low | `agent/loop.py`, three `disp` sites and return value | All three shown sites increment once per **returned** dispatch, including a returned error result. `dict(tool_counts)` correctly returns a plain dict with integer counts. A dispatch that raises is not counted. | No serialization change needed. If “every invocation” includes attempts that raise, increment before dispatch. |
| Informational | `agent/loop.py`, post-loop attestation | No ordering defect is visible: each probe call/result pair is appended in dispatch order, after the model loop and before final reporting. In particular, probe results come **after** any model-issued `write_report`; they were not evidence available to the model when it filed the finding. | Preserve chronological order and document the post-loop phase rather than moving probe entries earlier. |

**3. Verification scope.** I statically checked the supplied diff for counter placement, return type, probe-pair ordering, and the safe-mode assertion. I could not verify downstream scorer behavior, inspect unshown consumers, or run the new test or the existing 110 tests. No test failure is claimed.

**4. Recommendation.** Keep engagement-wide counts; make probe provenance explicit and verify scorer attribution with a mocked probe-only regression before merge.
