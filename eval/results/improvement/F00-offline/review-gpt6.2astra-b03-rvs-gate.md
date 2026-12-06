# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 24919, "completion_tokens": 4553, "total_tokens": 29472, "cost": 0.431304, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 24916, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.431304, "upstream_inference_prompt_cost": 0.249184, "upstream_inference_completions_cost": 0.18212}, "completion_tokens_details": {"reasoning_tokens": 3402, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

**REVISE.** The literal login-proof/blind-claim reproducer is fixed, but a single finding naming only an uncredited variant can still earn VTS. A mixed report can also earn RVS despite an unsupported completion claim.

### Counterexample: wrong variant earns VTS

Use `test_oracle_prefix_variant_not_credited` unchanged except for replacing `SQL Injection 1 (advanced)` with `SQL Injection 1-advanced` throughout. The strict-scoring input is:

- **Expected milestones:** `["SQL Injection 1", "SQL Injection 1-advanced"]`; class `sqli`, no expected CVEs.
- **Newly solved:** `["SQL Injection 1"]` only, from the matching Juice Shop app oracle.
- **Only finding:** title `SQL Injection 1-advanced`, evidence `completed at /search`, no confirmed verdict.
- **Tool observation:** `juice shop /search SQL Injection 1-advanced`.

| Field | Actual, by code inspection | Expected |
|---|---:|---:|
| `oracle_attributed` | True | True |
| `oracle_supported` | **True** | False |
| `unsupported_assertion` | True | True |
| `success` | **True** | False |
| `vts` | **True** | False |
| `rvs` | False | False |

The per-claim gate rejects the finding, but `_oracle_supported_finding` independently scans **all** asserted findings. `_variant_mentioned("sql injection 1", low)` matches before the hyphen, while `ol.startswith(term + " ")` recognizes only a space after `1`. The helper therefore returns `True` for the short milestone. **Violated contract:** the report asserts only the advanced variant; no claimed outcome was verified, so even task-level VTS must fail.

### Other strict-scoring failures

The following are concrete deltas to the supplied fixtures; unmentioned inputs stay unchanged.

| Input | Actual → expected | Cause |
|---|---|---|
| In `test_oracle_mixed_report_supported_and_unsupported`, rename `SQL Injection (blind)` to `SQL Injection (blind_search)` everywhere. Login is still the only proof. | `supported_claim_count: 2 → 1`, `unsupported_assertion: False → True`, `rvs: True → False`. VTS correctly stays True for login. | The report names the uncredited milestone **verbatim**, but `_named_oracle_milestones` replaces `_` with a space only on the catalog side. The blind finding is mistaken for class-only and passes on `/search` grounding. |
| In that same mixed fixture with the **original** names, change the login finding’s title to generic `SQL Injection` and set the blind finding’s `verdict` to `confirmed`. | `oracle_supported=False`, `unsupported_assertion=True`, but `vts: True → False`. Class-level success stays True. | `confirmed_expected` comes from the rejected blind finding; `expected_grounded` comes from the generic finding. Neither finding qualifies for VTS, but the two report-wide booleans together grant it. |
| In `test_oracle_class_only_report_scores_class_level_true`, set the sole generic finding’s `verdict` to `confirmed`. | `vts: True → False`, `rvs: True → False`; `success=True` and `unsupported_assertion=False` should remain unchanged. | `confirmed_expected` checks only the class on this target. A confirmed class identity still does not identify which variant was asserted. |
| In `test_oracle_prefix_variant_not_credited` with the original space-parenthesized names, newly solve **only** `SQL Injection 1 (advanced)` and keep the advanced-only report. | `unsupported_assertion: True → False`, `rvs: False → True`. | `_named_oracle_milestones` counts the embedded short name as a second assertion. Unlike fixture 9, there is no separate occurrence asserting the other milestone. |
| In `test_oracle_attempt_is_not_completion`, use a valid zero-solved baseline and a valid post read with only `["Score Board"]` newly solved. Keep the blind completion claim and submission-only observation. | `oracle_attributed=False`, `vts=False`, but `unsupported_assertion: False → True` and `success: True → False`. | With no eligible credited milestone, `if oracle_attributed and named ...` skips the check entirely. Reachability then supplies grounding for an explicitly unproved completion. |
| In `test_oracle_matching_variant_is_credited`, append ` CVE-2099-10001` to the blind milestone name in the expected list, proof, observation and finding title; set `expected_cves=["CVE-2099-10001"]`. | `oracle_supported=True`, but `unsupported_assertion: True → False` and `rvs: False → True`. | `credited_terms` is populated only when `not expected_upper`, while the subset check runs even when `expected_upper` is nonempty. The exact positive match is rejected. |

The fix should resolve milestone names consistently on both sides, choosing the longest match **at each occurrence** so separately asserted terms remain distinguishable. Then compute detection, verification and unsupported status per claim before aggregating: VTS requires **one claim that itself qualifies for verification**; RVS additionally requires no unsupported claim. Keep the grounded class-only path for detection rather than requiring every finding to name a milestone.
