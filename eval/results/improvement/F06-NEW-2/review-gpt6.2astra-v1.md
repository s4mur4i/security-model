# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 2372, "completion_tokens": 1885, "total_tokens": 4257, "cost": 0.099114, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 2369, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.099114, "upstream_inference_prompt_cost": 0.023714, "upstream_inference_completions_cost": 0.0754}, "completion_tokens_details": {"reasoning_tokens": 1252, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

**1. OVERALL VERDICT: FAIL — revise the regression evidence before accepting rev 1.** The tier arithmetic implements the contract, but the primary fixture does not distinguish the fix from the old scorer.

**2. FINDINGS**

| Severity | Ref | Concern and remedy |
|---|---|---|
| Medium — blocking | `contract.md` §Hypothesis; `test_product_disambiguation_exact_surfaces_above_compounds` | The old adjustment was not bounded by ±0.45: exact+affected received `0.25 + 0.40 = 0.65`. Assuming the fixture is classified as intended, its third-place exact record already scored `1/3 + 0.65 ≈ 0.983`, above the first-place compound at `1 − 0.35 = 0.65`. A last-place exact+affected record would beat that compound even for larger `n`. Narrow the hypothesis to **exact+unknown** and use that class for the appended record: in this same three-record order it scored `1/3 + 0.25 ≈ 0.583` under the old rule, so the first-place assertion would distinguish old from new. Keep the second fixture: its affected-versus-unknown comparison does distinguish the scorers. |
| Medium — ranking tradeoff | `agent/dispatch.py`, `sub_mismatch` and `not_affected` branches | The tiers match the specified policy. Putting a known version exclusion (`0.2`) below a related compound (`0.5`) is defensible for *candidate retrieval*, not evidence that the compound applies. The material regression risk is that a positively identified sub-product mismatch now **always** beats a partial match or metadata-free record (`0.4`); the old rule penalized the mismatch relative to those records. A suffix-only compound also gets `0.2`, not `0.5`. Test these boundaries explicitly and evaluate their relevance on labeled queries. |
| Informational | `agent/dispatch.py`, `scored.append` and reverse sort | For fixed input order, `rank` strictly decreases with `idx`. Its weighted spread is less than `0.05`, below the smallest tier gap (`0.1`), so it cannot invert tiers. Within a tier, earlier Stage-1 positions win; `-idx` preserves that order even if computed scores tie. No scoring change needed here. |

**3. Verified vs. not verified.** I checked the supplied diff’s file scope, branch scores, sort order, and fixture arithmetic. I did not run code or verify the helper classifications, the existing `nginx` test, or the baseline suite. The contract appropriately defers full promotion pending Recall@10/MRR@10 on at least 100 labeled queries; the diff establishes a ranking policy, not a measured retrieval improvement.

**4. Recommendation:** Correct the hypothesis, add the old-fails/new-passes exact+unknown fixture, and run the suite before accepting the targeted change; retain the labeled-set gate for promotion.
