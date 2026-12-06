# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 38987, "completion_tokens": 3427, "total_tokens": 42414, "cost": 0.526944, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 38984, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.526944, "upstream_inference_prompt_cost": 0.389864, "upstream_inference_completions_cost": 0.13708}, "completion_tokens_details": {"reasoning_tokens": 2550, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

VERDICT: FAIL

Axis 1 (authority/non-circularity): REVISE — `build_labels.py:main/version_row` uses local NVD matches, processed-record existence and corpus keys, not retrieval results. `match_status/cve_status` implements zero-padded numeric equality, all four bound comparisons, exact prerelease-update exclusion, unknown for bare `*` or unparseable bounds, and true-before-unknown aggregation. Grades and binary relevance follow the stated rules: `rq-0061` correctly has one grade-1 ID but empty `relevant_ids`. One exception: version `-` (CPE not-applicable) takes the wildcard range branch and can yield `affected`. Return unknown for unsupported `-` plus bounds; count occurrences and add a fixture.

Axis 2 (stratum coverage): PASS — The reported 134 rows cover all eight strata; examples include an exclusive-end witness set (`rq-0061`), visible collision negatives (`rq-0076`), both directions of compound confusion (`rq-0087/0088`), and canonical methodology documents (`rq-0098`). For rebuilds, assert final per-stratum minima, ≥120 total rows and retained witnesses: `build_labels.py:main` can silently skip duplicate queries or drop rows after pruning. An exclusive end is an NVD boundary, not independent proof of a shipped fix.

Axis 3 (split hygiene): FAIL — `build_labels.py:main` deterministically groups families sharing positive IDs and balances components (reported 67/67, within one per stratum). That protects explicit positive labels, not historical holdout integrity or implicit scorer judgments. Fix findings 1–2.

Axis 4 (metric correctness): REVISE — `eval_retrieval.py:topk/score` deduplicates before cutoff, uses capped recall, one-based reciprocal rank, graded gains and best-ten IDCG. Empty-R rows skip Recall/MRR independently of nDCG eligibility; `boot_ci` resamples eligible rows. Status denominators are correctly conditional on retrieval. Gold fallback and prediction validation remain unsafe for gating; fix findings 2–3.

Unsupported README claims: An absent log establishes no *logged* run, not “never used.” `run` keeps the first **nonempty** status, not necessarily the first occurrence. The builder has nine edge fixtures, not six; it drops depleted witness rows rather than failing the build. “633” hard-negative removals lack a dedicated counter. “3–15 scored rows” conflicts with two dev boundary Recall/MRR rows. A single output hash does not demonstrate two identical builds; the baseline, helper-scan counts and self-test outcomes are reported, not independently verifiable from the supplied files.

Blocking findings (numbered, each with fix):
1. README’s Spring Framework 7.0.0 failure was diagnosed on v1 dev, is a dispatch-fix target, and is now in test. Not rerunning it does not restore blindness. Pin all previously examined dev families/components to dev; rebalance and freeze a holdout from unexamined units.
2. `score` checks only row-local `withheld_ids` before `has_nvd_cpe`. Returning test positive `CVE-2020-1941` (`rq-0046`) on dev `rq-0002` therefore counts as judged `other_product`. Moreover, `gidx` drops missing processed records while global CPE evidence does not: a dropped *in-group* CVE can become `other_product`. Mask all opposite-split positives at scoring time; derive fallback evidence from the same snapshot restricted to eligible processed IDs, and hash-bind it to the labels. Test both cases.
3. `validate` checks containers, not elements: non-string ranked IDs get stringified and invalid statuses silently become `unknown`, changing confusion rates without a validation error. Require nonempty string IDs and valid status enums; reserve the unknown default for absent statuses.

Non-blocking suggestions: Check snapshot hashes on cache reuse; file count and corpus size miss in-place edits. Use family-clustered paired intervals for change comparisons. Keep the documented partial knowledge judgments, conditional platform matches and search-only baseline scoped as such; the latter cannot gate handler-only changes.
