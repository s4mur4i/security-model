# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 40569, "completion_tokens": 5153, "total_tokens": 45722, "cost": 0.611804, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 40566, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.611804, "upstream_inference_prompt_cost": 0.405684, "upstream_inference_completions_cost": 0.20612}, "completion_tokens_details": {"reasoning_tokens": 4348, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

VERDICT: PASS

Axis 1 (authority/non-circularity): PASS — `build_labels.py:main` uses the raw-NVD scan, processed-record existence and corpus keys, not retriever results. `match_status` zero-pads numeric comparisons, distinguishes inclusive from exclusive bounds, and parses **all** bounds before deciding. Exact beta/update-specific releases do not equal plain numeric releases; bare `*`, version `-`, wildcard-plus-update and unparseable bounds yield unknown. `cve_status` gives a true match precedence over unknown, then unknown over false. `version_row` uses affected IDs for binary relevance and gives unknowns grade 1 (`rq-0061` has empty R but positive graded relevance). No blocking fix.

Axis 2 (stratum coverage): PASS — The reported 134 rows exceed 120; `build_labels.py:main` asserts final minima after pruning. The sample shows exact-version, product-only, ID, methodology and benign queries. `rq-0061` has nine exclusive-end witnesses; `rq-0076` retains 173 collision witnesses after the processed-text check and pruning; `rq-0087`/`rq-0088` test base versus sub-product in both directions. No blocking fix.

Axis 3 (split hygiene): PASS — `build_labels.py:main` assigns whole shared-positive family components, pins components containing `EXAMINED_DEV_FAMILIES` to dev, and asserts positive disjointness and absence of opposite-split positives in retained negative roles. The 96/38 split is uneven but has every stratum on both sides. The assignment is deterministic, not a greedy balancing optimization as the stale code comment suggests; update that comment.

Axis 4 (metric correctness): PASS — `eval_retrieval.py:topk` deduplicates before cutoff and strips chunk suffixes only for knowledge. `score` uses capped recall and one-based reciprocal rank on nonempty R, but graded nDCG with best-ten IDCG on positive-IDCG rows (82 versus 89 dev rows). `boot_ci` resamples contributing rows. Applicability masks withheld/opposite positives; the reported false-affected rate reconciles to `(1+30)/(68+85) = 0.203`, conditional on retrieval. Benign counters do not claim abstention. No blocking fix.

Unsupported README claims:
- Correct the baseline heading from 67 to 96. Knowledge scoring retains **at most** ten distinct docs from 30 requested chunks.
- Qualify “SHA-256-bound to the labels”: `has_nvd_cpe` verifies the evidence digest against stats, not the loaded labels’ digest. Check both for an official run.
- `run` accepts dev/test; only `score` accepts `all`. Guards and logs do not prove historical non-use. Distinguish real retriever runs from the stated full-file oracle test. Scan completeness, repeat-build identity, historical runs and self-test results are reported, not independently demonstrated by the supplied files.
- “Absent status only” holds for strict prediction scoring, but `run` drops any falsy `_version_status`; test key presence instead. `--allow-incomplete` bypasses rejection but does not safely handle every malformed row; skip invalid rows explicitly or narrow the claim.

Blocking findings (numbered, each with fix): None.

Non-blocking suggestions: (G) Retain the stated scope: CPE-only judgments, unmodelled platform prerequisites, undecidable versions, snapshot skew and assumed index membership; structural knowledge judgments (`rq-0102` gives `Java.md` and `DotNET.md` equal sibling gain); templated/version-selection bias and small strata. For change comparisons, use paired family-component resampling. Content-hash the no-answer cache inputs on refresh. This gate measures `Retriever.search`, not handler guards, abstention or the unexecuted canaries.
