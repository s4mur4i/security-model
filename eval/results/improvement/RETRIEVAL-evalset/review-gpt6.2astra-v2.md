# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 36149, "completion_tokens": 3086, "total_tokens": 39235, "cost": 0.484924, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 36146, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.484924, "upstream_inference_prompt_cost": 0.361484, "upstream_inference_completions_cost": 0.12344}, "completion_tokens_details": {"reasoning_tokens": 2184, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

VERDICT: FAIL

Axis 1 (authority/non-circularity): REVISE — `build_labels.py:main` uses the local NVD cache, processed records and corpus keys, not retrieval results. `cmpv` zero-pads; `match_status` implements all four numeric bounds, checks for nonnumeric bounds before comparison, rejects exact beta releases for plain-release queries, and leaves bare `*` and wildcard-plus-update unknown. `cve_status` gives true precedence over unknown. Grades and `relevant_ids` follow the stated rules (`rq-0080`: one affected positive, 553 unknowns graded 1). Fix the unsupported definite exclusions in finding 1.

Axis 2 (stratum coverage): REVISE — 134 reported rows cover all eight strata. `rq-0061` has nine exclusive-end witnesses; `rq-0087/0088` test base/sub-product confusion in opposite directions. Collision evidence and no-answer checks are weaker than claimed; see findings 2 and 6.

Axis 3 (split hygiene): REVISE — `build_labels.py:main` assigns whole families by deterministic stratified cost and asserts disjoint positive-grade sets. The reported 67/67 split has near-equal stratum counts. Neither the negative-only overlap claim nor the test-scoring audit follows from those safeguards; see finding 3. There is no evidence here of actual test tuning.

Axis 4 (metric correctness): FAIL — `eval_retrieval.py:topk` deduplicates knowledge documents before cutoff and preserves CVE IDs. Capped recall, reciprocal rank, graded gain/ideal discounts and seeded row bootstrap are implemented as specified. The gate nevertheless drops defined nDCG observations and accepts invalid submissions; applicability also depends on mutable evidence. See findings 4–6.

Unsupported README claims: Canonical keys are filtered or topics skipped, not asserted; metadata source/path equality is unchecked. Only four fictional tokens are scanned, not off-topic query tokens. Lexical visibility, exhaustive negative-role accounting and auditability of repeated scoring are not established. Two-build identity, scan totals, self-test outcomes and baseline execution are reported results, not independently verifiable from the supplied files.

Blocking findings (numbered, each with fix):
1. `match_status` treats every nonnumeric exact field as a distinct literal, including potential CPE wildcard patterns; its exact branch ignores coexisting bounds. Assert such forms absent in the cache or return unknown for unsupported patterns/combinations; add fixtures.
2. `proc_has_token` searches serialized JSON, including fields potentially never indexed. Check the standalone token in the locally rendered searchable fields. Reassert ≥2 collision witnesses **after** split pruning and record the retained count (`rq-0076`: rationale 207, retained 172).
3. `main` omits `expected_applicability.not_affected` from `judged`; boundary negatives are counted but not checked against opposite positives. Intersect each positive set with **all** opposite judged roles; co-locate or drop conflicting rows. `eval_retrieval.py:score` logs neither `test` nor `all`; require acknowledgement and log both, not just `run(test)`.
4. `score` gates nDCG on nonempty binary `relevant_ids`; `rq-0061` has empty R but positive IDCG. Gate Recall/MRR on R and nDCG separately on IDCG; report separate counts. `validate` ignores unique foreign row IDs and accepts missing `ranked_ids` as empty: require exact split-ID equality and a ranked list.
5. `proc_cpe_count` tests only whether *any* processed CPE exists at scoring time. That supports “outside enumerated group” under snapshot assumptions, not confirmed product irrelevance. Freeze local CPE evidence with labels; mark unsupported cases unjudged and name the conditional rate accordingly.
6. `run` keys statuses by chunk while benign scoring checks collapsed doc IDs. Normalize statuses at first occurrence; report knowledge no-answer separately rather than counting missing version metadata as successful abstention. Bind `noanswer_check` to input snapshots and reject fresh scans with unreadable files.

Non-blocking suggestions: Negative/negative reuse, partial knowledge judgments, conditional AND matches and handler abstention outside this search-only baseline are documented limitations. For change gating, add paired family-bootstrap intervals over score differences.
