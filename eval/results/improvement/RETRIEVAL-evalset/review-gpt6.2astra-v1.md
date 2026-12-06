# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 32706, "completion_tokens": 2650, "total_tokens": 35356, "cost": 0.433054, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 32703, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.433054, "upstream_inference_prompt_cost": 0.327054, "upstream_inference_completions_cost": 0.106}, "completion_tokens_details": {"reasoning_tokens": 1758, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

VERDICT: FAIL

Axis 1 (authority/non-circularity): FAIL — `build_labels.py:main` uses local NVD matches, processed-file existence and corpus IDs, not retriever output. `cmpv` zero-pads numeric components; `match_status` handles the four numeric inequalities, numeric exact equality, exact prerelease exclusion and bare `*` as documented. `cve_status` gives true precedence over unknown. Mixed bounds and update-constrained ranges are unsafe, however. Fix 1–2.

Axis 2 (stratum coverage): REVISE — All eight strata appear; the reported 134 meets target. `rq-0087/0088` test both directions of jQuery/UI confusion; `rq-0062` names specific excluded CVEs. `main`’s boundary loop silently relaxes two witnesses to one; collision selection (`rq-0076`) establishes a raw CPE token collision, not necessarily a token visible in the processed document. Enforce the advertised threshold and counts; verify collision witnesses against local processed text or narrow the claim.

Axis 3 (split hygiene): REVISE — `main` deterministically balances whole families by stratum; `rq-0089/0090` stay together. Reported counts are balanced, but the truncated sample cannot establish zero cross-split graded IDs, and the builder never checks. `eval_retrieval.py:run` guards test execution, not repeated scoring or tuning. Apply fix 3; log frozen test runs.

Axis 4 (metric correctness): FAIL — `topk`, `recall_at_k`, `mrr_at_k`, `ndcg_at_k` implement first-occurrence dedupe before cutoff, capped recall, one-based rank and graded top-ten IDCG. `boot_ci` resamples row means reproducibly. Empty-R rows skip ranking means but retain applicable counters. Prediction coverage and negative denominators make the gate unreliable (4–5).

Unsupported README claims: `main` never reads the processed scan cache; file existence does not prove indexing. Collision selection never reads descriptions. Knowledge matching uses `id`/prefixes, not `mitre_id`/`path` fields or a general sibling rule. Incomplete judgments do **not** make recall a lower bound. `noanswer_check` trusts unversioned caches and skips unreadable CVEs. Read-only access is not enforced by `run`; benign claim rate is counters only. Hash verification, snapshot counts/overlap, advisory checks, self-test and baseline outcomes are not independently verifiable from the supplied files.

Blocking findings (numbered, each with fix):
1. `match_status` ignores `upd` on bounded `*` versions, potentially labeling a plain release affected by an update-specific match. A failing numeric start returns false before a nonnumeric end is examined, contrary to the documented unknown rule. Check update constraints and parse all bounds first; add mixed-bound and wildcard-update fixtures. Flattened entries also lack NVD configuration prerequisites: scope “affected” to version matching or mark conditional matches unknown.
2. `version_row`, `rq-0061`: maximum observed grade is 1 yet `relevant_ids=[]`. Specify **grade 2 only** for version-row Recall/MRR, not “row maximum”; test unknown-only rows without promoting unknown to affected.
3. Family assignment ignores shared CVEs/documents across families. Assert disjoint positive-grade ID unions before writing; if violated, co-split connected families and recheck stratum balance.
4. `score` skips missing predictions and overwrites duplicate query IDs; `run` exceptions can look like successful benign abstentions. Reject incomplete, duplicate or errored split submissions. Restrict `doc_key` stripping to knowledge: an unlabeled `CVE-id#junk` otherwise earns exact-ID credit.
5. `score` calls every unlisted hit `other_product`, including unjudged CVEs, and includes it in `false_affected_rate`. Separate confirmed negatives from unjudged hits; report judged coverage and label status rates as conditional on retrieval, not end-to-end recall.

Non-blocking suggestions: Use paired family-bootstrap intervals for change comparisons. Keep handler abstention and unexecuted canaries outside this search-only gate; absence of affected metadata on benign knowledge hits does not demonstrate abstention.
