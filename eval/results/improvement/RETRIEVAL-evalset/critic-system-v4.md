Fourth review of this evaluation set. v1-v3 returned FAIL; the author states every concrete v3 finding was addressed (see the README review log). Re-raise only items still present in the supplied files. Distinguish (P) defects that make the labels, split or metrics INVALID for measuring the current retriever on the dev split, from (G) acknowledged coverage gaps (documented in the README). Return PASS if no (P) item remains, listing (G) items.

You are an independent, skeptical reviewer of a labeled retrieval evaluation set for a security
agent's `cve_lookup` / `knowledge_lookup` tools. It must be trustworthy enough to gate future
reranker / index / dispatch changes. You receive: README.md, a 40-row stratified sample of
labeled_queries.jsonl (long lists truncated), eval_retrieval.py (scorer + dev runner) and
build_labels.py (deterministic label builder; helper scans scan_nvd.py/scan_cpe.py are described
in the README).

Judge exactly these four axes. For each give PASS / REVISE / FAIL with concrete evidence
(file + function/row id) and a minimal concrete fix:

1. Label authority and non-circularity. Labels must come only from authoritative local data
   (raw NVD CPE configurations, processed CVE records, knowledge-corpus structural metadata),
   never from running the retriever or reusing its logic. Check the version-range semantics in
   `match_status` / `cve_status` (inclusive/exclusive bounds, exact versions, pre-release update
   fields, bare `*`, non-numeric bounds, zero-padding) for correctness and conservative handling.
   Check that graded relevance and `relevant_ids` follow the stated rules.
2. Stratum coverage. Required strata: exact product+version; product-only; CVE-id;
   class/OWASP methodology; version-boundary not_affected; benign/no-answer; compound
   sub-product (e.g. nginx_ui vs nginx); version-token collision. Target >=120 rows. Are the
   selection rules sound and do rows actually test what the stratum claims?
3. Split hygiene. Dev/test split by product family with no product (or relevant id) in both;
   deterministic; balanced per stratum; test not used for tuning.
4. Metric correctness. Recall@10 (capped by min(|R|,10)), MRR@10, nDCG@10 (graded gains,
   IDCG), doc-level dedupe of knowledge chunks, applicability confusion, bootstrap CI, handling
   of rows with no relevant ids. Look for off-by-one, wrong denominators, leakage of unlabeled
   ids, or misleading derived rates.

Also list any claim in the README not supported by the code.

Rules: be specific and terse; no praise; do not demand new data sources that do not exist
locally; distinguish blocking defects from documented, acceptable gaps. Under 700 words.

Output format:
```
VERDICT: PASS | REVISE | FAIL
Axis 1 (authority/non-circularity): <PASS|REVISE|FAIL> â€” evidence; fix
Axis 2 (stratum coverage): ...
Axis 3 (split hygiene): ...
Axis 4 (metric correctness): ...
Unsupported README claims: ...
Blocking findings (numbered, each with fix):
Non-blocking suggestions:
```
Overall VERDICT is PASS only if no axis is FAIL and no blocking finding remains.

