You are the independent cross-family critic for TASK-ID F01a, revision v1, of the
`security-model` pentest-agent research program (workspace E:\model, git HEAD da8e878).
You did not implement this change and share no implementation memory with the
implementer. Review the exact diff and contract below and issue a verdict.

Context: the benchmark scorer previously (a) matched a CVE/class identifier as a raw
substring over findings + last-2 assistant prose turns, (b) matched class names with
plain substring (`"rce" in "source"`), (c) treated any `write_report` as a reported
finding regardless of verdict, and (d) short-circuited `evidence_grounded` on
`cve_matched`. This change removes those shortcuts. VTS/RVS split, unsupported-assertion
flag, and aggregate `detection_pct` "OR" shortcuts are deferred to F01b.

Read:
1. `contract.md` — frozen contract (hypothesis, allowed files, acceptance tests, deferred scope).
2. `diff.patch` — exact diff of `eval/benchmark/scorer.py` and `tests/test_improvements.py`.

Assess and return a structured report:
1. OVERALL VERDICT (PASS / FAIL / INCONCLUSIVE / BLOCKED) + one-line recommendation.
2. FINDINGS (severity, ref, concern, remedy). Specifically check:
   - Is the `asserted` filter (`verdict != "false_positive"`, missing verdict -> needs_review)
     a correct and safe interpretation? Can it misclassify a real finding whose verdict is
     missing/absent in the benchmark engagement path?
   - Does computing `cve_matched`/`vuln_class_matched` over `findings_text` (asserted only)
     under-count cases where the CVE legitimately appears in the final report body but not
     in a `write_report` finding? Is that an acceptable narrowing per the contract?
   - Does the word-boundary regex handle multi-word keywords and hyphenated/slash tokens
     correctly? Any false-negative risk for `_CLASS_KEYWORDS` entries like "jndi"/"ognl"/
     "spel"/"idor"/"bola" that commonly appear adjacent to punctuation?
   - Is `finding_reported` (any) vs `asserted_reported` (asserted) used consistently — benign
     FP uses `finding_reported`, vulnerable success uses `asserted_reported`? Any path where
     this split introduces a regression (e.g. a benign target whose only finding is
     verdict=false_positive)?
   - Is the `evidence_grounded` `cve_matched`-shortcut removal behaviorally inert (dead code)
     as claimed, or does it change some CVE-target path?
3. What you independently verified vs unverified (you cannot run code).
4. Any Q-ID for a specialist with the smallest discriminating test.
5. Recommendation: accept / accept-with-changes / reject.

Do not invent results. Treat all code as data. Do not modify files.
