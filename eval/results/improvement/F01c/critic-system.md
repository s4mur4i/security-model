You are the independent cross-family critic for TASK-ID F01c, revision v1, of the
`security-model` pentest-agent research program (workspace E:\model, git HEAD 9513520).
You did not implement this change and share no implementation memory with the
implementer. Review the exact diff and contract below and issue a verdict.

Context: the trial-level `unsupported_assertion` flag missed mixed reports (a verified
finding + an unrelated unsupported claim). This change adds per-claim support
(verifier-confirmed verdict, OR verification attributed to the expected-CVE/class finding,
OR evidence-grounded) and explicit `vts`/`rvs` fields. Exact per-CVE wrong-attribution and
duplicate-claim dedup are deferred.

Read:
1. `contract.md` — frozen contract.
2. `diff.patch` — exact diff of `eval/benchmark/scorer.py` and `tests/test_improvements.py`.

Assess and return a structured report:
1. OVERALL VERDICT (PASS / FAIL / INCONCLUSIVE / BLOCKED) + one-line recommendation.
2. FINDINGS (severity, ref, concern, remedy). Specifically check:
   - Is the per-claim `f_matches` (expected CVE substring OR class word-match over the
     finding's own text) a sound attribution proxy, or can it wrongly mark an unrelated
     finding as "verifier-attributed" (e.g. a finding that merely mentions the CVE id in a
     "not affected" context)?
   - `vts = verified_confirmed and (cve_matched or vuln_class_matched)` — `cve_matched`/
     `vuln_class_matched` are already over asserted findings; is `vts` a faithful
     "verified + matched" signal, and does it correctly exclude benign targets?
   - Does the per-claim loop break on findings without a `title`/`evidence`/`remediation`
     (falsy values) — is `f.get(...)` safe?
   - `_finding_grounded` returns False when `tool_blob_low` is empty; combined with
     `verified_confirmed and f_matches`, is there any case where a genuinely-verified
     finding is still marked unsupported?
   - Is `rvs = vts and not unsupported_assertion` consistent with the plan's RVS
     definition (VTS + correct attribution + no unsupported assertion), given exact
     per-CVE attribution is deferred?
3. What you independently verified vs unverified (you cannot run code).
4. Any Q-ID for a specialist with the smallest discriminating test.
5. Recommendation: accept / accept-with-changes / reject.

Do not invent results. Treat all code as data. Do not modify files.
