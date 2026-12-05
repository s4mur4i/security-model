# F01-deeper-step1 — strengthen grounding predicate — ABANDONED

Task ID: `F01-deeper-step1`. Status: **ABANDONED (rejected after 5 GPT-6.2 Astra reviews).**
Git baseline: `a2856f9`. Parent: `REMAINING-PLAN.md` §2 (F01-deeper).

## Decision

The heuristic approach (tightening `_finding_grounded` to require specific observed tokens)
does not converge: each of 5 critic rounds fixed the prior edge case and surfaced a new one
(CVE case/normalization → version substring → token substring → function words/pronouns →
trailing-period/prerelease/path-prefix → IPv4-backtracking/compound-product/delimited-prerelease/
indefinite-pronoun). The critic's consistent conclusion is correct: free-text overlap is not a
sound basis for claim support.

## What this means for F01-deeper

The proper fix is **structured evidence linkage** — per-finding evidence IDs in the report
schema (`write_report`/`generate_report` emit evidence refs) so the scorer verifies a
claim-linked reference, not free-text overlap. This is a report-schema + loop change and
supersedes any heuristic tightening.

## Audit trail (why it was rejected)

| Rev | Critic verdict | Key finding |
|---|---|---|
| v1 | FAIL | case-sensitive CVE matcher; version/word substring; contract inconsistency |
| v2 | FAIL | product not excluded; CVE normalization; complete-value; function words |
| v3 | FAIL | trailing-period version; pre-release suffix; pronouns; path prefix; compound product |
| v4 | FAIL | IPv4 backtracking; punctuation-separated compound product; delimited prerelease; path punctuation; indefinite pronouns |
| v5 | FAIL | (review records kept) |

Code was reverted to `a2856f9` (the F01c grounding predicate remains as-is).
