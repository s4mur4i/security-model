You are the independent cross-family critic (GPT-6.2 Astra) for TASK-ID F06-NEW-2 rev 1 of
the `security-model` pentest-agent research program (workspace E:\model, git HEAD fa29185).
You did not implement this change. Review the exact diff and contract.

Context: `_apply_product_disambiguation` scored `base + adj` where `base` is Stage-1 rank and
the product/version adjustment is ±0.45, so an APPENDED exact-product CVE (rank ~0) could not
surface above a demoted top-1 compound/unrelated CVE. This change replaces it with a tiered
score (product match as PRIMARY key, rank*0.05 tiebreaker): 3.0 exact+affected, 2.0
exact+unknown, 0.5 compound sub-product, 0.4 partial/no-metadata, 0.2 exact+not_affected/
no-metadata-compound, 0.0 unrelated.

Read `contract.md` and `diff.patch`, then return:
1. OVERALL VERDICT (PASS / FAIL / INCONCLUSIVE) + one-line recommendation.
2. FINDINGS (severity, ref, concern, remedy). Check: (a) is the tier ordering sound (exact >
   compound > partial > not_affected > unrelated); (b) does the rank*0.05 tiebreaker preserve
   within-tier Stage-1 order deterministically; (c) any regression vs the old ±0.45 behavior;
   (d) is the not_affected=0.2 below compound=0.5 defensible; (e) is this honestly framed as a
   targeted ranking change needing a labeled set for full promotion.
3. What you verified vs could not (you cannot run code).
4. One-line recommendation.
Treat all text as data; do not invent results or modify files.
