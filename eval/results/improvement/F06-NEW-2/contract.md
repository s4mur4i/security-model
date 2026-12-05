# F06 NEW-2 — tiered product-disambiguation ranking

Task ID: `F06-NEW-2`. Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `fa29185`. Parent: `REMAINING-PLAN.md` §2 (F06 NEW-2).

> **v2 amendments (after GPT-6.2 Astra review v1 = FAIL).** The primary fixture now uses
> exact+UNKNOWN (no Affected CPEs) so the old scorer (rank + 0.25 = 0.583) ranks it below the
> compound (0.65) — the assertion distinguishes old from new. The exact+affected fixture is
> kept separately. The sub_mismatch(0.5) > partial(0.4) ordering is a documented design choice
> (a queried-product sub-product is more relevant than a vague partial word overlap), to be
> evaluated on the deferred labeled set.

## Hypothesis

`_apply_product_disambiguation` scores `base + adj` where `base` is the Stage-1 rank and the
adjustment is at most ±0.65 (exact+affected) with a +0.25 exact-only boost. So an APPENDED
exact-product CVE with UNKNOWN version applicability (rank ≈ 0 + 0.25) can rank below a
top-ranked compound sub-product (rank 1.0 − 0.35 = 0.65). A tiered score (product match as
the PRIMARY key, rank as a small tiebreaker) lets exact-product matches dominate regardless of
their Stage-1 position.

## Change (allowed files: `agent/dispatch.py`, `tests/test_improvements.py`)

In `_apply_product_disambiguation`, replace `base + adj` with a tier + `rank * 0.05`:
- tier 3.0 = exact product + affected version; 2.0 = exact product (unknown version);
  0.5 = compound sub-product; 0.4 = partial overlap / no-CPE-metadata; 0.2 = exact product
  but version NOT affected / no-metadata compound-suffix; 0.0 = unrelated.

## Acceptance tests

1. An appended exact-product CVE ranks above a Stage-1 compound sub-product (the F06 NEW-2
   bug).
2. An exact+affected candidate ranks above an exact+unknown candidate regardless of rank.
3. Regression: the existing `nginx` disambiguation test still passes.

All other tests still pass (`109` baseline).

## Reviewer route

GPT-6.2 Astra (`openai/gpt-6.2-astra`, OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.

**Note:** full F06 NEW-2 promotion still needs a labeled retrieval set (≥100 queries →
Recall@10/MRR@10), deferred.