# F06 — Fix Apache vendor mis-anchor + deterministic candidate ordering

Task ID: `F06`. Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `1b15226`. Parent plan: `dramatic_lift_improvement_plan.md` §4/F06.

## Hypothesis

`_query_anchor_products` treats the vendor token `apache` as a product (mapping it to
httpd), so `"Apache Druid"`/`"Apache Kafka"`/`"Apache Flink"` collapse to httpd CVEs. And
`_cpe_product_candidates` limits to 40 rows with no `ORDER BY` (nondeterministic). Anchoring
on the SPECIFIC product token (dropping the `apache` vendor when another product token is
present) and ordering candidates deterministically fixes both.

## Defect (re-verified)

- `agent/dispatch.py:265-273` `_query_anchor_products`: `"apache"` + an un-aliased product
  token keeps `anchor_prods == ["apache"]` (the `len>1` drop only fires for aliased
  sub-products), so `wanted` collapses to httpd.
- `agent/dispatch.py:712` `_cpe_product_candidates`: `LIMIT ?` with no `ORDER BY`.

## Allowed files

- `agent/dispatch.py`
- `tests/test_improvements.py`

## Change

1. `_query_anchor_products`: when `apache` is anchored AND another product token exists,
   drop `apache` and anchor on the specific product (including un-aliased `druid`/`kafka`/
   `flink`/…). `apache` alone still maps to httpd.
2. `_cpe_product_candidates`: add `ORDER BY m.id DESC` — **deterministic descending-ID
   order** (year-prefixed CVE ids sort newest-year-first; within-year order is lexicographic,
   NOT a claimed publication chronology). The fix is determinism, not recency ranking.

> **v2 amendments (after GPT-6 Astra review v1 = FAIL).** (1) `non_apache` now retains up to
> 2 specific products (`non_apache[:2]`, matching the generic fallback cap), so
> "apache druid kafka" anchors both. (2) Ordering is described as deterministic, not
> "newest-first". (3) CVE-only scope is guaranteed by the hardcoded `cve_fts`/`cve_meta`
> table names (verified). (4) Incidental-mention substring in `h_cve_lookup` remains a
> documented follow-up (stronger structured CPE matching deferred).

**Deferred (needs labeled set):** `_apply_product_disambiguation` NEW-2 (appended candidates
rarely reach top-1) and a labeled retrieval query set for measured recall/precision.

## Acceptance tests (frozen)

1. `_query_anchor_products("Apache Druid 24.0.0")` → anchor `druid`, `wanted` contains
   `druid` (NOT `httpd`/`http_server`).
2. `_query_anchor_products("Apache Struts 2")` → anchor `struts`.
3. `_query_anchor_products("Apache httpd 2.4.71")` → anchor `httpd` (wanted includes
   `http_server`).
4. `_query_anchor_products("Apache 2.4.49")` → anchor `apache` (still httpd default).
5. `_cpe_product_candidates` SQL is deterministic (ORDER BY id DESC; descending CVE-ID order,
   lexicographic within a year — not publication chronology).

All other tests still pass (`106` baseline).

## Rollback

`git checkout -- agent/dispatch.py tests/test_improvements.py`.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
