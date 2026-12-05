# Independent critic review

- model resolved: `openai/gpt-6-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 2537, "completion_tokens": 1639, "total_tokens": 4176, "cost": 0.113655, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 2534, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.113655, "upstream_inference_prompt_cost": 0.031705, "upstream_inference_completions_cost": 0.08195}, "completion_tokens_details": {"reasoning_tokens": 1034, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

## 1. OVERALL VERDICT: **PASS**

Accept the scoped implementation on static review; correct the remaining documentation drift and confirm the test suite before merge.

## 2. Remaining findings

| Severity | Ref | Concern | Remedy |
|---|---|---|---|
| Low | F06-R1 — `contract.md`, header and acceptance test 5 | The header still says “Revision: v1,” and acceptance test 5 still says “newest-first order.” The latter retains the ambiguity explicitly removed by the v2 ordering explanation. | Set the revision to v2 and replace “newest-first order” with “descending CVE-ID order; lexicographic within a year, not publication chronology.” |
| Low — coverage | F06-R2 — `test_cpe_product_candidates_deterministic_order` | The test asserts descending year order, but its three records and `limit=40` do not exercise truncation or within-year lexicographic ordering. This is a coverage limitation, not a demonstrated implementation defect. | Add a binding-limit assertion and a same-year case whose lexicographic order differs from numeric suffix order. |

The deferred incidental-mention matching issue is not reopened as a blocker for this scoped change.

## 3. New defects from `[:2]` or the wording change

**None demonstrated.**

- `non_apache[:2]` preserves two unaliased products in the corrected fallback branch, consistent with the existing generic fallback cap. The Druid/Kafka assertion directly covers that behavior.
- This is **not** a universal two-product retention rule: if another aliased product remains after removing `apache`, the fallback does not execute. That preserves the existing alias-preference behavior rather than introducing a new defect through `[:2]`.
- The main wording change accurately describes descending-ID ordering without claiming publication chronology. Only the stale acceptance-test wording needs cleanup.

## 4. Verified versus unverified

**Verified by inspecting the supplied artifacts:**
- Apache is removed when another filtered product token exists.
- If no aliased anchor remains, up to two non-Apache tokens become anchors.
- Regression assertions cover Druid, Struts, httpd, Apache-only versions, generic-word exclusions, and Druid/Kafka.
- SQL now appends `ORDER BY m.id DESC` before `LIMIT ?`.
- The ordering test asserts the expected descending IDs.

**Supplied verification, not independently reproduced here:**
- Generic-word/version filtering behavior.
- Hardcoded `cve_fts`/`cve_meta` tables establishing CVE-only scope.

**Unverified:**
- Test execution and the claim that all baseline tests still pass.
- Full surrounding implementation, database constraints, and workspace/HEAD state.
- Global ordering across multiple product queries; the visible change establishes ordering within each SQL query.
- End-to-end retrieval quality or recall/precision gains.

No files were modified.
