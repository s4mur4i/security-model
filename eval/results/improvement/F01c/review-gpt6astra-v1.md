# Independent critic review

- model resolved: `openai/gpt-6-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 3587, "completion_tokens": 5358, "total_tokens": 8945, "cost": 0.31273, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 3584, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.31273, "upstream_inference_prompt_cost": 0.04483, "upstream_inference_completions_cost": 0.2679}, "completion_tokens_details": {"reasoning_tokens": 3797, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

## 1. OVERALL VERDICT: **FAIL**

**Recommendation:** Fix the attribution proxy’s acceptance of incidental or negated CVE/class mentions before merging. The metric formulas otherwise follow the frozen contract.

Review scope: F01c v1 against the supplied diff and contract, baseline `9513520`. No code was executed.

## 2. FINDINGS

### F-01 — HIGH: An unrelated claim can inherit verification through a contextual mention
**Ref:** `eval/benchmark/scorer.py` — per-claim `f_matches`.

**Concern:** Searching all of `title`, `evidence`, and `remediation` establishes textual co-occurrence, not attribution. It does not distinguish an affirmative vulnerability identification from negation, comparison, or remediation context.

For example, retain the existing mixed-report test but change only the unrelated XSS finding’s remediation to:

> `fix XSS; CVE-2021-44228 is not applicable to this finding`

For that finding, **if retained in `asserted`**, the expected-CVE substring makes `f_matches=True`. Trial-level verification then exempts the unrelated claim without checking grounding. With the legitimate first finding still present, the resulting loop would allow `unsupported_assertion=False` and `rvs=True`.

This is distinct from the explicitly deferred case of two different CVEs sharing the same asserted vulnerability class. Here, the unrelated claim does not assert the expected CVE at all.

Class word-matching has the same contextual weakness unless its implementation separately handles assertion scope; that implementation is not included.

**Remedy:** Attribute against the finding’s affirmative vulnerability identity, not arbitrary mentions throughout its text. At minimum, exclude negated, comparative, and remediation-only references from establishing attribution. Add the one-field mixed-report regression described below.

### F-02 — INFO: VTS implements the contracted trial-level signal and excludes benign targets
**Ref:** `eval/benchmark/scorer.py` — `vts` assignment.

**Concern:** The actual expression includes:
```python
(not target.is_benign) and verified_confirmed and (cve_matched or vuln_class_matched)
```

Given the stated premise that the matching flags already concern asserted findings, this faithfully implements **trial-level verification plus an asserted match**. The explicit benign guard makes VTS false for benign targets, regardless of the other flags; RVS must consequently also be false.

It does **not** prove that verification and the asserted match refer to the same exploit or finding. That stronger linkage is expressly deferred.

**Remedy:** No formula change required by the frozen contract. Add a benign-target regression and describe VTS as a trial-level conjunction rather than proof of per-finding verification.

### F-03 — INFO / CONDITIONAL: Falsy field values are safe; non-mapping finding entries are not
**Ref:** `eval/benchmark/scorer.py` — verdict check and `f_text` construction.

**Concern:** For a dictionary, missing keys and values such as `""`, `None`, `False`, or `0` do not make `f.get(...)` fail. The f-string converts present values to text. An empty dictionary is also safe.

That differs from **the finding object itself** being `None` or another non-mapping. For example, `(f or {}).get("verdict")` tolerates `f=None`, but the following `f.get(...)` does not. Whether such entries can reach `asserted` is not visible in this diff.

**Remedy:** Verify upstream mapping validation. If null/non-mapping entries are permitted, normalize or reject them consistently before this loop. Do not treat missing/falsy dictionary fields as a demonstrated crash.

### F-04 — INFO: Empty tool output does not defeat either explicit support bypass
**Ref:** `_finding_grounded` and the per-claim support condition.

**Concern:** Empty `tool_blob_low` makes grounding false, but:
- A finding with `verdict == "confirmed"` bypasses grounding entirely.
- A finding satisfying `verified_confirmed and f_matches` also bypasses grounding.

Thus, an explicitly confirmed or verifier-attributed finding is **not** marked unsupported merely because tool output is absent.

A genuinely verified finding can nevertheless be flagged when verification is only trial-level, its report lacks a recognized expected-CVE/class match, its verdict is not `confirmed`, and no grounding is available. The scorer cannot associate that verification with the claim. This is conservative behavior consistent with the frozen contract, not an empty-output regression.

**Remedy:** Document and test that boundary. Do not restore a blanket trial-level verification exemption; that would reintroduce the original mixed-report defect. Stronger resolution requires per-finding verification linkage.

### F-05 — LOW: RVS follows the frozen formula, but remains an attribution proxy
**Ref:** `eval/benchmark/scorer.py` — `rvs` assignment and accompanying comment.

**Concern:** `rvs = vts and not unsupported_assertion` exactly follows the frozen v1 contract. It does not independently enforce the parent plan’s full “correct attribution” requirement.

The documented exact-CVE deferral makes that limitation intentional and is not itself a blocker. However, F-01 weakens even the intended approximate attribution and can inflate RVS for an unrelated claim.

**Remedy:** Fix F-01 and explicitly document RVS as provisional with respect to exact attribution. Do not present this revision as implementing full per-CVE attribution.

## 3. Independently verified vs. unverified

**Verified by static inspection**
- Support is now assessed per asserted finding rather than solely at trial level.
- The extracted grounding helper preserves the displayed token-sharing logic.
- VTS/RVS formulas match the frozen contract, including benign exclusion.
- The four required new scenarios are represented in the added test.
- Existing test bodies are not modified in the supplied patch.
- The incidental/negated-CVE attribution bypass exists in the new predicate.

**Unverified**
- Test execution, the claimed 107-test baseline, and regression results.
- Upstream `asserted` filtering, input normalization, and complete matching implementations.
- Provenance of `verdict == "confirmed"`: the diff does not establish that this value is verifier-written rather than freely supplied by the reporting model.
- End-to-end retention and scoring of the proposed adversarial finding.

## 4. Specialist questions and smallest discriminating tests

**Q-F01c-01 — Attribution specialist:**  
Modify only the unrelated finding’s remediation in `row_mixed` to:

```text
fix XSS; CVE-2021-44228 is not applicable to this finding
```

Required behavior remains:
```text
vts=True, unsupported_assertion=True, rvs=False
```

The new loop predicts the opposite unsupported/RVS values if the finding remains asserted. Verify that it remains an asserted XSS claim rather than being silently discarded.

**Q-F01c-02 — Verifier/input-boundary specialist:**  
Can an unverified report supply `verdict: "confirmed"` directly? Test one matching finding with that verdict, no tool output, and no oracle verification. Determine whether the trusted pipeline rejects/overwrites the verdict or lets it bypass unsupported-assertion detection. This is a trust-boundary question, not a demonstrated provenance failure.

## 5. Recommendation: **accept-with-changes**

Block acceptance of v1 on F-01 and its focused regression. Preserve the explicitly deferred exact-CVE attribution scope; no broader attribution redesign is required to address this contextual-mention bypass.
