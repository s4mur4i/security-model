# Independent critic review

- model resolved: `openai/gpt-6-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 1903, "completion_tokens": 2621, "total_tokens": 4524, "cost": 0.15483, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 1900, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.15483, "upstream_inference_prompt_cost": 0.02378, "upstream_inference_completions_cost": 0.13105}, "completion_tokens_details": {"reasoning_tokens": 1552, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

## 1. OVERALL VERDICT: **FAIL — document readiness**

v2 improves disclosure, particularly metric versioning, contamination, and containment wording. However, its “frozen manifest” contains abbreviated hashes and an unhashed suite reference, and several “RESOLVED” dispositions exceed what the supplied document establishes.

This is a document-readiness judgment—not an assessment of model performance or proof that containment failed. Review is limited to the supplied text; artifacts, `STATUS.md`, and the original v1 findings were not independently inspected.

## 2. C01–C05 disposition and remaining gaps

| Finding | Assessment | Severity, concern, and remedy |
|---|---|---|
| **C01 — mutable identities** | **PARTIAL, not resolved** | **High.** Both adapter-weight hashes are fully specified, but adapter-config hashes are abbreviated; base/tokenizer revisions remain mutable; actual quantized artifacts are not identified by digest. Disclosure is useful but does not make the evaluated model identities exact. **Remedy:** pin full config hashes, immutable base/tokenizer revisions, and evaluated quantized-artifact digests in a referenced manifest. Until then, describe the freeze as adapter-weight-only. |
| **C02 — denominators / run IDs / wording** | **PARTIAL** | **Medium.** §10 says historical figures were labeled and final-size wording reconciled, but no corresponding performance figures or provenance table appear here. Removing numeric claims avoids an unsupported performance assertion; it does not establish historical provenance. A new live rerun cannot supply an old run’s identity. **Remedy:** explicitly exclude historical results from admissible evidence, or provide existing run IDs, denominators, scoring versions, and trace references. Keep any M2 rescoring separately identifiable from fresh runs. |
| **C03 — partition independence** | **PARTIAL** | **High for the claimed manifest freeze.** Every supplied dataset digest is abbreviated, and the live-development row supplies a path rather than a SHA256. The table therefore does not provide the advertised exact identities. Lineage disclosure is valuable, but hashes—even complete ones—would not establish independence. **Remedy:** provide complete digests or an immutable, fully identified manifest, including the development suite. Keep the transitive leakage graph explicitly open and prohibit independence claims until it is completed and checked. |
| **C04 — containment overclaim** | **RESOLVED for wording** | The document clearly separates claimed static controls from unestablished protections and states that F00a has not run and live launches are not authorized. **No remaining wording blocker.** Static verification evidence was not supplied, so this is not validation of those controls or authorization to execute. |
| **C05 — status / provenance** | **Addressed in-document; external closure unconfirmed** | **Low documentary gap.** Status distinctions and the reported critic route are clearer. However, citing `STATUS.md` without supplying its content or immutable reference does not establish cross-document consistency. **Remedy:** identify the exact status/review records and update the disposition table so partial findings are not labeled resolved. |

### Additional visible defect

**Medium — broken governing reference:** §5 says development-derived teacher trajectories are governed by “§2.3,” but this document has no §2.3 and names no external document for that reference.

**Remedy:** provide the exact document, immutable revision, and section—or include the governing rule directly. The permitted evidentiary use of development-contaminated data should not depend on an unresolved reference.

## 3. What is OPEN versus frozen?

### Frozen as contractual declarations

- Full git baseline.
- Cohort roles and the two adapter-weight SHA256 values.
- **M2** scorer source reference and the listed F01 scoring changes.
- Research-only status and deployment prohibition.
- Current prohibition on live target launches.
- Recorded development contamination and inventory counts.

These are recorded commitments, not independently verified artifact facts.

### Declared/preregistered-open items—not hidden defects

- F14 sealed-final designation and its vulnerable/benign composition.
- Transitive leakage groups, strata, inference clusters, and paired fixed-sample analysis.
- Paid-use budget.
- F00a execution and outstanding containment/evidence-isolation checks.
- Historical-result provenance and M2 rescoring, where historical results remain intended evidence.
- Any future operational deployment profile.

Their openness is honestly disclosed. It does **not** constitute a frozen confirmatory design or permission to proceed through the corresponding gates. In particular, leakage controls and final analysis choices need locking before confirmatory use or final-set exposure.

### Incomplete freezes / documentary defects

- “Exact identities” exceeds the adapter-only identity evidence.
- “Frozen manifest, SHA256” is unsupported by abbreviated digests and a path-only suite entry.
- The §2.3 governance reference is unresolved.
- Some closure claims in §10 are stronger than the supporting content.

These require correction rather than merely another `OPEN` label.

## 4. One-line recommendation

**Revise to v3 with complete immutable manifests, a repaired leakage-policy reference, and accurate finding dispositions; retain the disclosed execution and confirmatory-analysis gates as OPEN.**
