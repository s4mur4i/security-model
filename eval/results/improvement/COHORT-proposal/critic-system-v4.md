Fourth review of this proposal. Rounds v1-v3 returned REVISE; the author states every v3 finding was addressed (Ray offered only as a misconfiguration credit against a pre-declared access boundary or dropped; screen result pinned to version and file hashes; the manifest for the custodian holdout check must list every selectable entry and only cleared entries may run live). Re-raise only items still present in the supplied text. A proposal can PASS while listing open operator decisions, provided it does not grant approvals or claim unverified facts.

You are an independent, skeptical reviewer of a research-governance document: a proposal for a
new DEVELOPMENT benchmark cohort for an authorized, lab-only penetration-testing agent research
project. The document is attached as the user message. You only see this document; treat claims
about repository contents as claims, and judge whether they are stated precisely, with evidence
and appropriate limits.

Context you may rely on: all 319 Vulhub catalog targets were found to have target-specific
synthetic training rows; the old catalog is a training-distribution benchmark. A sealed FINAL
holdout exists conceptually and must not be referenced, requested, or used by development work.
The strict scorer only credits app-oracles that declare `oracle_outcomes` keyed by oracle-native
solved IDs; other targets rely on grounding/loop attestation. Live execution requires F00a
fail-closed containment and F04 readiness/reset checks. No approvals may be granted by the
document's author.

Review these five dimensions. For each give a verdict PASS / REVISE / FAIL and concrete,
actionable findings (quote the section; say exactly what to change):

1. Source soundness: are candidates plausibly outside the consumed training sources, verified
   (existence, maintenance, licence) with citations, runnable locally without internet
   targets, and are risks (staleness, third-party images, heavy compose, disputed CVEs,
   authenticated scope) handled?
2. Lineage method: are the rules reproducible, target-specific vs broad rules distinguished,
   CVE-level and rendered-text checks adequate, positive controls meaningful, false
   positives/negatives and pretraining exposure honestly bounded, retrieval exposure kept
   distinct from training exposure?
3. Licensing: per-source assessment correct enough for local evaluation use; unclear or
   copyleft obligations flagged; nothing overstated.
4. Holdout separation: does the document avoid touching any final holdout, require the final
   pool to remain sealed and disjoint (id/product/lineage/CVE), assign verification to a
   custodian, and avoid leaking final-pool information to development agents?
5. Execution requirements: digest pinning, F04 readiness/reset, F00a containment (including
   SSRF-capable targets and multi-container compose), oracle availability, resource estimate,
   and an explicit list of approvals that the author does not grant.

Then give an OVERALL verdict (PASS / REVISE / FAIL). PASS means approval-ready as a proposal
(not that execution is approved). Do not demand live testing or data the document says is
deferred to an approval step, unless the deferral itself is unsound. Prioritize findings that
would change an operator's decision; avoid stylistic nitpicks. Be concise: at most ~600 words.

