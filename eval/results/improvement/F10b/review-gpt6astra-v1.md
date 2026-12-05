# Independent critic review

- model resolved: `openai/gpt-6-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 5358, "completion_tokens": 5984, "total_tokens": 11342, "cost": 0.3661675, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 5355, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.3661675, "upstream_inference_prompt_cost": 0.0669675, "upstream_inference_completions_cost": 0.2992}, "completion_tokens_details": {"reasoning_tokens": 4142, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

## 1. OVERALL VERDICT: **INCONCLUSIVE**

**Recommendation:** Hold acceptance until the target-ID namespace invariant is established or enforced. The ordinary `traj:vulhub:X` / `vulhub:X` path is repaired by inspection, but the supplied material does not establish that canonicalization is safe for every supported target ID.

The implementation follows the frozen contract’s requested algorithm. The principal unresolved issue is a **contract-level namespace assumption**, not a failure to implement its explicit instructions.

## 2. FINDINGS

Line references below refer to the new side of the supplied diff.

### F1 — **High, conditional:** Prefix removal is ambiguous without a reserved namespace
**Reference:** `training/scripts/trajectories_to_mlx.py:122–130, 181–182`

The change correctly unifies ordinary source-prefixed IDs and preserves distinctions between ordinary `vulhub:`, `owasp:`, and `control:` namespaces.

However, it is not collision-free over arbitrary benchmark IDs. By direct inspection:

```text
_entity_key("vulhub:X")           = "vulhub:X"
_entity_key("traj:vulhub:X")      = "vulhub:X"
_entity_key("traj:traj:vulhub:X") = "traj:vulhub:X"
```

If a benchmark target can literally be named `traj:vulhub:X`:

- It collides with the distinct benchmark target `vulhub:X`.
- Its synthetic representation, assuming the usual source-prefix construction, becomes `traj:traj:vulhub:X` and **does not unify with its benchmark representation**.
- Those unequal keys can land in different buckets, reopening the original class of leakage.

Collapsing distinct targets alone generally co-locates them rather than causing leakage; the inconsistent treatment of the double-prefixed representation is the stronger concern.

**Required remedy:** Establish and enforce that `traj:` is reserved exclusively for trajectory-source wrapping across manifest, OWASP, control, and other supported ID producers. Otherwise, use source-aware canonicalization that removes the wrapper from trajectory IDs but not literal benchmark target IDs. That alternative requires an explicit contract adjustment.

The relevant schemas and constructors were not supplied, so actual exposure remains unverified.

### F2 — **Medium:** Content-only deduplication discards distinct entities
**Reference:** `training/scripts/trajectories_to_mlx.py:160, 185–192`

`seen` contains only the hash of the emitted record. Two different target IDs with identical records therefore collapse, including when their entity hashes select opposite splits.

Consequences:

- One entity’s win disappears.
- File/line order determines which entity’s split retains the shared content.
- Retention is not invariant under input-file reordering, although each retained row is correctly routed according to its own entity.

This is **explicitly consistent with the frozen contract**, but it sacrifices entity-level coverage and provenance. It should not be described as exact-record deduplication including provenance.

**Required remedy:** Resolve this policy explicitly. Prefer `(canonical_entity, content_hash)` if the objective is deduplicating repeated runs of the same entity. Changing to that policy requires a contract amendment.

Also note that entity-scoped dedup can retain identical content in both splits. If content-disjoint validation is required, that needs a separate overlap/grouping policy; `(entity, content)` alone does not provide it.

### F3 — **Low:** Safe provenance rejection is operationally silent
**Reference:** `training/scripts/trajectories_to_mlx.py:179–184`

Requiring `meta.target_id` is a sound fail-closed choice: a row without trustworthy entity provenance cannot safely be assigned to an entity split.

Nevertheless, previously importable legacy wins may now disappear even if their provenance could be recovered from an authoritative external manifest. The patch neither attempts such a migration nor reports the loss.

Silent skipping is permitted by the frozen contract, but makes an intentional safety rejection indistinguishable from an unexpectedly incomplete import.

**Required remedy:** Emit aggregate rejection counts, preferably by file and reason, including missing provenance, legacy-format rejection, and duplicates. Do not infer an entity from trajectory text merely to retain a row.

### F4 — **Medium:** The new test does not cover the specified cross-file deduplication case
**Reference:** `tests/test_improvements.py:1065–1104`

The test duplicates a win **within one file**. Acceptance test 3 explicitly requires duplicates **across files** to collapse.

The implementation appears to support that because `seen` is outside the file loop, but the submitted test does not demonstrate the frozen acceptance case. It also exercises only `_split_wins`, not the `main` wiring or the blender boundary.

**Required remedy:** Add a second `teacher_wins.jsonl` file containing the duplicate and assert one retained copy. Add a namespace regression test resolving F1. A small integration test verifying that held-out wins never reach the train blender would strengthen regression protection.

### F5 — **Low, accepted operational risk:** Old datasets and checkpoints remain usable without detection
**Reference:** `training/scripts/trajectories_to_mlx.py:127`; contract “Dataset-version consequence”

The new key changes the hash input for existing `traj:`-prefixed rows. Not every resulting bucket necessarily changes, and already-unprefixed rows are unchanged, but this is still a dataset-wide split-policy migration.

The contract’s stale-artifact note is sufficient **for the explicitly accepted v1 scope**. Lack of a version guard is therefore not a contract violation.

It is not, however, an enforcement mechanism. Regenerating validation data while evaluating a checkpoint trained on the old split can still produce contamination.

**Required remedy:** Make regeneration and replacement/retraining of affected checkpoints a release prerequisite. A split-policy version recorded with datasets and checkpoints, checked by consumers, is a worthwhile follow-up rather than an undisclosed new v1 requirement.

### Train/validation blending — **No defect identified in the shown wiring**
**Reference:** `training/scripts/trajectories_to_mlx.py:267–269`

Only `extra_train` enters `train_live_all`; `extra_valid` is appended to `valid_rows` and is not passed to `blend_live_and_synthetic`.

Given the stated train-only blender behavior, this is correct:

- Validation wins cannot be sampled into training through this call.
- Validation is not resampled to enforce the training live/synthetic ratio.
- Training wins retain their previous treatment as live-side rows.

Validation composition will change, but that is an intended consequence, not a blending defect.

## 3. Independently verified versus unverified

**Verified by static inspection:**

- The patch touches only the two allowed files.
- Ordinary source-prefix unification works; suffix-stripping expressions are unchanged.
- Win hashing implements the contract’s SHA-1/modulo/threshold formula.
- Deduplication state spans all input files.
- Missing/empty entity keys are skipped.
- The unconditional train-side win append is replaced with separate train/validation routing.
- The submitted test covers a valid-bucket win, a train-bucket win, same-file duplication, missing provenance, and the legacy-text filter.

**Not verified:**

- Execution, test results, or the claimed 100-test baseline.
- Supported target-ID grammar and producer behavior.
- The complete existing synthetic/live split loops, blender implementation, and output pipeline, which are not fully included.
- Actual legacy-win rejection rates or regeneration of stale artifacts.
- Compatibility of the newly included F10a tests with baseline `train_lora`; those tests are present, but its implementation is not supplied.

## 4. Specialist questions and smallest discriminating tests

**Q-F10b-01 — Namespace/schema owner:** Can a valid target ID literally begin with `traj:`?

Smallest discriminating test: pass `traj:vulhub:probe` through the actual manifest/target constructors. If accepted, compare its benchmark key with the key of its generated synthetic trajectory ID. They must match, while remaining distinct from the key for the separate target `vulhub:probe`. If prohibited, test that the prohibition is enforced across all supported producers.

**Q-F10b-02 — Dataset-policy owner:** Is deduplication intended to preserve distinct entities or enforce global content uniqueness?

Smallest discriminating fixture: two files, identical messages, different target IDs chosen from opposite buckets. Reverse file order. The current algorithm retains one row in the first encountered entity’s split; entity-scoped dedup retains both. Specify which behavior is required before changing the frozen policy.

## 5. Recommendation: **ACCEPT-WITH-CHANGES**

Resolve the namespace ambiguity, add the missing cross-file acceptance test, and make provenance rejection observable. Keep the accepted manual dataset migration, but enforce it operationally before reporting new validation results.

Content-only deduplication merits an explicit policy decision; it should not be silently changed contrary to the frozen contract.
