# F10b — Split + dedup benchmark-wins by entity (no split bypass)

Task ID: `F10b` (child of F10). Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `2a5e7af`. Parent plan: `dramatic_lift_improvement_plan.md` §4/F10.

> **v2 amendments (after GPT-6 Astra cross-family review v2 = PASS).** (1) `_entity_key`
> strips one-or-more leading `traj:` prefixes (`^(?:traj:)+`, idempotent); the `traj:`
> namespace is RESERVED for trajectory-source wrapping — verified free of `traj:`-prefixed
> ids across vulhub slugs and `suites.json`/`vwad_suites.json` (ids are `owasp:*`/`control:*`).
> (2) Dedup is keyed on `(canonical_entity, content_hash)` — repeated runs of the same
> entity collapse, distinct entities are retained. (3) `_split_wins` returns
> `(train_rows, valid_rows, stats)` and `main` prints rejection stats (`legacy_fenced`,
> `no_content`, `missing_provenance`, `duplicates`). (4) `F5` accepted as a release
> prerequisite: a dataset/checkpoint version guard and regeneration before retraining.

## Hypothesis

Imported benchmark `teacher_wins` are appended to the training split AFTER the entity
train/valid split, so a target whose synthetic/live trajectories hashed into the `valid`
bucket still enters training through its benchmark win. Routing wins through the SAME
canonical entity-key hash (with dedup) eliminates this direct entity-level leak.

## Defect (re-verified)

`training/scripts/trajectories_to_mlx.py`:
- `_entity_key` strips variant suffixes but keeps the `traj:` source prefix, so a
  synthetic id `traj:vulhub:struts2/s2-045` and a benchmark `target_id`
  `vulhub:struts2/s2-045` hash to **different** buckets.
- `extra_rows` (wins) are appended at line 235 `train_live_all = train_live + extra_rows`
  with **no entity key, no split, no dedup**, and the `meta.target_id` is dropped.

## Allowed files

- `training/scripts/trajectories_to_mlx.py`
- `tests/test_improvements.py`

## Change

1. Canonicalize `_entity_key` by stripping the `^traj:` source prefix so synthetic and
   benchmark ids unify (variant-suffix stripping unchanged).
2. Add module-level `_split_wins(win_files, fmt, vfrac) -> (train_rows, valid_rows)`:
   - reads `teacher_wins.jsonl` files, skips legacy `"function_name"` fenced rows,
   - requires `meta.target_id` (skips unprovenanced wins),
   - dedups by content hash (exact duplicates across runs collapse),
   - routes each win to train/valid by `sha1(_entity_key(target_id)) % 1000` (same as
     synthetic/live), threshold `vfrac * 1000`.
3. In `main`, replace the `extra_rows` append with `_split_wins`, then
   `train_live_all = train_live + extra_train` and `valid_rows.extend(extra_valid)`.

**Dataset-version consequence (accepted):** canonicalizing the entity key re-splits
existing synthetic/live rows (their hash bucket changes). Any dataset or checkpoint
rendered under the old key is stale; regeneration is required for the fix to take effect.
This is a correctness repair, not a silent semantic change.

## Acceptance tests (frozen)

1. `_entity_key("traj:vulhub:struts2/s2-045") == _entity_key("vulhub:struts2/s2-045")`
   (source-prefix unification), and existing variant-suffix equalities still hold.
2. `_split_wins` routes a win to the bucket of its `meta.target_id`, deterministically.
3. Exact-duplicate wins (same content) across files are deduplicated (count once).
4. A win with no `meta.target_id` is skipped (not imported).
5. A win for a target whose entity hashes into the valid bucket lands in `valid`, not
   `train` (the direct bypass is closed).

All other tests still pass (`100` baseline after F10a).

## Rollback

`git checkout -- training/scripts/trajectories_to_mlx.py tests/test_improvements.py`.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
