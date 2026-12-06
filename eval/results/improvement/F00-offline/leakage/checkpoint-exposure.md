# Per-checkpoint exposure manifest (B04)

Sources: `docs/CURRENT-STATE.md` (checkpoint provenance), `scripts/offline_batch1/full_catalog_leakage.py`
(data-assignment proxy), `scripts/offline_batch1/build_leakage_manifest.py` (20-suite manifest). Read-only.

## Split disjointness (row + source level)

- `mlx` train/valid: **0 overlap** (1549 train / 244 valid; identical at message-hash and source-id level).
- `mlx_rft` train/valid: **0 overlap** (1562 unique train / 244 valid).
- So the current `data/processed/{mlx,mlx_rft}` splits are row-disjoint and source-disjoint.

## Checkpoint → training data mapping (as documented)

| checkpoint | base | data | split status |
|---|---|---|---|
| `pentest-lora-v11` (CURRENT) | Hermes-3-8B | `data/processed/mlx` | clean SRFT, "0% train/valid entity leakage" |
| `hermes4-14b-v1` | Hermes-4-14B | `data/processed/mlx_rft` (blended SRFT + sanitized frontier RFT) | "zero-leakage valid" per CURRENT-STATE; contains 65 teacher-win rows (13 unique) |
| `pentest-lora-v9` / `v10` | Hermes-3-8B | pre-SRFT | **superseded — leaked split** |
| `pentest-lora-v4`–`v8` | Hermes-3-8B | pre-SRFT | superseded; provenance not re-derived here |
| `merged-*`, `*-dpo` | — | derived from the above | inherits the parent's exposure |

## Exposure consequence

- `pentest-lora-v11` was trained on `mlx`, whose synthetic rows render directly from every Vulhub
  target in the catalog (see `full-catalog-summary.md`: 319/319 Vulhub targets carry an exact
  `traj:<id>` row). Its training is therefore **not leakage-free across the benchmark catalog** even
  though its own train/valid split is internally disjoint (0% entity leakage). This is the
  training-distribution-benchmark problem, distinct from the F10b split fix.
- `hermes4-14b-v1` additionally carries 65 teacher-win rows (13 unique target wins) blended into
  `mlx_rft/train`, so 3 OWASP targets are contaminated via teacher wins (bwapp, mutillidae, dvna).
- `v9`/`v10` are explicitly documented as "pre-SRFT / leaked split" and must not be used for any
  measurement claim.

## What is still required (operator-owned inputs)

1. **Teacher-output training rights**: confirm the 13 teacher-win rows are authorized for training,
   or exclude them and re-split `mlx_rft`.
2. **Sealed-final inventory**: no clean Vulhub target exists in the catalog; a corrected cohort needs
   net-new/un-seen targets (see `full-catalog-summary.md`).
3. Until (1) and (2), every model-selection claim on the dev suite is descriptive, not a
   generalization claim.
