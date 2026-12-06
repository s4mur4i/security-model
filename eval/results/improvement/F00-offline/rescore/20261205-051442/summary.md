# Strict re-score — 20261205-051442

HEAD `5adea2ac61ff8f9143379b714498ae8dc0b0e3c7`; scorer `2026-12-06.batch1` (strict). 60 preserved trajectories re-scored; 0 not reconstructible. Originals unmodified.

## Per-model flips

| model | n | old success | new success | true→false | false→true | old verified | new verified | new VTS | new RVS | old det | new det | old FP | new FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ollama-pentest-hermes4-14b` | 20 | 2 | 1 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 1 | 1 | 1 |
| `ollama-pentest-v11` | 20 | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 1 | 0 | 0 |
| `ollama-pentest-v7` | 20 | 3 | 2 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 0 | 0 |

## Not reconstructible

- none (all 60 trajectories joined to a ledger row)

## Flip reasons

- `benign_completion_not_met`: 2
- `detection_identifier_or_rag_only`: 1

## Detection flips

- `ollama-pentest-v11` / `vulhub:apisix/CVE-2020-13945`: True → False (identifier_or_rag_only)

## Row-level provenance

Every record in `strict.jsonl` carries `trajectory_sha256`; old VTS/RVS, seed, repeat, and tool-error counts were not preserved and are marked not reconstructible. Old detection is the row-level `detection_passed`, not the old aggregate OR rule.

## Reading

The strict path removes identifier-only detection, RAG-only grounding, benign `false_positive` records, and stall-as-completion. A true→false flip is a removed false success; a false→true flip is a recovered real success. Old VTS/RVS are null, not zero; no historical VTS/RVS comparison is possible.
