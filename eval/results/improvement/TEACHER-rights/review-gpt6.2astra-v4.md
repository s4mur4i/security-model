# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 16331, "completion_tokens": 4940, "total_tokens": 21271, "cost": 0.360904, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 16328, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.360904, "upstream_inference_prompt_cost": 0.163304, "upstream_inference_completions_cost": 0.1976}, "completion_tokens_details": {"reasoning_tokens": 3852, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

OVERALL: REVISE

### 1. Inventory completeness — REVISE

1. **(P) MED — §§1, 1.2, “Excluded from scope.”** The win ledger reconciles: the five teacher counts sum to 65, and the 13 wins are identified by run and target. But “0 teacher rows” and “not teacher-derived” are broader than the tests described. Exact message matching excludes the indexed wins; a generator grep does not establish the provenance of template contents or prove how the inspected files were generated. Report “0 matching benchmark-win hashes” and “all retained messages re-render from the inspected sources”; mark upstream provenance unverified unless independently evidenced.
2. **(P) MED — §1.3, DPO checkpoints.** “By date, only local teachers and our own adapters existed” does not follow from checkpoint mtimes. Replace it with “the recorded mtimes predate the **identified** hosted runs; actual pair inputs and teachers unknown.”
3. **(P) MED — file list and §3, “Residual risks.”** The inventory and label sidecar are explicitly regenerated in place, despite the versioned-output constraint. Preserve the existing evidence read-only and specify a fresh versioned evidence directory for any regeneration. The per-record hashes, replay and hard-case coverage, and checkpoint-by-checkpoint sidecar entries **cannot be verified** from the two supplied files; identify the exact ledger and sidecar by digest for decision review.

### 2. Rights evidence — REVISE

1. **(P) HIGH — §2, `ollama-pentest-v7` row.** “Its outputs fall under” the license and the duties “do not follow from output use alone” state applicability conclusions. Quote the distinct output-training and materials-distribution triggers, then flag whether either applies to the proposed artifact for legal review. Keep the replay aliases conditional on identifying their adapter.
2. **(P) MED — §4, `hermes4-14b-v1`, versus §2.** “30 of them are flagged” obscures the revised classifications: **all 65** have UNCLEAR or conditionally RESTRICTED status. Distinguish the 30 rows with hosted-contract or Llama-specific questions from the 35 local-Qwen rows, which are UNCLEAR/UNCLEAR with *no output-use restriction identified in the reviewed weight license*. Use that distinction in the sidecar too.

The hosted UNCLEAR flags are appropriate: the OpenAI operative clause is reported secondhand, the routed contract is unresolved, and current Qwen endpoints are not evidence of the historical serving provider. The cited texts and their run-date versions **cannot be verified** here.

### 3. Re-split correctness and non-destructiveness — REVISE

The code defaults to dry-run, gates the 17 input pins before helper execution, and filters original occurrences by message hash, not target. The named counts reconcile: **1,549/244** for no-teacher and **1,584/244** for apache-local. No-teacher train equality and both valid equalities are explicit byte checks. The materialized files and manifest **cannot be verified** here.

1. **(P) MED — §3 “Provenance” versus `run()`, `src_full`.** The proposal promises one entity per message hash. For synthetic sources the code accumulates a *set* of entities and accepts multiple candidates. Unioning them is conservative for cross-split overlap, but does not prove unique attribution. Reject a second distinct key or accurately describe the set-valued gate. No collision in the pinned data is demonstrated.
2. **(P) MED — §4, Ollama `pentest-v6/v7/v8`.** The proposed labels carry the checkpoint-mtime rationale onto tags whose checkpoint mappings are expressly unresolved. A tag digest identifies an artifact, not its training parent. Label those artifacts “parentage/exposure unverified”; retain the checkpoint comparison separately.
3. **(H) HIGH — startup and `exec_from_snapshot()`.** `dont_write_bytecode` is not a filesystem boundary or a guard against interpreter startup hooks and transitive import side effects. Before any authorized write, use an isolated interpreter and read-only project inputs, with write permission confined to the designated output area.
4. **(H) HIGH — `run()`, reservation through cleanup.** Exclusive creation and a manifest-last marker help, but pathname swaps can redirect writes or cleanup; POSIX `rename` can replace an existing marker, and directory entries are not fsynced. Require exclusive control of the output parent, handle-relative operations and cleanup, no-replace publication, and durable directory updates. Readers must ignore incomplete versions and verify output hashes. These are future-write conditions, not evidence that an original was changed.

### Operator open items you would add

- Obtain run-time local model digests and distinguish them from tags observed on the investigation date.
- Bind the reviewed proposal, inventory, sidecar, script and existing manifest to one read-only digest index.
- Record separate label fields for **rights status**, **reason for escalation**, and **lineage confidence** so a lower-risk UNCLEAR row or an unverified descendant cannot silently become “cleared.”
