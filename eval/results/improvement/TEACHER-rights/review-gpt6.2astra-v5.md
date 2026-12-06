# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 18651, "completion_tokens": 2759, "total_tokens": 21410, "cost": 0.296864, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 18648, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.296864, "upstream_inference_prompt_cost": 0.186504, "upstream_inference_completions_cost": 0.11036}, "completion_tokens_details": {"reasoning_tokens": 1964, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

OVERALL: PASS

No **(P)** blocker remains in the supplied text or code. This is a pass for the offline proposal, not authorization to write, promote, relabel, distribute, or retrain.

### 1. Inventory completeness — PASS

1. **LOW (H) — §§1.1–1.3, §4; evidence verification.** The 13 wins reconcile to 65 training rows by teacher, run and target. The proposal distinguishes direct matches from possible transformed reuse, unknown DPO inputs and unverified template provenance. The v6/v7/v8 tag labels no longer treat checkpoint chronology as proof of tag parentage. I **cannot verify** the per-record ledger, replay and hard-case coverage, or actual sidecar entries from the two files supplied. Before applying any label, verify the decision-set digests and reconcile the ledger’s hashes and line numbers to the artifacts and the sidecar to the adapter digests.

### 2. Rights evidence — PASS

1. **MED (H) — §§2, 4, 6; conditions for changing a rights flag.** The flags are consistent with the quoted evidence: Apache-2.0 silence is not treated as output permission; current OpenRouter endpoints are not attributed to historical calls; and the Llama output-training/name condition is distinguished from the materials-distribution/notice condition. The Hermes-4 label accounts for **all 65 rows**, not just the 30 escalated for hosted-contract or Llama questions. Keep the flags provisional. Before any more permissive relabeling, obtain the applicable dated primary terms and routing or weight-identity evidence, and record the decision separately for internal training and distribution.

### 3. Re-split correctness and non-destructiveness — PASS

`run()` checks the 17 pins before executing the helpers, proves the base prefix byte-identical, checks the 13×5 tail, and filters original tail rows by exact message hash in original order. The named-policy gates require **1549/244** or **1584/244** train/valid rows, unchanged validation bytes, and zero canonical-row, message and entity overlap. The manifest records input and output hashes. I **cannot verify** the materialized files or manifest. The re-split does not change any existing checkpoint’s exposure.

1. **HIGH (H) — interpreter startup and `exec_from_snapshot()`.** Helper pins identify code; they do not confine its I/O. `sys.dont_write_bytecode` does not control startup hooks. Require an isolated interpreter, filesystem-enforced read-only inputs and write access confined to the fresh output area.
2. **HIGH (H) — `run()` write and cleanup branches.** Exclusive `mkdir` prevents ordinary version reuse, but the inode check does not bind later opens, rename or rollback deletes to that directory. POSIX `rename` can replace an existing manifest. Require exclusive parent control, handle-relative creation and cleanup, and atomic **no-replace** publication. Make directory updates durable; readers must ignore uncommitted versions and verify both data hashes.
3. **MED (H) — `src_full` and §5 tests.** The entity-set union conservatively detects overlap; it does **not** enforce unique attribution. The reported zero collisions are a snapshot measurement. Before a future write, implement the second-entity rejection, test conflicting attribution and interrupted publication, and re-pin the changed script for a **new** version.

### Operator open items you would add

1. Anchor the approved `DIGESTS.md` digest in a separately controlled decision record so the evidence and its index can be authenticated together.
2. Record separate approvals for the dataset version and each checkpoint digest, so approval of the teacher-excluded split cannot be mistaken for retrospective clearance of `hermes4-14b-v1`.
