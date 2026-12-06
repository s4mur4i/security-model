# F00-offline Batch 1 — task contract

Owner: `lead` (offline evaluation/data). Date: 2026-12-06. Baseline HEAD: `91fc8c9`
(`F00a: bounded fail-closed re-admission via last-issued high-water mark`).
Tracked worktree at contract start: clean. Untracked: `docs/deep-research-master-prompt.md` and
`eval/results/research/` only.

This is an **offline** task. No live benchmark, Docker lab, target action, harvesting, training,
cloud work, or promotion is authorized by this contract. F00a containment remains owned by the
implementer; the v31 critic verdict is FAIL and HEAD `91fc8c9` is unreviewed.

## Ownership (non-overlapping)

**Owned by this task:**
- `eval/benchmark/scorer.py`
- `eval/benchmark/oracles.py`
- `eval/benchmark/catalog.py` — only the `oracle_expected` field/load
- `eval/benchmarks/suites.json` — only `oracle_expected` for VAmPI
- `eval/benchmark/run_benchmark.py` — only the admission/manifest/provenance sections; do **not**
  edit `_verify_fail_closed`, `LabSession`, or containment behavior.
- `eval/benchmark/export_training.py` — only if required to stop success-only export; record it.
- `tests/test_batch1_offline.py` (new)
- `eval/results/improvement/F00-offline/**` (new artifacts only)
- `scripts/offline_batch1/**` (new helper scripts, if needed)

**Not owned / do not touch:**
- `eval/benchmark/fail_closed.py`
- `tests/test_improvements.py`
- F00a review/contract/reproduction artifacts
- `data/processed/**`, `training/checkpoints/**`, `CURRENT`, `STATUS.md`

If a needed change falls outside ownership, write a proposal in `F00-offline/proposals/` instead of
editing.

## Original-artifact immutability

- Never rewrite `eval/results/benchmarks/**` originals or `data/processed/**`.
- Re-score/replay outputs go under `F00-offline/rescore/` with an `input_sha256` for every input.
- Record `git rev-parse HEAD`, file hashes, and command lines in `F00-offline/manifest.json` /
  `commands.jsonl`.
- If a required artifact is missing or its hash changes mid-run, stop and record
  `INCONCLUSIVE / MOVING_INPUT`.

## Required deliverables

1. **Fixtures** (`tests/test_batch1_offline.py`) covering at least:
   - identifier-only detection is not detection;
   - unrelated solved app-oracle challenge does not verify VTS;
   - pre-existing oracle state does not verify the trial;
   - OOB reachability without execution is not verification;
   - RAG-only CVE claim is not target-grounded;
   - benign explicit `false_positive` observation is not a benign FP;
   - benign one-call stall/max_steps is not completion;
   - remediation-only CVE mention does not ground success;
   - mixed true/unsupported report yields VTS=1, RVS=0;
   - wrong-target/replayed OOB token does not verify;
   - positive twins for each negative (no blanket-fail test).
2. **Scorer corrections:**
   - `detection_pct` uses only `detection_passed`; identifier-only hit stays diagnostic.
   - benign FP uses asserted findings only; explicit `false_positive` is not a false assertion;
     rejected report attempts are tracked separately.
   - benign completion is separate from one-tool-call "success"; stall/max_steps is not completion.
   - CVE/class matching uses title+evidence, not remediation.
   - grounding excludes `cve_lookup`/`knowledge_lookup` output; only target observations ground.
   - VTS is bound to the expected outcome (CVE/class and, where applicable, oracle identity);
     bare app-oracle "any solved" credit is removed unless an expected milestone is supplied.
   - OOB reachability alone is not verification; loop-attested execution remains the strong path.
   - aggregate emits `vts_pct`, `rvs_pct`, `unsupported_assertion_pct`, benign completion, and
     `scoring_version`.
3. **Oracle corrections:** return explicit `verification_class`/`expected_milestones` metadata;
   only expected-identity app-oracle success can be used by the scorer; OOB token remains
   reachability.
4. **Provenance/admission:**
   - invalid `run_mode` is rejected before any manifest/lab side effect;
   - `--live` + `--replay` conflict is rejected;
   - resume compatibility is checked before overwriting the manifest;
   - rows/manifests carry `scoring_version`, resolved model/adapter/quant/config, seed/repeat if
     present, and input hashes;
   - missing/mismatched `CURRENT` fails closed;
   - repeat-aware key/join behavior is tested (including a missing partner).
5. **Leakage/exposure manifests:** transitive groups for benchmark targets and training/teacher
   rows; per-checkpoint exposure for `pentest-lora-v11` and `hermes4-14b-v1`; explicit
   `KNOWN_CONTAMINATED` / `NO_OVERLAP` / `UNKNOWN` fields.
6. **Historical re-scoring:** re-score `20261205-051442` from preserved trajectories into
   `F00-offline/rescore/` with flip counts and `NOT_RECONSTRUCTIBLE` counts; no original writes.
7. **Tests:** full `pytest` green; new fixtures included; no live/network/Docker calls in tests.
8. **Independent review:** a packet containing the diff, fixture results, before/after table, and
   limitations is sent to GPT-6.2 Astra; record PASS/REVISE/FAIL and dispositions. Acceptance for
   testing is not a claim that the metrics measure reality.

## Acceptance / stopping

- PASS means the offline fixtures and corrections work as specified, originals are unchanged, and
  the review record is complete.
- FAIL/REVISE means fix or record unresolved dissent; do not weaken a fixture to get green.
- Stop if a needed file is concurrently modified, a fixture requires live data, or F00a ownership
  would be violated.

## Rollback

- Revert only the files this task owns via `git checkout -- <file>` / delete new files.
- Restore no data; originals were never modified.
- Derived outputs remain as evidence of the attempted run.
