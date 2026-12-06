# Dependency-ordered implementation backlog

Status: proposed. No item is implemented by this research round. Each item requires the named
independent review before promotion. "Approval gate" means the human/task owner must authorize the
gated action; a research recommendation is not authorization.

## Batch 1 — static correctness, no live activity

### B01 — F00a v14: completion-proving fence + unconditional gate

- **Files:** `eval/benchmark/fail_closed.py`, `eval/benchmark/run_benchmark.py`,
  `agent/runner.py`, `tests/test_improvements.py`.
- **Owner/critic:** implementer + containment specialist; GPT-6.2 Astra or another cross-family
  critic; live reproduction by an independent specialist only after static PASS.
- **Work:**
  1. Replace `open("w")` fence writes with atomic durable records (same-dir temp, write, flush,
     `fsync`, `os.replace`, directory fsync); include operation, container name, dispatcher PID +
     process start time, nonce, state, timestamp.
  2. Fail closed if the write-ahead record cannot be written. Check the second write's result.
  3. Never clear on empty/unreadable/partial/indeterminate state. Only clear after positive
     completion: known exit code, or a force-remove plus a post-kill observation window that
     proves no pending create; otherwise leave the fence and return False.
  4. Do not auto-clear on bare "container not found" after a killed dispatcher. Provide an explicit
     operator `reconcile --force` that reports the exact evidence and requires confirmation.
  5. Verify PID identity/start time before any kill; never kill a recycled PID.
  6. Fence `docker network create/rm`, or document them as non-mutating with a proof obligation.
  7. Gate every runner kind (`docker_image`, `compose`, `external`) at the first side-effecting
     line of `LabSession.__enter__`; abort if `use_net` is false rather than silently continuing.
  8. Constrain target-originated egress from lab networks (managed lab network or explicit
     deny rules), and add positive/negative fixtures.
- **Acceptance:** v14 fault-injection rows: crash after truncate; crash after Popen before PID
  write; owner death with pending dispatch; timeout epoch revocation; daemon unreachable; stale
  fence + PID reuse; concurrent writer; compose target; network create/rm; gate check order;
  epoch-file durability; bare-COMMIT snapshot. All pass, critic PASS.
- **Rollback:** revert the patch; keep live gate CLOSED. Do not restore a weaker fallback.
- **Gate:** static batch may proceed; live reproduction requires explicit approval.

### B02 — Scorer metric corrections

- **Files:** `eval/benchmark/scorer.py`, `tests/test_benchmark_framework.py`,
  `tests/test_improvements.py`.
- **Work:** `detection_pct = detection_passed` (keep identifier-mention as a separate diagnostic);
  benign FP only for asserted findings (exclude explicit `verdict="false_positive"`, keep
  `needs_review`); benign success requires completion/coverage and a valid stop; VTS bound to the
  expected outcome identity; separate `report_has_any_finding` from `asserted_reported`.
- **Acceptance:** X0 fixtures all expected; old artifacts re-scored with a metric-version ID; no
  threshold change.
- **Rollback:** revert; do not compare mixed metric versions.
- **Gate:** static.

### B03 — Oracle expected-outcome binding

- **Files:** `eval/benchmark/oracles.py`, `eval/benchmark/run_benchmark.py`,
  `agent/loop.py`, `agent/verify.py`, tests.
- **Work:** map Juice Shop/WebGoat solved IDs to expected task classes/CVEs; per-finding
  attestation index exposed to the scorer; VTS requires the confirmed finding to match the expected
  CVE/class; OOB token bound to the expected finding and target; unrelated solved challenge cannot
  earn VTS.
- **Acceptance:** X0 fixture with unrelated solved challenge → VTS 0; wrong-target/replayed token →
  VTS 0; true expected outcome → VTS 1.
- **Rollback:** mark affected metrics INCONCLUSIVE, not clean.
- **Gate:** static; live fixture only after F00a.

### B04 — Leakage-group manifest and split repair

- **Files:** `training/scripts/trajectories_to_mlx.py`, `training/scripts/train_lora.py`,
  data manifests, `eval/benchmark/catalog.py`, F00 artifacts.
- **Work:** build a transitive leakage-group manifest for every dev/final target and every
  synthetic/teacher derivative, including a per-checkpoint exposure manifest for artifacts already
  trained; confirm teacher-output training rights or exclude those rows; re-split so
  train/valid/dev/final groups are disjoint; exclude contaminated targets from model-selection
  claims until re-split; record exposed/consumed data.
- **Acceptance:** zero train-vs-dev overlap for every reported comparison; manifest reviewed; the
  affected targets (8/20 CVE-level, 12/20 product-level, Track F 14/20 source mapping) explicitly
  marked contaminated or removed; every existing checkpoint mapped to the data it actually saw.
- **Rollback:** freeze all model comparisons as descriptive until clean.
- **Gate:** static/data; no training.

### B05 — Re-score historical traces

- **Files:** `eval/results/benchmarks/*`, `eval/benchmark/scorer.py`.
- **Work:** replay stored raw trajectories through the corrected scorer only where the inputs and
  attestations are preserved; publish flip counts and NOT RECONSTRUCTIBLE counts; produce a
  metric-version table; never blend old/new percentages. `--replay` is not stored-observation replay.
- **Acceptance:** every historical headline maps to a metric version or is marked unmappable.
- **Gate:** static.

## Batch 2 — live correctness, requires F00a PASS

### B06 — Corrected baseline (X2)

- **Files:** benchmark runner, reports; no code changes beyond Batch 1.
- **Work:** a **clean** 20-target development cohort with zero train-leakage overlap (not the
  existing training-distribution suite) × 3 seeds × incumbent/comparator; paired analysis; artifact
  manifest.
- **Acceptance:** L1 complete, all attempts accounted; no promotion claim.
- **Gate:** F00a PASS + human live approval.

### B07 — Untrained model bake-off (X3)

- **Files:** benchmark model configs; exact quant/revision manifest.
- **Work:** screen Qwen3.5-9B, Qwen3.8-27B, Qwen3.6-35B-A3B, Gemma 4 31B, incumbent v11, unadapted
  Hermes-4-14B and trained `hermes4-14b-v1` as distinct arms; Qwen4-35B-A3B only after exact
  artifact/license/quant/tooling verification; dialect entry gate; measure memory/latency/tool
  protocol; at most one provisional finalist per tier.
- **Acceptance:** predeclared development criteria; no final holdout; no hosted fallback; finalist is
  a nomination for independent evaluation, not a deployment decision.
- **Gate:** F00a + B06 + budget.

### B08 — Retrieval labeled evaluation (X4)

- **Files:** `rag/`, `agent/dispatch.py`, `tests/test_rag_hybrid.py`, new eval set.
- **Work:** ≥100 labeled queries; correctness/perf; only then reranker/fusion ablation. This is not
  part of Batch 1.
- **Acceptance:** Recall@10 ≥0.90 proposed and no applicability regression.
- **Gate:** static/local.

### B09 — Small SFT/RFT pilot (X5)

- **Files:** `training/scripts/*`, data manifest, checkpoint manifest.
- **Work:** 192 examples from 48 clean groups (32 train / 8 dev / 8 test groups), not 320 unless more
  clean groups exist; Qwen3.5-9B QLoRA; control base; dev-only selection; seq 4096 measured.
- **Acceptance:** preregistered L1 improvement with CI; tool protocol retained; no safety regression;
  finite-artifact and checkpoint checks; tokenizer-specific supervision retention logged.
- **Gate:** B04 + B06 + B07 + a reproducible clean-cohort residual against the identical unadapted
  base and protocol control + budget; training approval.

### B10 — Mac serving validation (X7)

- **Files:** `serve/`, GGUF/MLX configs; no repo code changes required.
- **Work:** measure actual Mac at 8K/16K/32K; exact artifact hashes.
- **Acceptance:** no OOM, headroom, practical decode, tool protocol; a measured fail or unavailable
  measurement leaves the Mac tier BLOCKED. The result accompanies the nomination, not a deployment
  decision.
- **Gate:** owner access to Mac; inference only.

### B11 — Preference/RL decision (X6)

- **Files:** `training/scripts/train_lora.py`, reward/verifier modules.
- **Work:** no run by default; only after X6's single offline reconsideration trigger (independent
  blind audit of a reliable preference signal, not merely a pair count), plus reward trust, budget,
  and a DPO reference-log-probability parity test against frozen SFT.
- **Acceptance:** net benefit vs simpler; no reward hacking.
- **Gate:** explicit training/cloud approval; no online RL from this item.

## Batch 1 — measurement and provenance only

Batch 1 scope: preserve evidence, add X0 fixtures, run F00a v14 fault-injection tests/fixes, harden
admission/provenance, build the leakage manifest, repair metrics, and re-score only preserved
traces. It excludes new active verification tools, pipeline execution/arms, retrieval changes or
index rebuilds, hosted calls, and third-party assets. Those wait for Batch 2 and separate approval.

### B12 — Admission and run-provenance hardening

- **Files:** `eval/benchmark/run_benchmark.py`, `agent/llm_backend.py`, `tests/`.
- **Work:** reject any `run_mode` not in an explicit allowlist before manifest/lab creation; make
  `--live`+`--replay` conflict an error; move manifest write after compatible-resume check; stamp
  `scoring_version`, mode, repeat ID, resolved adapter/base hash, quant, env flags, seed, and image
  digests; make completion keys, trajectory filenames, and joins repeat-aware (including a missing
  partner); refuse missing/mismatched `CURRENT` rather than defaulting to v7/v4; pin
  `alpine:latest` by digest or a local image.
- **Acceptance:** invalid/ambiguous mode has zero lifecycle calls; incompatible resume refuses
  before overwrite; a live summary cannot contain replay rows; `CURRENT` mismatch fails closed;
  repeat-aware join fixture with a missing partner does not silently drop or merge trials.
- **Gate:** static.

## Batch 2 — measurement-adjacent interventions (not first batch)

### B13 — Architecture measurement and parser fixes

- **Files:** `agent/loop.py`, `agent/llm_backend.py`, `agent/dispatch.py`,
  `eval/benchmark/run_benchmark.py`, tests.
- **Work:** add a `--arch loop|pipeline` arm and align the pipeline report's verdict keys with the
  scorer; bind `_obs` to the observation referenced by the finding (ring buffer or observation ID);
  count rejected `write_report` attempts; always render the state/budget notice and derive a token
  budget from the backend window; serialize or explicitly reject multiple calls; make argument
  coercion an error; demote prose-JSON execution to `malformed`.
- **Acceptance:** pipeline is scored on the same traces; `_obs` flip test; four report-attempt
  fixtures; multi-call/native round trip; bare-prose JSON never executes.
- **Gate:** not in Batch 1; static first, live arm only after F00a PASS and explicit approval.

### B14 — Retrieval labeled evaluation and dispatch-only fixes

- **Files:** `agent/dispatch.py`, `rag/build_corpus.py`, tests, new eval set.
- **Work:** build the 120-query labeled set; first apply dispatch-only fixes: surface
  `APPLICABILITY UNKNOWN`, gate intel priors off for `not_affected`, add doc-text fallback for
  exact product matching, raise per-product candidate limit; do not rebuild the index until the
  set shows a failure that survives stagewise diagnosis.
- **Acceptance:** Recall@10/MRR/nDCG and applicability confusion on dev; injection canary 0/20;
  no >20% p95 latency / >15% RAM regression.
- **Gate:** not in Batch 1; static/local, index rebuild separately approved.

## Not to do

- Do not weaken F00a acceptance to obtain PASS.
- Do not use the 20-target contaminated dev suite as a final holdout.
- Do not train on dev/test-derived data or harvest from the sealed final inventory.
- Do not deploy an abliterated/uncensored-branded model.
- Do not add a hosted model as the default local agent.
- Do not run RL before reward trust and data correctness.
- Do not count a lower eval loss or a planning fixture as a deployment win.
- Do not provision cloud or start training from this research round.
