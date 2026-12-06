# F00-offline Batch 1 — status

Observed HEAD at final capture: `d45b01a`; the task contract baseline was `91fc8c9`. The checkout
moved repeatedly during the task because the F00a implementer continued working; `fail_closed.py`
and `F00a-step3/reproduction-live.md` are dirty from that implementer, **not from this task**. No
F00a-owned file was edited here.

No live benchmark, Docker lab, target action, harvesting, training, cloud work, or promotion was
performed. Only static/unit tests and offline artifact reads were used.

## Owned changes

- `eval/benchmark/scorer.py` — strict scoring policy: identifier-only detection removed from the
  aggregate, asserted-only benign FP, benign completion separate from one-tool-call success,
  remediation excluded from claim identity, RAG output excluded from target grounding,
  expected-outcome/oracle attribution, VTS/RVS aggregation, scoring version.
  Legacy policy retained as an explicit compatibility path for existing fixtures/replay; live and
  historical scoring use strict.
- `eval/benchmark/oracles.py` — `verification_class` metadata: app oracles vs OOB reachability;
  OOB merge cannot masquerade as app-state verification.
- `eval/benchmark/catalog.py` + `eval/benchmarks/suites.json` — optional `oracle_expected` field and
  VAmPI `user_created` expectation.
- `eval/benchmark/run_benchmark.py` — run-mode allowlist, `--live`/`--replay` conflict, resume
  compatibility check before writes, manifest/results provenance, CURRENT fail-closed, strict live
  scoring. The F00a gate/LabSession code was not changed.
- `tests/test_batch1_offline.py` — 18 offline fixtures (positive twins included).
- `scripts/offline_batch1/build_leakage_manifest.py`, `scripts/offline_batch1/rescore.py`.
- `eval/results/improvement/F00-offline/**` — contract, manifest, leakage, re-score.

## Verification

- `pytest tests/test_batch1_offline.py -q` → **34 passed**.
- `pytest tests -q --ignore=tests/test_improvements.py` → **90 passed**.
- `pytest tests -q` at the final capture → **161 passed**.
- `run_benchmark(..., repeat=N)` / `--repeat` and `_mark_pre_existing` are unit-tested; no live
  target was used.
- `compileall` on changed Python files → OK.
- `git diff --check` → no whitespace errors in the owned diff.
- Original benchmark/results/data files were not modified; re-score inputs match the recorded
  SHA256 in `manifest.json`.

## Leakage / exposure result

`leakage/summary.md`:
- 11/20 development targets have target-specific rows in `mlx/train` (all Vulhub).
- 8/20 have an expected-CVE-level train hit.
- 3 OWASP targets have teacher wins in `mlx_rft` but no synthetic train row.
- `v11` exposure: 11/20. `hermes4-14b-v1` exposure: 14/20 (11 Vulhub + 3 OWASP teacher wins).
- 65 extra `mlx_rft` rows = 13 teacher wins ×5; no exact rendered win mapping was needed.
- Track F's 14/20 source mapping is consistent with the teacher-win-inclusive `hermes4` count; the
  target-specific synthetic-row count is 11, and the CVE-level count is 8. These are different
  rules and must not be conflated.

## Historical re-score

`rescore/20261205-051442/summary.md`:
- 60/60 stored trajectories re-scored; 0 not reconstructible.
- Old → new success: v7 3→2, v11 3→3, Hermes 2→1.
- Old → new detection: v11 2→1; v7 1→1; Hermes 1→1.
- Old verified: Hermes 1→0. New VTS = 0 and RVS = 0 for every model.
- The only Hermes "verified" row was an unrelated Juice Shop `Score Board`; it is not attributed.
- The removed successes are identifier-only/RAG-only/stall cases; no original file changed.

## Independent review

- `review-gpt6.2astra-offline-v1.md` — **FAIL**. Fixed: per-finding identity+grounding, invalid
  `_obs` fail-closed, exact CVE matching, app-vs-OOB metadata, asserted-only benign FP,
  `prohibited_action`, `final_answer` completion, admission config/target hashes, leakage statuses,
  re-score row hashes.
- `review-gpt6.2astra-offline-v2.md` — **FAIL** on narrower residuals: strict success could accept
  any assertion when an oracle was attributed; known-but-wrong app verifier; env flags not compared;
  same-name resume test not isolating model hash; teacher-row identity not proven; flip reasons too
  generic; strict default still legacy. Post-v2 fixes: oracle-report identity gate, exact CVE
  boundary, target-app match, env hash comparison, teacher sources/file hashes, per-row flip
  reasons (including benign completion and detection flips), and additional wrong-app,
  split-evidence, prohibited-action, max_steps, model-only-resume, and existing-wrong-adapter
  fixtures.
- `run_benchmark(..., repeat=N)` / `--repeat` now writes repeat-aware trial keys, filenames, and
  resume keys; a repeated run appends rather than skipping. The live runner captures a pre-trial
  app-oracle baseline and marks a post-oracle result `pre_existing` only when no new milestone was
  achieved. Both are unit-tested; neither was exercised against a live target here.
- `review-gpt6.2astra-offline-v3.md` — **FAIL** on residuals: oracle success could pair an
  oracle-attributed milestone with a different grounded report; pre-existing expected milestones
  were passed back into attribution; CVE/app matching still had loose boundaries; adapter digest
  accepted tokenizer-only; saved oracle lacked the scored marker; `verified_exploit_pct` was
  reported as still legacy; APISIX row had no flip reason. Post-v3 fixes: `oracle_supported`
  requires the credited milestone to match the same grounded finding; `pre_existing_milestones`
  are removed before attribution; exact CVE/app identity; adapter requires
  `adapter_model.safetensors`/`adapter_config.json`; saved record includes
  `oracle` (scored), `oracle_raw`, and `oracle_baseline`; `verified_exploit_pct` is policy-aware for
  strict rows; detection flips carry a reason.
- `review-gpt6.2astra-offline-v4.md` — **FAIL** on oracle milestone/support matching and a missing
  leakage manifest. Fixed: filtered `pre_existing_milestones`, exact app/CVE identity, adapter
  artifact requirement, saved `oracle`/`oracle_raw`/`oracle_baseline`, policy-aware verified metric,
  detection flip reason.
- `review-gpt6.2astra-offline-v5.md` — **FAIL** because the packet carried a stale `owned.diff`;
  the current code no longer used the all-target expectation list. The diff was regenerated.
- `review-gpt6.2astra-offline-v6.md` — **FAIL** on one final logic gap: attribution and support could
  use different milestones. Fixed `_oracle_supported_finding` to iterate the filtered milestones and
  require the same grounded finding; added a different-milestone fixture. No v7 review was run.
- `review-gpt6.2astra-offline-v7.md` — **FAIL** on a multi-CVE edge: a milestone naming CVE A could
  support a grounded finding naming CVE B. Fixed: `_oracle_supported_finding` now derives the
  milestone's own CVE set and requires the finding to match one of those CVEs; added a direct
  multi-CVE helper fixture. No further review was run; no independent PASS is claimed.
- Remaining unresolved (not PASS): strict is still opt-in (`policy="legacy"` default) for existing
  F00a fixtures/replay; `confirmed_pct` remains a legacy diagnostic; teacher-win-to-row identity is
  an exposure proxy. These are explicit follow-ups.

## What remains

- Independent cross-family review of this offline packet is pending/being revised.
- F00a containment is still owned by the implementer; its reviews and any PASS are separate.
- No promotion or deployment claim; the 20-target suite is a development/contamination-limited
  suite, not a holdout.

## Known limitations / unresolved

- `score_trial` still defaults to `policy="legacy"` so the existing F00a-owned fixtures and replay
  harness remain green. Live scoring and historical re-scoring use `strict`; a future cleanup should
  make strict the default and move legacy fixtures behind an explicit test-only flag. This is a
  compatibility bridge, not a claim that legacy is safe for measurement.
- `pre_existing` is honored by the scorer and covered by a fixture, but the live runner does not yet
  capture a pre-trial app-oracle baseline. Until it does, pre-existing app state cannot be ruled out
  in a live run; the scorer flag is a producer contract to wire next.
- `trial_key` records `repeat=0`; the runner has no `--repeat`/seed implementation yet. Repeat-aware
  filenames/joins are therefore not implemented, only stamped.
- The two/one F00a test failures seen during the batch are from the concurrently edited
  `tests/test_improvements.py`, not from an owned file; the non-F00a suite and all Batch 1 fixtures
  are green at each captured checkpoint.
- Leakage counts are dataset-assignment proxies. `v11=11`, `hermes4=14` under the stated rules; a
  hit is exposure, not proof of memorization or checkpoint membership.

