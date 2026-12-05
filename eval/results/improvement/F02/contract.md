# F02 — Token-bound OOB oracle attribution (no "any callback" credit)

Task ID: `F02`. Revision: v1. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `2a5e7af`. Parent plan: `dramatic_lift_improvement_plan.md` §4/F02.

## Hypothesis

The benchmark OOB oracle credits a trial for ANY callback line in the per-trial log
slice, with no binding to a token the agent actually minted. Binding verification to the
agent's own OOB tokens (minted per-finding via `oob_probe`) makes the oracle attribute the
callback to a specific action, so unrelated/stale/**tokenless** webhook traffic can no
longer earn `verified_confirmed`. (A webhook/SSRF that happens to request the minted token
remains a reachability signal, not proof of execution — see the documented limitation.)

## Defect (re-verified)

- `eval/benchmark/oracles.py:210-217` `verify_oob_log`: with `expected_tokens` empty and
  `since_offset` set, `matched = [... if "path=/" in ln]` (vacuous); with neither, it
  credits `target_id in raw`.
- `eval/benchmark/run_benchmark.py:290-295` `collect_post_metrics` calls
  `evaluate_target_oracle(..., since_offset=..., ...)` with **no `expected_tokens`**.
- The token machinery exists (`agent/verify.py` `oob_probe`/`oob_confirmed`) and the loop
  uses it for `attested_idx`, but the benchmark oracle never receives the tokens.

## Allowed files

- `eval/benchmark/oracles.py`
- `eval/benchmark/run_benchmark.py`
- `agent/loop.py`
- `tests/test_improvements.py`

## Change

1. `verify_oob_log`: only verify when `expected_tokens` is non-empty and a token is
   present in the slice. Remove the `path=/` vacuous branch and the `target_id` label
   branch (no token -> `oracle_verified: False`).
2. `agent/loop.py` active attestation: collect each `oob_probe` token into `oob_tokens`
   and return it in the engagement dict.
3. `run_benchmark.py`: `collect_post_metrics(..., oob_tokens=None)` passes
   `expected_tokens=oob_tokens` to `evaluate_target_oracle`; the caller passes
   `eng.get("oob_tokens")`.

**Documented limitation (unchanged, follow-up):** a token callback proves OOB
reachability, not execution impact. The stricter "callback AND in-band exec signal" is
already enforced by the loop's `attested_idx` (report `totals.confirmed`); the benchmark
`oracle_verified` remains a reachability signal that must not be reported as exploitation
without the in-band signal (F01 scorer semantics will separate these).

## Acceptance tests (frozen)

1. `verify_oob_log` with a matching `expected_tokens` -> `oracle_verified: True`.
2. `verify_oob_log` with non-matching `expected_tokens` -> `False`.
3. `verify_oob_log` with NO `expected_tokens` but a `path=/...` line in the slice -> `False`
   (vacuous credit removed).
4. `verify_oob_log` with NO `expected_tokens` but `target_id` in the log -> `False`
   (label credit removed).
5. `evaluate_target_oracle` for a vulhub target passes `expected_tokens` through -> only a
   token match verifies.
6. `loop.run_engagement` active mode returns `oob_tokens` (the minted tokens).

All other tests still pass (`101` baseline after F10b).

## Rollback

`git checkout -- eval/benchmark/oracles.py eval/benchmark/run_benchmark.py agent/loop.py tests/test_improvements.py`.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
