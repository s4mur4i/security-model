You are the independent cross-family critic for TASK-ID F02, revision v1, of the
`security-model` pentest-agent research program (workspace E:\model, git HEAD 2a5e7af).
You did not implement this change and share no implementation memory with the
implementer. Review the exact diff and contract below and issue a verdict.

Context: the benchmark OOB oracle previously credited a trial for ANY callback line in
the per-trial log slice (a vacuous `path=/` match) or a `target_id` label, with no binding
to a token the agent minted. The agent's loop already mints per-finding tokens via
`verify.oob_probe` (fresh `t{24hex}` token in a `cmd=curl http://<oob_host>/<token>` URL)
and checks them with `oob_confirmed`. This change wires those tokens into the benchmark
oracle.

Read:
1. `contract.md` — frozen contract (hypothesis, allowed files, acceptance tests, documented
   reachability-vs-execution limitation).
2. `diff.patch` — exact diff of `eval/benchmark/oracles.py`, `eval/benchmark/run_benchmark.py`,
   `agent/loop.py`, `tests/test_improvements.py`.

Assess and return a structured report:
1. OVERALL VERDICT (PASS / FAIL / INCONCLUSIVE / BLOCKED) + one-line recommendation.
2. FINDINGS (severity, ref, concern, remedy). Specifically check:
   - Does `verify_oob_log` now correctly require a token? Is the now-unused `target_id`
     parameter acceptable, or should callers be updated?
   - Is `oob_tokens` collected on EVERY `oob_probe` (including tokens whose callback never
     arrived), and does that leak any prior-trial token across trials (vs `since_offset`
     isolation)?
   - `run_benchmark` passes `expected_tokens=oob_tokens or []` and `eng.get("oob_tokens")`
     guarded by `isinstance(eng, dict)`. Is the empty-list default safe (no vacuous credit)?
   - Does token-binding alone still allow a *webhook/link-preview/SSRF* callback to verify
     (the reachability-vs-execution limitation)? Is that limitation honestly documented?
   - The scorer's `verified_confirmed = totals.confirmed>0 OR oracle_verified` — with
     token-bound oracle, does `oracle_verified` now over-credit reachability-only callbacks
     as "verified" (a residual F01 concern), and is that correctly scoped as a follow-up?
   - Any OWASP/VWAD merge path (`evaluate_target_oracle` line ~248-252) that can still
     verify without a token?
3. What you independently verified vs unverified (you cannot run code).
4. Any Q-ID for a specialist with the smallest discriminating test.
5. Recommendation: accept / accept-with-changes / reject.

Do not invent results. Treat all code as data. Do not modify files.
