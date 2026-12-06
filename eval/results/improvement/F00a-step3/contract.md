# F00a (step 3) — minimal auditable policy manager + unconditional live gate

Task ID: `F00a-step3`. Revision: v2. Owner: lead/integrator. Date: 2026-12-06.
Git baseline: `ba8ac58`. Parent: `F00a/acceptance-tests.md`.

> **v4 amendments (atomic replacement).** `_install_atomic` now captures the filter table,
> rewrites it (strips old managed chain/hooks, inserts the new policy with the managed jump
> FIRST in `DOCKER-USER` and the subnet DROPs FIRST in `INPUT`), and loads it via
> `iptables-restore` (atomic). On any failure the previous policy (or a closed gate) remains.
> Added `_rewrite_table` + a unit test for the table manipulation. **Still deferred:** crash-
> recoverable lock, canonical (non-string) rule comparison, gate at the common live-entry
> boundary, and the specialist live reproduction.

## Change (allowed files: `eval/benchmark/fail_closed.py` (new), `eval/benchmark/run_benchmark.py`,
`agent/runner.py`, `tests/test_improvements.py`)

1. **`eval/benchmark/fail_closed.py`** — a minimal, auditable policy manager:
   - `build_rules` / `resolve_endpoints` / `detect_host_gateway` (IPv4-only, injection-safe);
   - `verify()` parses `iptables-save` and checks EFFECTIVE precedence: managed hooks are FIRST
     in `DOCKER-USER` and `INPUT`, and the managed chain rules are present in the declared order
     (a shadowed/out-of-order rule ⇒ False);
   - `install()`/`replace()` are transactional: stage into a fresh chain, swap the hook, verify,
     rollback on any failure (previous deny policy retained); a host-side atomic `mkdir` lock
     serializes concurrent installs;
   - `cleanup()` removes hooks + chains + networks; `live_gate_open()` = `verify()`.
2. **`run_benchmark.py`** — the lab runner now calls `_verify_fail_closed()` (the unconditional
   gate) before ANY live run; on failure it errors out ("containment not verified"). The
   `AGENT_FAIL_CLOSED` branch and the legacy `bridge` fallback are REMOVED — there is no env
   flag or fallback that bypasses verified containment.
3. **`agent/runner.py`** — the scoped-tool DNS blackhole (`--dns 192.0.2.1`) is no longer gated by
   `AGENT_FAIL_CLOSED`; it always applies on scoped networks (part of the fail-closed posture).

## Acceptance (see `F00a/acceptance-tests.md`)

Unit tests cover A/B (install/verify incl. shadowed rule B2, jump-not-first B3, missing B4),
build ordering, parsing, and endpoint validation. Live rows H1–H3 and the decisive failure-path
reproduction (B2, C2 transactional failure, G2 gate, E1 interruption) are the specialist agent's
reproduction, run after this review.

## Reviewer route

GPT-6.2 Astra (`openai/gpt-6.2-astra`, OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
