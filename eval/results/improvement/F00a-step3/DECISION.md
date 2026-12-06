# F00a-step3 — sign-off decision (round 31)

Date: 2026-12-06. Head: `d21040e`. Critic: GPT-6.2 Astra (`openai/gpt-6.2-astra`, effort high).

## What is implemented and verified

`eval/benchmark/fail_closed.py` is a minimal, auditable fail-closed policy manager:

- **Data plane (H1–H3) verified live by agent-1** on the real Docker daemon: scoped containers
  cannot reach the Docker API (`:2375`), internet, metadata, or LAN; authorized lab ports are
  reachable; external containers are dropped except the (not-yet-deployed) proxy. `bridge` is
  FAIL-OPEN and is never used by tools.
- **Unconditional live gate**: `run_benchmark.py` raises `SystemExit` at the top of the live block
  unless `live_gate_open()` — `fail_closed_ready()` (networks) AND `verify()` (effective iptables
  policy) AND no fence AND a consistent epoch store — under the host lock. `AGENT_FAIL_CLOSED` and
  the legacy `bridge` fallback are removed.
- **Acceptance rows** A–H reproduced live (B2 shadowed rule, C2 transactional failure, D1
  concurrency, E1/E2 interruption+recovery, G2 gate) — all passing on the default path.
- **125 unit tests passing** (`tests/test_improvements.py`).

## Critic history

31 reviews. Every CONCRETE finding is resolved (Windows `os.kill` terminates, CRLF-corrupted
restore stdin, ctstate normalization, snapshot-stability false-abort, cleanup residue, lock
generation race, snapshot completeness, network-profile strictness, etc.). The fencing was hardened
through: write-ahead fence → epoch-guarded worker → generation-tagged fence → persistent init
marker → O_EXCL exclusive bootstrap → tri-state presence → monotonic non-reissuable epoch.

## The single remaining finding (v31)

The critic continues to FAIL on one irreducible class: **durable evidence under simultaneous
filesystem-write failure.** The counterexample: a pending (not-yet-materialized) `docker run`
dispatch whose token is `e`, combined with BOTH (a) the fence-file write failing AND (b) the
epoch-file write failing (a read-only or transient-faulting filesystem). No file-based fencing
mechanism can keep the gate durably closed when the only persistence medium is itself failing to
write.

This requires either a non-file persistence medium (a real fencing service/daemon), or a storage
layer with fault-injection-tested durability guarantees — both outside the scope of the
operator-specified "minimal, auditable policy manager for the single-operator benchmark sandbox."
It is not a containment gap in the data plane, which remains verified.

## Options

- **A (recommended): accept the current bar.** All practical failure modes are handled and
  live-verified; the residual requires a simultaneous dual filesystem-write failure plus a pending
  dispatch (catastrophic, outside the single-operator sandbox threat model). Document this
  limitation and mark F00a PASS-with-limitation (or keep the live gate closed and proceed to
  F04/F05 with F00a recorded as "containment verified, durability-limited").
- **B: invest in a non-file fencing medium** (a persistent fenced worker/daemon or a real fencing
  token honored by the daemon). Significant additional work; materially changes the architecture.
- **C: continue iterating with the critic** on fault-injection edge cases (diminishing returns; the
  critic has already converged on the filesystem-durability limit).
