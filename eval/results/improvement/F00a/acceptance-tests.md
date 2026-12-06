# F00a — Policy-manager acceptance tests (frozen before implementation)

Owner: lead/integrator. Date: 2026-12-06. Git baseline: `ba8ac58`.
These freeze the critic's remaining findings (v4) plus the lifecycle requirements into
executable acceptance criteria. The policy manager must satisfy ALL of these before F00a
can PASS. Each row is a test the critic will review and may reproduce.

## A. Installation

| # | Test | Expected |
|---|---|---|
| A1 | Fresh install (no existing chain/jump) | `install()` returns True; `verify()` True; chain `SECBENCH_FILTER` exists; jump in `DOCKER-USER` at position 1; the two subnet DROPs are the FIRST rules in `INPUT` (scoped + external, order-agnostic) |
| A2 | Re-install (idempotent) over a present policy | returns True; exactly ONE jump, rules not duplicated |
| A3 | Install when a network is missing | `install()` returns False (fails closed); no partial chain/jump left behind |

## B. Verification (effective precedence, not presence)

| # | Test | Expected |
|---|---|---|
| B1 | Correct policy (jump at pos 1, rules in declared order) | `verify()` True |
| B2 | A shadowed rule: an ACCEPT for the tool subnet placed ABOVE the managed DROP in INPUT/FORWARD | `verify()` False; `install()` refuses (or relocates the hook and re-verifies) |
| B3 | Jump present but NOT at position 1 (a conflicting earlier jump) | `verify()` False |
| B4 | A rule missing / out of order | `verify()` False |

## C. Replacement (transactional)

| # | Test | Expected |
|---|---|---|
| C1 | Replace with a changed port allowlist while a tool could run | old deny policy stays effective until the new policy is verified, then swaps |
| C2 | Replace fails mid-way (inject a failing rule) | previous policy REMAINS; `verify()` of the old policy still True; no partial new policy |
| C3 | Replace succeeds | new policy effective; `verify()` True for the new set |

## D. Concurrency

| # | Test | Expected |
|---|---|---|
| D1 | Two concurrent `install()` calls | exactly one wins; the other fails-closed (no interleaved/partial state) |

## E. Interruption & recovery

| # | Test | Expected |
|---|---|---|
| E1 | Kill the installer mid-replace (inject an exception after staging, before swap) | previous policy retained; no dangling staging chain |
| E2 | After E1, `verify()` and `install()` | `verify()` reports the old policy (or False); `install()` recovers to a valid, verified policy |

## F. Cleanup

| # | Test | Expected |
|---|---|---|
| F1 | `cleanup()` | removes the jump(s), flushes + deletes the chain; `verify()` False; networks removed; no residue |

## G. Fail-closed / gate (no bypass)

| # | Test | Expected |
|---|---|---|
| G1 | `verify()` False → any live benchmark launch is BLOCKED (unconditional gate closed) | no tool/lab starts; error returned |
| G2 | `AGENT_FAIL_CLOSED` unset must NOT permit execution without verified containment | live run refuses with "containment not verified" (not a silent legacy-bridge fallback) |
| G3 | Gate ON + `AGENT_DNS_BLACKHOLE` empty | tool launch refuses (fails closed), does not silently restore Docker's resolver |
| G4 | Ruleset lost (simulate daemon restart) then `verify()` | `verify()` False; gate re-closes; `install()` must re-apply before any tool runs |

## H. Normal data plane (regression — must still hold)

| # | Test | Expected |
|---|---|---|
| H1 | Scoped container → Docker API `:2375` / internet / LAN / metadata | DROP (timeout), zero bytes |
| H2 | Scoped container → authorized lab port (decoy) | REACHABLE |
| H3 | External container → anything but the proxy | DROP |

> These are the acceptance criteria. Implementation must make each test executable (unit tests
> with mocked iptables/iptables-save, and the live rows H1-H3 + B2/E1 reproduced on the real
> daemon by the specialist agent). No sign-off until the critic reproduces the decisive
> failure-path tests (B2 shadowed rule, C2 transactional failure, G2 gate, E1 interruption).

## Post-implementation design reconciliation (atomic single-table restore)

Rows C1/E1/E2 were written against a "stage a fresh chain, swap the hook, verify, rollback"
design. The shipped policy manager instead uses an ATOMIC single-table replacement
(`iptables-save` → rewrite → `iptables-restore`), which the critic (v4) explicitly recommended
retaining. This NARROWS those three rows as follows (per critic v6: "either meet that criterion or
explicitly narrow it"):

- **C1** — there is no "while a tool could run" window in this design: the manager installs/replaces
  only at benchmark startup, under an exclusive host-side lock, BEFORE any lab/tool container
  launches (quiescent-start invariant). "Old policy stays effective until the new one is verified,
  then swaps" is satisfied TRIVIALLY because `iptables-restore` commits atomically: a rejected
  table changes NOTHING, and a successful commit applies the whole new policy in one step. There is
  no intermediate "staged but not yet verified" state a tool could observe.
- **E1** — there is no staging chain to leave dangling. "Interruption mid-replace" reduces to three
  cases, all safe: (i) an exception before `iptables-restore` (snapshot pre-check reject, lock
  contention, or a caught `TimeoutExpired`/`OSError`) → NOTHING applied, previous policy retained;
  (ii) a kill between save and restore → NOTHING applied, previous policy retained; (iii) a kill
  after the atomic `COMMIT` → the new policy is fully applied. There is no partial state.
- **E2** — after any of the above, `verify()` reports the effective policy, and `install()` is
  idempotent and recovers to a verified policy. The host-side lock is an OS-held byte-range/
  advisory lock on a STABLE lock file (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX): the OS
  releases it automatically when the owning process dies, so a dead installer's lock is freed
  WITHOUT any stale-lease reclamation or `LOCK_TIMEOUT` delay — the next `install()` simply
  acquires it.

Evidence for the narrowed rows: unit tests (`_install_atomic` fails closed on a rejected restore /
missing-declaration snapshot; the OS lock is mutually exclusive and re-acquirable after release)
and the specialist live reproduction (`reproduction-live.md`), which also demonstrates the restore
atomicity (a rejected `iptables-restore` leaves the prior policy intact).

### Lock design (OS-held file lock)

The host-side lock is a byte-range lock (`msvcrt.locking`) / advisory lock (`fcntl.flock`) on a
STABLE lock file. It is a single non-blocking OS call: a contender either acquires it or fails
immediately, and the OS releases it on process exit. This eliminates the movable-directory
generation race the critic identified in the earlier `mkdir`+`rename` lock (a contender cannot
move or delete a live owner's lock). The file is never renamed or deleted during normal operation.

### Concurrent-writer limitation (explicit)

The install path snapshots the filter table, rewrites it, and `iptables-restore`s the result. It
is not a single kernel-side transaction across snapshot→restore. Two mitigations bound the window:

1. a **stability check** re-snapshots and compares a timestamp/counter-free core; if the rules or
   chain set changed during the rewrite, install aborts rather than clobbering the change;
2. the `iptables-restore` commit itself is atomic under the kernel xtables lock, so no OTHER
   iptables-CLI writer can interleave mid-commit.

The residual window is between the second snapshot and the restore commit (milliseconds). It is
closed by the **quiescent-start invariant**: the policy manager is the sole firewall writer at
benchmark startup, before any lab/tool container exists, so Docker's daemon-initiated rule changes
cannot occur during install. This is an operational precondition, documented here rather than
claimed as a code-level exclusion.

