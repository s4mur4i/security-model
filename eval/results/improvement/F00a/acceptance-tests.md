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
