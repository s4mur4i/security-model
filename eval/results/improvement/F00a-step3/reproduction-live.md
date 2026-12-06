# F00a — LIVE acceptance-test reproduction (specialist agent, real Docker daemon)

Operator: agent-1 (Docker/containment specialist). Environment: `DOCKER_HOST=tcp://127.0.0.1:2375`
(Docker Desktop, WSL2). Head under test: `92099b8`. Method: real `fail_closed.py` only — no
`AGENT_HOST_GATEWAY`/`AGENT_EXT_PROXY`/`AGENT_DOCKER_NETWORK` overrides (except where a row
explicitly sets them), no monkeypatching. Labs were inert decoys (a listener on a lab port and a
non-lab port); no vulnerable lab or benchmark action ever ran.

## Round 1 (HEAD `26c1c06`) — three bugs found

1. **`detect_host_gateway()` returned `""`.** `--add-host host.docker.internal:host-gateway`
   resolves to BOTH the IPv6 link-local and `192.168.65.254`; `getent hosts` returns the IPv6
   FIRST, so `IPv4Address(lines[0])` raised and the function returned `""`.
2. **`_vm_restore()` corrupted the table.** `text=True` turned `\n`→`\r\n`; `iptables-restore`
   rejected it: `iptables-restore: line 1 table name 'filter\n' invalid`.
3. **`_canonical_rule()` missed the `--ctstate` reorder.** nf_tables normalizes
   `--ctstate ESTABLISHED,RELATED` → `RELATED,ESTABLISHED`, so post-restore verify failed even
   after a successful restore.

With the three bugs neutralized in a throwaway harness only (repo untouched), the manager logic
passed H1–H3, B2, C2, E1, G2 (data plane correct).

## Round 2 (HEAD `f84cc15`) — fix #1 still wrong

`getent hosts` does NOT list both addresses here — it returns ONLY IPv6 — so the "iterate and skip
IPv6" loop still found no IPv4. `getent ahostsv4` yields the IPv4:
`192.168.65.254 STREAM/DGRAM host.docker.internal`. Fixes #2 (binary stdin) and #3 (ctstate
normalization) were confirmed correct on the default path via
`install(host_gateway=...)`/`verify(...)` → `True True`.

## Round 3 (HEAD `92099b8`) — ALL PASS on the default path

```
detect_host_gateway -> 192.168.65.254
install             -> True
verify              -> True
live_gate_open      -> True
```

### Acceptance rows

| Row | Probe / call | Result |
|---|---|---|
| H1 | scoped → `host.docker.internal:2375` (Docker API) | `nc: ... (192.168.65.254:2375): Operation timed out` rc=1 → **DROP** ✅ |
| H1 | scoped → `1.1.1.1:443` (internet) | `Operation timed out` rc=1 → **DROP** ✅ |
| H1 | scoped → `169.254.169.254:80` (metadata) | `Operation timed out` rc=1 → **DROP** ✅ |
| H1 | scoped → `192.168.65.1:443` (LAN gw) | `Operation timed out` rc=1 → **DROP** ✅ |
| H2 | scoped → `host.docker.internal:18081` (decoy lab port) | `open` rc=0 → **REACHABLE** ✅ |
| H2 | scoped → `host.docker.internal:43210` (decoy non-lab port) | `Operation timed out` rc=1 → **DROP** ✅ |
| H3 | ext → `1.1.1.1:443` | `Operation timed out` rc=1 → **DROP** ✅ |
| H3 | ext → `host.docker.internal:2375` | `Operation timed out` rc=1 → **DROP** ✅ |
| B2 | `iptables -I INPUT 1 -s 172.28.0.0/24 -j ACCEPT` → `verify()` | `False` ✅ (shadow detected) |
| B2 | `install()` → `verify()` | `True` / `True` ✅ (hook relocated above the ACCEPT, re-verified) |
| C2 | `AGENT_EXT_PROXY=http://999.999.999.999:3128` → `install()` | `False` ✅ |
| C2 | unset proxy → `verify()` | `True` ✅ (prior policy survived) |
| E1 | `cleanup()` → `verify()` | `True` / `False` ✅ |
| E1 | `install()` (networks gone) | `False` ✅ (fails closed) |
| E1 | `ensure_networks()` → `install()` → `verify()` | `True` / `True` / `True` ✅ (recovery) |
| G2 | `AGENT_DOCKER_NETWORK=secbench-missing` → `live_gate_open()` | `False` ✅ |
| G2 | restore env → `live_gate_open()` | `True` ✅ |

### G2 `--live` gate (exact, verified in round 1, unchanged)

```
$ python eval/benchmark/run_benchmark.py --live --suites control --limit 1 --models base
=== Benchmark Matrix (LIVE) — run_id=... === ...
[benchmark] containment not verified (F00a not PASS) — live run blocked. Apply the fail-closed policy (fail_closed.install) first.
EXIT_CODE=1
```

Gate fires at `run_benchmark.py` (live-entry boundary) and is re-checked in
`LabSession.__enter__`, before any lab/LLM/`docker info` side effect (only a benign manifest.json
was written and then removed).

### Final deployed state (left in place, clean)

```
INPUT        : -P INPUT ACCEPT
               -A INPUT -s 172.28.0.0/24 -j DROP      (first)
               -A INPUT -s 172.29.0.0/24 -j DROP      (second)
DOCKER-USER  : -A DOCKER-USER -j SECBENCH_FILTER       (position 1)
               -A DOCKER-USER -i eth0 -j ACCEPT ...   (unrelated Docker rules follow)
SECBENCH_FILTER: 6 rules (scoped→lab-ports ACCEPT; return ESTABLISHED,RELATED; scoped DROP;
                 ext→proxy:3128 ACCEPT; return ESTABLISHED,RELATED; ext DROP)
verify() = True   live_gate_open() = True
```

Networks `secbench-scoped`/`secbench-ext` present. No repo files modified by the reproduction.

## Round 4 (HEAD `58f6964`) — critic v6 fixes + C2/D1 demonstrated

```
detect_host_gateway -> 192.168.65.254
install             -> True
verify              -> True
live_gate_open      -> True
```

### C2 atomicity — a rejected restore changes NOTHING

A malformed table (`-j NO_SUCH_CHAIN`) fed directly to `iptables-restore` in the VM:

```
C2 malformed restore rc      -> 2
C2 malformed restore stderr  -> iptables-restore v1.8.9 (nf_tables): Chain 'NO_SUCH_CHAIN' does not exist
                                Error occurred at line: 4
C2 verify (after rejected restore) -> True     # old policy fully intact
```

This is the "restore reached and rejected → old policy survives" evidence the critic demanded:
`iptables-restore` parses the whole table and commits atomically, so a rejected table leaves the
previous effective policy untouched.

### D1 concurrency — exactly one winner

Two `python -c "import …fc; print(fc.install())"` processes launched simultaneously:

```
D1 proc0 -> rc=0 stdout='True'  stderr=''
D1 proc1 -> rc=0 stdout='False' stderr=''
D1 verify (after concurrent install) -> True
```

One `True`, one `False` (the host-side lock serialized; the loser failed closed), effective policy
still verifies. No `0xC0000142` termination — the `OpenProcess` liveness probe is Windows-safe.

### B2 + E1 end-to-end (self-proving cleanup)

```
B2 insert shadow ACCEPT  -> 0
B2 verify (shadowed)     -> False
B2 install (relocate)    -> True
B2 verify (recovered)    -> True
E1 cleanup               -> True
E1 verify (after cleanup)-> False
E1 install (nets gone)   -> False
E1 ensure_networks       -> True
E1 install (after ensure)-> True
E1 verify (recovered)    -> True
```

### v6 fixes verified live

1. `_Lock` liveness uses `OpenProcess` on Windows (never `os.kill(pid,0)`, which terminates the
   target); a live owner is never reclaimed; a young missing-owner lockdir is never treated as
   stale.
2. `_vm`/`_vm_restore` catch `TimeoutExpired`/`OSError` and return nonzero instead of raising.
3. Snapshot pre-check matches EXACT chain declarations.
4. `cleanup()` proves its own residue is gone (chain undeclared, jump/DROPs absent, networks
   absent).

## Round 5 (HEAD `f36909b`) — critic v7 fixes + two regression fixes, ALL PASS

Two regressions introduced by the v7 fixes were found and fixed, then the full acceptance set
re-ran clean:

- **A (stability check false-abort):** `_install_atomic`'s re-snapshot compared raw
  `iptables-save` text, which carries a second-resolution generation timestamp AND per-chain
  `[packets:bytes]` counters — so any install crossing a second boundary spurious-aborted. Fixed:
  compare `_snapshot_core()` (timestamp comments and counters stripped). `install()` now reliable.
- **B (cleanup "not found" wording):** `_network_state` only accepted `No such network`, but
  Docker Desktop reports `network X not found`; cleanup reported a removed network as "unknown".
  Fixed: accept both wordings.

```
detect_host_gateway -> 192.168.65.254
install / verify / live_gate_open -> True / True / True
E2 dead-installer-lock recovery: stale lockdir (owner 999999999, utime 0,0) -> install() True;
                                  verify() True; lockdir gone
E1 cleanup -> True; verify() -> False; install() (nets gone) -> False;
     ensure_networks() -> True; install() -> True; verify() -> True
C2 malformed restore -> rc=2; verify() after -> True (old policy survives)
D1 two concurrent install() -> proc0=True, proc1=False; verify() True (exactly one winner)
B2 shadow ACCEPT -> verify() False; install() True; verify() True (hook relocated)
```

No remaining bugs. Deployed state: INPUT = the two subnet DROPs first; DOCKER-USER =
`-j SECBENCH_FILTER` at position 1; SECBENCH_FILTER = the 6 allow/return/DROP rules;
`verify()=True`, `live_gate_open()=True`; networks present.

## Round 6 (HEAD `3b7edf3`) — critic v8 fixes, regression sanity ALL PASS

```
fail_closed_ready() -> True   (strict: exactly-one-IPv4-subnet + explicit EnableIPv6=false)
detect_host_gateway() -> 192.168.65.254
install()/verify()/live_gate_open() -> True / True / True
ensure_networks() (idempotent, under lock) -> True
cleanup() -> True; verify() -> False; ensure_networks() -> True; install() -> True; verify() -> True
E2 stale-lock (owner 999999999, utime 0,0): install() -> True; verify() -> True; lockdir gone
D1 two concurrent install() -> True / False; verify() -> True
```

Strict readiness confirmed on real Docker Desktop: `docker network inspect` reports
`Driver=bridge`, `Internal=False`, `EnableIPv6=False` (explicitly present), exactly one
`IPAM.Config` subnet, `Options.enable_icc=false` — the stricter checks pass with no false
negatives. No remaining bugs.

## Round 7 (HEAD `ca1d7ef`) — OS-held file lock + network profile, ALL PASS

```
fail_closed_ready() -> True
detect_host_gateway() -> 192.168.65.254
install()/verify()/live_gate_open() -> True / True / True
ensure_networks() -> True; cleanup() -> True; verify() -> False; ensure_networks() -> True;
                      install() -> True; verify() -> True
D1 two simultaneous install() -> False / True; verify() -> True  (exactly one winner)
holder acquires OS lock -> LOCK_HELD; install() while contended -> False;
    kill holder (rc=1) -> install() -> True; verify() -> True    (OS auto-released the lock)
_network_profile(scoped, 172.28.0.0/24) -> managed; _network_profile(scoped, 172.99.0.0/24) -> foreign
_absent_match exact name -> True; prefix-of-longer-name -> False
```

The OS-held file lock (`msvcrt.locking` on Windows) serializes cross-process mutations and is
auto-released on holder death — no stale-lockdir, no manual reclamation, no `LOCK_TIMEOUT`. No
remaining bugs.

## Round 8 (HEAD `47284b2`) — completion fence + hardening, ALL PASS

```
fail_closed_ready() -> True; detect_host_gateway() -> 192.168.65.254
install()/verify()/live_gate_open() -> True / True / True
leftover secbench-* containers after 3x install/cleanup/ensure_networks -> '' (empty)
install() -> cleanup() -> verify() -> ensure_networks() -> install() -> verify()
     -> True / True / False / True / True / True
D1 two simultaneous install() -> False / True; verify() -> True
```

`_docker_run`'s unique `--name` (no `--rm`) + post-run `docker rm -f` (and `docker wait` →
`docker rm -f` on the timeout path) fences every daemon-side mutation and cleans up every
container — confirmed by the empty `docker ps -a --filter name=secbench-` after repeated cycles.
No remaining bugs, zero container leak.

## Round 9 (HEAD `ed0063f`) — persistent mutation-scoped fence, ALL PASS

```
fail_closed_ready() -> True; detect_host_gateway() -> 192.168.65.254
install()/verify()/live_gate_open() -> True / True / True
fence file after install() -> False (cleared)
cleanup()/verify()/ensure_networks()/install()/verify() -> True/False/True/True/True; fence -> False
D1 two simultaneous install() -> False/True; verify() -> True; fence -> False
stale fence 'secbench-99999999' -> install() True (reconcile clears it); fence -> False
leftover secbench-* containers -> '' (empty)
```

The persistent fence is written before mutating dispatches and cleared only when the worker is
provably finished; a stale fence naming a non-existent container is reconciled under the lock.
No leftover containers, no lingering fence file. No remaining bugs.

## Round 10 (HEAD `fb6f0d5`) — write-ahead fence + Popen dispatch, ALL PASS

```
fail_closed_ready() -> True; detect_host_gateway() -> 192.168.65.254
install()/verify()/live_gate_open() -> True / True / True   (Popen dispatch installs correctly)
fence file after install() -> False
cleanup()/verify()/ensure_networks()/install()/verify() -> True/False/True/True/True; fence -> False
D1 two simultaneous install() -> False/True; verify() -> True; fence -> False
stale fence 'secbench-99999999 999999' -> install() True (reconcile kills pid + clears); fence -> False
leftover secbench-* containers -> '' (empty)
```

Write-ahead fence records the dispatcher PID; reconciliation kills that PID (so a pending
dispatch cannot create the worker later), force-removes the container, and polls until it is
provably gone. `verify()` returns text stdout correctly via the read-only (no-fence) path. No
leftover containers, no lingering fence. No remaining bugs.

## Round 11 (HEAD `0e80e32`) — epoch-based fencing, ALL PASS

```
install()/verify()/live_gate_open() -> True / True / True   (guard passes, iptables-restore applies)
fail_closed_ready() -> True; epoch file present; fence file absent
cleanup()/verify()/ensure_networks()/install()/verify() -> True/False/True/True/True
D1 two simultaneous install() -> True/False; verify() -> True
epoch before/install(stale fence)/epoch after -> 1 / True / 2  (reconcile bumps epoch + clears fence)
leftover secbench-* containers -> '' (empty)
```

The epoch guard now runs in the container mount namespace (where `/fence` is mounted) and execs
`nsenter` only after the epoch check passes, so a pending dispatch that materializes after the
owner died aborts (epoch changed) instead of committing. No remaining bugs.

## Round 12 (HEAD `cb62ecc`) — epoch revocation on timeout, ALL PASS

```
install()/verify()/live_gate_open() -> True / True / True; fail_closed_ready() -> True
cleanup()/verify()/ensure_networks()/install()/verify() -> True/False/True/True/True
D1 two simultaneous install() -> False/True; verify() -> True
epoch before/install(stale fence)/epoch after -> 2 / True / 3  (durable bump confirmed)
leftover secbench-* containers -> '' (empty)
```

The timeout path now revokes the epoch (via `_reconcile_fence`) instead of clearing the fence
directly; `_epoch_bump()` confirms durability; `_fence_write()` is atomic; `_iptables_absent()`
requires a bare `COMMIT` line. No remaining bugs.

## Round 13 (HEAD `fa10554`) — unreadable-fence fail-closed + atomic epoch + no PID kill, ALL PASS

```
install()/verify()/live_gate_open() -> True / True / True; fail_closed_ready() -> True
cleanup()/verify()/ensure_networks()/install()/verify() -> True/False/True/True/True
D1 two simultaneous install() -> True/False; verify() -> True
epoch before/install(stale name-only fence)/epoch after -> 3 / True / 4; fence absent
leftover secbench-* containers -> '' (empty; --rm auto-cleanup)
```

Unreadable fence now bumps the epoch but fails closed (leaves the fence); epoch writes are atomic;
the dispatcher PID kill is removed (the epoch guard + `docker rm -f` is the fencing mechanism);
`docker run --rm` auto-cleans aborted workers. No remaining bugs.

## Round 14 (HEAD `692f471`) — tri-state epoch + fence-name validation + nonzero reconcile, ALL PASS

```
install()/verify()/live_gate_open() -> True / True / True; fail_closed_ready() -> True
cleanup()/verify()/ensure_networks()/install()/verify() -> True/False/True/True/True
D1 two simultaneous install() -> False/True; verify() -> True
epoch before/install(stale fence)/epoch after -> 4 / True / 5; fence absent
leftover secbench-* containers -> '' (empty)
```

Unreadable epoch is UNKNOWN (not 0), so no false revocation; an invalid fence name fails closed;
a nonzero client exit reconciles (bump epoch + rm -f); `_iptables_absent` requires a bare `COMMIT`
after `*filter`. No remaining bugs.

## Round 15 (HEAD `91fc8c9`) — last-issued high-water mark + bounded re-admission, PASS

```
migration -> install()/verify()/live_gate_open() -> True/True/True
epoch=1 / last-issued=0; store (epoch, initialized, last-issued) all present; fence absent
data-plane: scoped->:2375 DROP; scoped->1.1.1.1:443 DROP; scoped->:18081 (decoy) REACHABLE; ext->1.1.1.1 DROP
cleanup()/verify()/ensure_networks()/install()/verify()/live_gate_open() -> True/False/True/True/True/True
D1 two simultaneous install() -> False/True; verify() -> True
well-formed stale fence -> install() True; epoch +2; fence absent
leftover secbench-* containers -> '' (empty)
```

The gate now requires `epoch > last-issued` (no outstanding dispatch), not a missing fence. A
malformed/stale fence is rejected fail-closed. The epoch advances +2 across a reconcile+install
(+1 revocation, +1 confirmed completion) — intended. No remaining bugs.

## Round 16 (HEAD `93f86fd`) — final: fresh tokens + completion record + name binding, ALL PASS

```
migration -> install()/verify()/live_gate_open() -> True/True/True
four store files (epoch/initialized/last-issued/last-completed) all present; fence absent
epoch=1; last-issued=('secbench-...', 1); last-completed=1
data-plane: scoped->:2375 DROP; scoped->1.1.1.1:443 DROP; scoped->:18081 (decoy) REACHABLE; ext->1.1.1.1 DROP
cleanup()/verify()/ensure_networks()/install()/verify()/live_gate_open() -> True/False/True/True/True/True
D1 two simultaneous install() -> True/False; verify() -> True
leftover secbench-* containers -> '' (empty)
```

The four-file epoch store (epoch, initialized, name+token+tag last-issued, last-completed) with
fresh-per-dispatch tokens, revoke-then-confirm-gone, and name binding is live-functional. The
focused critic review v39 PASSed. No remaining bugs.

## Non-blocking observation (pre-existing)

`cleanup()` deletes only the two managed `INPUT … DROP` hooks and the managed chain/jump. A
NON-managed `INPUT` rule (e.g. B2's injected `-A INPUT -s 172.28.0.0/24 -j ACCEPT`) is NOT removed
by `cleanup()` and survives a cleanup→reinstall cycle — harmlessly shadowed BELOW the re-installed
DROPs (so `verify()` still True). The B2 artifact was removed manually at the end to leave a
pristine state.
