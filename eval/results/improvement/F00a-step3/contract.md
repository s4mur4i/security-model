# F00a (step 3) — minimal auditable policy manager + unconditional live gate

Task ID: `F00a-step3`. Revision: v10. Owner: lead/integrator. Date: 2026-12-06.
Git baseline: `ba8ac58`. Parent: `F00a/acceptance-tests.md`.

> **v10 amendments (critic v9 fixes).** GPT-6.2 Astra's v9 review returned FAIL with the remaining
> defects, all now fixed (HEAD `ca1d7ef`): (1) `_Lock` is now an OS-held byte-range (`msvcrt.locking`)
> / advisory (`fcntl.flock`) lock on a STABLE lock file — the OS releases it on process death, so
> there is no stale-lease directory to reclaim and no movable-object generation race (the critic's
> D1 objection); the pid-liveness probe and `mkdir`+`rename` lock are removed entirely. (2)
> `_network_profile()` classifies each network as managed/absent/foreign/unknown; `cleanup()` only
> removes MANAGED networks (a foreign network sharing the name is left alone), and `fail_closed_ready()`
> checks `len(IPAM.Config)==1` with the single entry's subnet (no extra/empty configs). (3)
> `_absent_match()` requires the EXACT network name (no prefix-of-a-longer-name match), case-
> insensitive, for absence detection.

> **v9 amendments (critic v8 fixes).** GPT-6.2 Astra's v8 review returned FAIL with remaining
> defects, all now fixed (HEAD `3b7edf3`): (1) `_Lock._try_reclaim` is generation-safe — after the
> atomic rename it RE-VERIFIES the quarantined directory is stale before deleting it, and restores
> a live owner's fresh lock if one was moved (the rename is now conditional on the generation
> inspected); `__exit__` verifies ownership (owner pid == our pid) before deleting. (2) `_stale`
> treats unreadable/unparseable owner metadata as UNKNOWN (do NOT reclaim), not as a missing owner.
> (3) `fail_closed_ready()` is strict: exactly ONE IPv4 subnet (no IPv6/extra configs) and
> `EnableIPv6` explicitly false. (4) `ensure_networks()` runs under the same host-side lock (cannot
> recreate a network mid-cleanup). (5) `_network_state()` requires the network NAME in the error
> before declaring it absent. (6) The concurrent-writer limitation (quiescent-start) is documented
> explicitly in `F00a/acceptance-tests.md`.

> **v8 amendments (critic v7 fixes).** GPT-6.2 Astra's v7 review returned FAIL with remaining
> defects, all now fixed (HEAD `7172f82`): (1) `_Lock` stale-reclamation and release now use an
> atomic `os.rename` to a quarantine path, so two reclaimers cannot both delete the same generation
> or delete a newly acquired lockdir; `__exit__` releases only the lockdir it still owns. (2)
> `_pid_alive` is tri-state (alive/dead/unknown) — a denied liveness probe is NOT treated as death;
> `OpenProcess` is declared with `use_last_error`/`restype`/`argtypes` so `ERROR_INVALID_PARAMETER`
> (87) reliably means "dead". (3) `install()` runs `fail_closed_ready()` INSIDE the lock so a
> concurrent cleanup cannot invalidate it before the firewall transaction. (4) `_install_atomic`
> re-snapshots and aborts if the table changed during install (a concurrent writer is not
> clobbered). (5) `cleanup()` removes networks FIRST (keeps the firewall if a network cannot be
> removed), uses a tri-state network probe (a nonzero inspect is not assumed "absent"), and returns
> False when Docker is unavailable.

> **v7 amendments (critic v6 fixes).** GPT-6.2 Astra's v6 review returned FAIL with concrete
> defects, all now fixed (HEAD `58f6964`): (1) `_Lock` no longer probes liveness with
> `os.kill(pid, 0)` — that TERMINATES the target on Windows (verified: a child process died with
> exit `0xC0000142`) — replaced by a Windows `OpenProcess` probe; a LIVE owner is never reclaimed
> and a young missing-owner lockdir is never treated as stale (closes the mkdir→write TOCTOU).
> (2) `_vm`/`_vm_restore` catch `TimeoutExpired`/`OSError` and return a nonzero `CompletedProcess`
> instead of raising; `_install_atomic` surfaces restore stderr. (3) the snapshot pre-check matches
> EXACT chain declarations (`_has_decl`), not substrings. (4) `cleanup()` proves its own residue is
> gone (`_iptables_absent`: chain undeclared, jump and DROPs absent; each network verified absent)
> instead of only "policy no longer effective". Acceptance rows C1/E1/E2 are explicitly NARROWED to
> the atomic single-table design in `F00a/acceptance-tests.md` (quiescent-start; a rejected
> `iptables-restore` changes nothing; no staging chain exists to dangle).

> **v6 amendments (live-reproduction bug fixes + evidence).** The specialist agent reproduced
> the acceptance rows on the real Docker daemon and found three Windows/live bugs, now fixed and
> re-verified live (HEAD `92099b8`):
> 1. `detect_host_gateway()` queried `getent hosts`, which on this Docker Desktop returns ONLY the
>    IPv6 link-local (`fdc4:…::254`), so the IPv4 host-gateway was never detected. Fixed to query
>    `getent ahostsv4` (IPv4-only), still iterating defensively for the first IPv4.
> 2. `_vm_restore()` wrote `iptables-restore` stdin in text mode; on a Windows host `text=True`
>    translated `\n`→`\r\n`, making `iptables-restore` reject the table (`table name 'filter\n'
>    invalid`). Fixed to binary stdin (`input=table.encode("utf-8")`, no `text=True`).
> 3. `_canonical_rule()` did not normalize `--ctstate` token order; nf_tables serializes
>    `ESTABLISHED,RELATED` as `RELATED,ESTABLISHED`, so post-restore verify false-negatived.
>    Fixed to compare `--ctstate` tokens as a sorted set (and still strips the implicit `-m tcp`).
> The reproduction (`reproduction-live.md`) now shows ALL acceptance rows passing on the default
> path with no overrides and no monkeypatching.

## Change (allowed files: `eval/benchmark/fail_closed.py` (new), `eval/benchmark/run_benchmark.py`,
`agent/runner.py`, `tests/test_improvements.py`)

1. **`eval/benchmark/fail_closed.py`** — a minimal, auditable policy manager. The install path is
   an ATOMIC single-table replacement, not a staged-chain swap:
   - `build_rules` / `resolve_endpoints` / `detect_host_gateway` (IPv4-only, injection-safe);
   - `_install_atomic` captures `iptables-save -t filter`, pre-checks the snapshot contains the
     `DOCKER-USER`/`INPUT`/`FORWARD` chain declarations, `_rewrite_table` emits ALL chain
     declarations first (so the managed chain exists before the jump that references it), strips
     the old managed chain/hooks, inserts the new policy (managed jump FIRST in `DOCKER-USER`,
     subnet DROPs FIRST in `INPUT`), then loads via `iptables-restore` (atomic); on a rejected
     restore the previous table is unchanged.
   - `verify()` parses `iptables-save` and checks EFFECTIVE precedence: managed hooks are FIRST
     in `DOCKER-USER` and `INPUT`, the `FORWARD` chain hands off to `DOCKER-USER` first, and the
     managed chain rules are present in the declared order (canonically compared; a shadowed or
     out-of-order rule ⇒ False).
   - `install()`/`replace()` are serialized by an OS-held byte-range/advisory lock on a stable
     lock file (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX); the OS releases it on process
     death, so there is no stale-lease directory to reclaim. They require `fail_closed_ready()`
     (both tool networks present and matching the bridge/no-IPv6/icc-off profile) and the effective
     policy verifies afterward. A timeout on the restore dispatch is FENCED (`docker wait` then
     `docker rm -f`), so a late commit cannot outlive the call.
   - `cleanup()` removes only MANAGED networks first, then hooks + chain; `live_gate_open() =
     fail_closed_ready() and verify()` — no env flag or fallback bypasses it.
2. **`run_benchmark.py`** — the lab runner calls `_verify_fail_closed()` (= `live_gate_open()`) at
   the top of the live block BEFORE any `docker info`/model/OOB/lab side effect; on failure it
   errors out ("containment not verified"). The `AGENT_FAIL_CLOSED` branch and the legacy `bridge`
   fallback are REMOVED.
3. **`agent/runner.py`** — scoped-tool DNS blackhole (`--dns 192.0.2.1`) always applies on scoped
   networks (no `AGENT_FAIL_CLOSED` gate); external-tool proxy env injection stays fail-closed
   (no proxy is deployed yet).

## Acceptance (see `F00a/acceptance-tests.md`)

Unit tests cover A/B (install/verify incl. shadowed rule B2, jump-not-first B3, missing B4), build
ordering, parsing, endpoint validation, and the three platform regressions. The specialist agent's
live reproduction (`reproduction-live.md`) covers H1–H3 and the decisive failure paths B2, C2, G2,
E1 on the real daemon — all passing on the default path.

## Reviewer route

GPT-6.2 Astra (`openai/gpt-6.2-astra`, OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
