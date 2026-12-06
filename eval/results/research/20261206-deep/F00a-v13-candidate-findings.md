# F00a v13 candidate findings (static, lead)

> **Historical note (18:14).** This file is the v13 candidate list. HEAD later moved to `0e80e32`
> (v14 FAIL) and `cb62ecc` (timeout epoch revocation, atomic fence, durable epoch, bare COMMIT;
> unreviewed). See `FINAL-REPORT.md` §4 and `review-gpt6.2astra-v14.md` for the current state. Do
> not cite this file as the latest F00a verdict.

HEAD `fb6f0d5`. These are static interleavings, not live reproductions. They are supplied to the
critic as candidate defects, not conclusions.

## V13-1 — Empty/unparseable fence is treated as clearable

`fail_closed._reconcile_fence()`:

```python
name, pid = _fence_read()
if not name:
    return _fence_clear()
```

`_fence_write()` uses `open(FENCE_PATH, "w")` (truncate) then writes. A crash between truncate and
write leaves a zero-byte file; `_fence_read()` returns `("", 0)`; reconcile deletes it and returns
True. Reproduced locally with `FENCE_PATH` set to a temp zero-byte file: `_reconcile_fence()`
returned True and removed it. v12 finding "unreadable/empty record treated as clearable" appears
REMAINING. A fence write is also not atomic/durable (no temp+fsync+replace).

## V13-2 — Timeout path clears without completion proof

`_docker_run()` timeout path kills the dispatcher (`proc.pid`), calls `_container_cleanup(name)`
once, and clears the fence if `_container_gone(name)` is true at that instant. It does not poll or
prove that a daemon-side request accepted before the kill cannot create the worker later. The new
5-second poll lives only in `_reconcile_fence()`, which is skipped once the fence is cleared. v12
finding 3 ("genuine not-found is not terminal") appears REMAINING on the timeout path.

## V13-3 — Second fence write result ignored / PID identity

`_fence_write(name, proc.pid)` after `Popen` ignores its return. If it fails, the fence has pid 0;
owner death cannot kill the dispatcher and reconcile relies only on container-name polling.
`_kill_process(pid)` uses a bare PID from a persistent file with no process-identity/start-time
check; a stale fence plus PID reuse can kill an unrelated process tree.

## V13-4 — Network mutations outside the fence

`ensure_networks()` / `cleanup()` run `docker network create` / `docker network rm` without
`mutate=True`, so they do not write the persistent fence. v12 called this an uncovered mutation
path. The code's ordering/probes may bound it, but there is no completion record if the owner dies
with the request outstanding.

## V13-5 — Per-lab gate is conditional

`run_benchmark.py` `LabSession.__enter__` checks `_verify_fail_closed()` only inside `if use_net:`.
`use_net = _ensure_docker_network(BENCH_NETWORK)`. If network creation/inspection fails, no gate is
evaluated and the lab still launches. `runner_kind == "compose"` and `"external"` bypass the block
entirely. The top-level live gate runs before the loop, but the per-lab claim "gate before any lab
side effect" is not true on these paths.

## V13-6 — Lab target egress is not covered by the managed policy

The lab container joins `secbench-net` (a normal bridge created by `_ensure_docker_network`), not
one of the managed networks. The fail-closed policy manages `secbench-scoped` / `secbench-ext` tool
egress; it does not constrain target-originated egress from the lab. F00a's "target-originated
egress must obey lab topology" is not demonstrated.

## V13-7 — Existing test codifies one-instant "gone"

`test_fail_closed_persistent_fence` writes a fence, stubs `_container_state` to `"gone"`, and
asserts reconcile returns True and clears the fence. This tests a point-in-time name lookup, not
"no pending dispatch can still create the worker." A passing test is not proof of the v12
requirement.
