# C — Containment / environment / tools (F00a) at HEAD

Owner: containment (Track C). Date 2026-12-06. Head adjudicated: `fb6f0d546e5937c65bfcefb9bbaf6c0a30f45588` (`git rev-parse HEAD`, VERIFIED BY THIS RUN). I read the **committed HEAD blob** via `git show HEAD:eval/benchmark/fail_closed.py`; the worktree changed during the run (§0). Static inspection only; no live Docker.

Evidence labels used exactly: `VERIFIED BY THIS RUN`, `REPORTED IN ARTIFACT`, `HYPOTHESIS`, `NOT RUN`, `BLOCKED`.

## 0. Evidence-integrity warning

The charter records a clean tracked worktree at HEAD. During this run `git status --porcelain` reports `M eval/benchmark/fail_closed.py` and `M tests/test_improvements.py` (mtime 17:59:16), and `review-gpt6.2astra-v13.md` appeared at 17:58:10 (`VERIFIED BY THIS RUN`). The uncommitted edits narrow exactly three findings (container-gone matching, non-string `Subnet`, `*filter` header). They are unreviewed and **not** HEAD; no verdict below credits them. The v13 artifact that appeared mid-run returns FAIL (`REPORTED IN ARTIFACT`); my independent analysis agrees on the fence.

## 1. Verdict table — every v12 finding at HEAD

| # | v12 finding | HEAD verdict | Exact evidence at HEAD |
|---|---|---|---|
| 1 | Write-ahead intent fails silently; dispatch proceeds | **RESOLVED** (initial record) | `fail_closed.py:162-163` returns rc 127 before `Popen`; probe: Popen not called. |
| 2 | Unreadable/empty fence treated as clearable | **REMAINING** | `:51-62` returns `("",0)`; `:117-121` clears. Probe: zero-byte fence → True, file deleted. |
| 3 | Inspection error treated as absence | **REMAINING** | `:92-94` matches any `no such`/`not found`; probe: `context "x" not found` → `gone`. `:187-191` clears after one inspect, ignoring `_container_cleanup` False. |
| 4 | Genuine “not found” not terminal; pending dispatch may start | **REMAINING** | `:127-130` returns on the first `gone`; probe: states `gone,present` → True in 0.001 s. Timeout path `:179-191` has no poll. |
| 5 | Gate admission not serialized | **RESOLVED** for the check; **NEW** for durability | `:700-709` holds `_Lock` and fails on contention; lock released before use; `run_benchmark.py:287` lab start precedes `:311` gate. |
| 6 | Network `create`/`rm` outside the fence | **REMAINING** | `:577-581`, `:671`; `run_benchmark.py:142-151` creates a network with no lock/fence. |
| 7 | Partial snapshot cannot prove absence | **REMAINING** (narrowed) | `:622-623` requires only substring `COMMIT`; probe: `*filter\nCOMMIT\n` → True. |
| 8 | Null-IPAM classification | **RESOLVED** (reported); **NEW** minor | `:528-532` handles null `IPAM`/`Config`/entry/`Subnet`; probe: non-string `Subnet` 123 → `foreign` at `:536`. |
| N1–N2 | Fence write not atomic; PID recorded after `Popen` | **NEW** | `:44`, `:165-175`; probe: PID-write failure → fence `… 0`. |
| N3–N5 | Bare-PID kill; unbounded network inspect; test encodes early clear | **NEW** | `:73-80`; `:505`,`:640`; `tests/test_improvements.py:1733-1764`. |

## 2. Findings (charter schema)

### C-01 / containment — Empty/truncated fence is clearable (v12 #2) — REMAINING
- **Current behavior + exact evidence**: `_fence_read()` maps `OSError` and empty files to `("",0)` (`:51-62`); `_reconcile_fence()` then clears (`:117-121`). `_fence_write` opens `"w"` (`:44`), so a crash between truncate and write leaves an empty/partial record. `VERIFIED BY THIS RUN`: zero-byte fence → `_reconcile_fence()` True, file deleted.
- **Hypothesis + causal mechanism**: emptiness is treated as “no mutation”, although the in-place truncation in the PID-update write can create exactly that state after dispatch; the next writer is admitted.
- **Supporting sources + counterevidence**: v12 and v13 (“unreadable record”) (`REPORTED IN ARTIFACT`). Counterevidence: initial write failure aborts (`:162-163`) and failed removal returns False (`:65-70`); neither helps a truncated record.
- **Proposed change / simpler alternative**: temp+fsync+`os.replace`; magic/version/sequence; empty/partial/unparseable ⇒ **closed** until explicit reconciliation. Simpler than PID recovery and stricter.
- **Expected benefit (HYPOTHESIS) + dependencies/risks/effort**: closes a whole crash window; local change; no new services.
- **Minimal experiment**: baseline HEAD; atomic write+empty→closed; ablation atomic-only; control: valid terminal record still clears.
- **Pass/fail**: zero-byte/unreadable/partial → False and gate False; valid terminal → True.
- **Confidence; unresolved; evidence that would change it**: high (probe); would change if `_fence_write` were atomic and empty rejected.

### C-02 / containment — Write-ahead for the name, not for the kill record (v12 #1 residual) — NEW
- **Current behavior + exact evidence**: `Popen` at `:165-169`; PID written at `:174-175`, return ignored. `VERIFIED BY THIS RUN`: forcing the second write False leaves `fence_contents = "secbench-… 0"`. A crash between Popen and that write leaves no PID; between truncate and write, no name.
- **Hypothesis + causal mechanism**: recovery’s kill depends on a record written after the side effect may already be requested; owner death in that span leaves a live CLI/daemon request with no identity, and the fallback is a point-in-time lookup (C-04).
- **Supporting sources + counterevidence**: v13 (“Popen starts the CLI before its PID is recorded”) (`REPORTED IN ARTIFACT`); round 10 only exercises a synthetic stale name/PID.
- **Proposed change / simpler alternative**: do not kill by PID; a fence at startup stays closed until an operator `--reconcile` with a documented no-in-flight precondition. If PID recovery is kept, record PID **and** start time/command line, and make the write durable or abort.
- **Expected benefit (HYPOTHESIS)**: removes the unrecorded-dispatcher window and unrelated kills; cost is an operator step after a crash.
- **Minimal experiment**: four failpoints (before write; write→Popen; Popen→PID; after PID), each + owner death + `install()`.
- **Pass/fail**: any unaccounted dispatch admits a writer → fail.
- **Confidence; unresolved**: high on code; daemon lifetime is `HYPOTHESIS`. Related host-control defect: `_network_profile`/`_network_state` (`:505`, `:640`) have no timeout while holding `_Lock`, so a wedged daemon hangs the gate instead of closing it.

### C-03 / containment — Container state inferred from substrings; cleanup result ignored (v12 #3) — REMAINING
- **Current behavior + exact evidence**: any stderr containing `no such`/`not found` → `gone` (`:92-94`). `VERIFIED BY THIS RUN`: `context "x" not found` → `gone`; daemon-down → `unknown`; `No such object: secbench-x` → `gone`. `_container_cleanup` at `:187` is called for effect only; the clear at `:188-191` depends on a fresh `_container_gone`.
- **Hypothesis + causal mechanism**: a context/daemon misconfiguration is mistaken for proof the worker does not exist, so reconciliation clears a fence it cannot justify.
- **Supporting sources + counterevidence**: v12/v13 flag the string match (`REPORTED IN ARTIFACT`); the tri-state shape is correct and genuine not-found messages are recognised.
- **Proposed change / simpler alternative**: require an identity-bearing message (`No such container: <exact name>` / `No such object: <exact name>`) with exit code, preferably `docker container inspect --format '{{.Id}}'`; other nonzero → `unknown`, never clear.
- **Expected benefit (HYPOTHESIS)**: removes false-gone; risk is Docker message drift, mitigated by strict positives + fail-closed default.
- **Minimal experiment**: context error, TLS error, daemon-down, exact not-found → unknown/unknown/unknown/gone.
- **Pass/fail**: any non-container error as `gone` fails.
- **Confidence; unresolved**: high (probe); message drift open.

### C-04 / containment — “Gone now” accepted as “cannot execute later” (v12 #4) — REMAINING
- **Current behavior + exact evidence**: `_reconcile_fence()` clears on the first `gone` (`:127-130`); the 5 s poll runs only for `unknown`/`present`. `VERIFIED BY THIS RUN`: `gone,present` → True after one state in 0.001 s. Timeout path `:179-191`: kill, one `_container_cleanup`, clear if one inspect says gone.
- **Hypothesis + causal mechanism**: a request accepted before the CLI is killed can materialise the `--name` container after the inspect. For `iptables-restore` the table travels on the CLI’s stdin, but the cleanup worker’s mutation is in **argv** (`:682-688`, `nsenter … sh -c 'iptables -D …'`), so it needs no further input and can remove the new policy later.
- **Supporting sources + counterevidence**: v12 point 3; v13 “single most important residual” (`REPORTED IN ARTIFACT`). Counterevidence: the worker persists after exit (no `--rm`), so once created it is observable; the failure is the not-yet-created case.
- **Proposed change / simpler alternative**: never clear on one absence; require a dispatch barrier (synchronous `docker wait`/`docker events` + closed request channel) or quarantine until an operator confirms quiescence. A longer poll alone does not prove completion.
- **Expected benefit (HYPOTHESIS)**: closes the only path by which a worker mutates policy after a new owner installs.
- **Minimal experiment**: sequence injection (`gone,present,gone`); PATH `docker` shim delaying create past the window; kill owner mid-dispatch.
- **Pass/fail**: admission before observed terminality fails; recovery only after the delayed worker is removed passes.
- **Confidence; unresolved**: high on the early return; daemon request lifetime `HYPOTHESIS`.

### C-05 / containment — Admission is serialized, not durable; per-lab gate is after the lab and skippable (v12 #5) — REMAINING / NEW
- **Current behavior + exact evidence**: `live_gate_open()` holds `_Lock` across fence+readiness+verify (`:700-709`) and returns False on contention — v12’s intra-check race is fixed. The lock is released on return. `run_benchmark.py:498` gates live entry before `docker info` `:503`, OOB `:510-517`, model load `:527-535`; but `LabSession.__enter__` calls `_ensure_docker_network` `:275` and `docker run` `:287` **before** the `:311` re-check, which is inside `if use_net:` (`:308`). `VERIFIED BY THIS RUN` with a recording fake: docker_image order = `docker network inspect`, `docker run -d`, then `GATE`; `use_net` False → gate skipped, error `""`; compose runs `docker compose up -d` with no gate call; external returns at `:252` with no gate call.
- **Hypothesis + causal mechanism**: the only unconditional gate is a point-in-time startup check; a later policy change (another `cleanup`, Docker restart, lost ruleset) is not re-checked per trial/tool; `agent/runner.py:290-308` has no gate. The nested gate is conditional and misordered.
- **Supporting sources + counterevidence**: contract v10 claims the `LabSession` re-check is “before any lab side effect” (`REPORTED IN ARTIFACT`), contradicted by the trace. Counterevidence: the top-level gate covers a normal single-process CLI run.
- **Proposed change / simpler alternative**: gate the first line of `LabSession.__enter__` for every kind and re-check (or hold a run-scoped lease) before each tool launch; alternatively document quiescent start and forbid concurrent mutation, but then do not claim a per-lab gate.
- **Expected benefit (HYPOTHESIS)**: restores G1 for mid-run loss; cost is one check per tool/trial.
- **Minimal experiment**: force `_verify_fail_closed` False; record subprocess calls for docker_image/compose/external.
- **Pass/fail**: any lab/network call before the gate, or compose/external without a gate call, fails.
- **Confidence; unresolved**: high (trace); per-tool scope is a decision (§6).

### C-06 / containment — Network mutations remain outside the fence (v12 #6) — REMAINING
- **Current behavior + exact evidence**: `ensure_networks()` creates at `:577-581`; `cleanup()` removes at `:671`; both under `_Lock`, neither `mutate=True`. `run_benchmark.py:142-151` creates `secbench-net` with no lock/fence and accepts any successful inspect. Final state is inferred from a later profile/readiness probe, which proves completion only while the caller lives.
- **Hypothesis + causal mechanism**: an accepted create/rm can outlive the owner; a later owner sees the pre-completion state and proceeds, and the late operation changes the network under it. Lower severity than iptables (late `rm` removes egress, late `create` uses the managed profile) but unrecorded.
- **Supporting sources + counterevidence**: v12 “additional uncovered mutation path” (`REPORTED IN ARTIFACT`); round 10’s container check does not cover networks.
- **Proposed change / simpler alternative**: route network create/rm through the fence, or declare network lifecycle out of scope and keep the gate closed while a network mutation may be outstanding.
- **Expected benefit (HYPOTHESIS)**: closes the last unrecorded Docker mutation class; small effort.
- **Minimal experiment**: PATH shim delays `network create`/`rm`; kill owner; next `install()`/gate.
- **Pass/fail**: gate opens while a delayed network mutation is pending → fail.
- **Confidence; unresolved**: high on code; daemon duration `HYPOTHESIS`.

### C-07 / containment — Partial-snapshot proof is a substring (v12 #7) — REMAINING (narrowed)
- **Current behavior + exact evidence**: `_iptables_absent()` rejects empty output but requires only `"COMMIT" in txt` (`:622-623`). `VERIFIED BY THIS RUN`: `*filter\nCOMMIT\n` (no chain declarations/rules) → True. The install path already rejects a snapshot missing `DOCKER-USER`/`INPUT`/`FORWARD` (`:469-472`); the absence path does not.
- **Hypothesis + causal mechanism**: a truncated/synthetic dump containing COMMIT (or a comment/rule token) passes as complete; `_parse_chains` then sees no managed residue.
- **Supporting sources + counterevidence**: v12 broader claim (`REPORTED IN ARTIFACT`); the uncommitted edit adds `*filter` but still not the built-ins.
- **Proposed change / simpler alternative**: require a parsed `*filter` section declaring the built-ins and terminating with a filter COMMIT; reject an empty chain set.
- **Expected benefit (HYPOTHESIS)**: cleanup cannot report success on a mangled dump; risk is formatting drift, so parse, not substring.
- **Minimal experiment**: `*filter\nCOMMIT\n`, comment-only COMMIT, truncated-before-COMMIT, complete clean table.
- **Pass/fail**: first three False; complete clean table True.
- **Confidence; unresolved**: high (probe).

## 3. Is the fence write-ahead and completion-proving? No.

- **Truncate→write crash**: `_fence_write` opens `"w"` (`:44`), destroying the old record before the new exists; on the PID write this leaves an empty fence while the dispatcher is alive, and `:120-121` clears it.
- **PID write after `Popen`**: return ignored (`:174-175`); probe shows fence `name 0`, so the dispatcher cannot be killed and the fallback is one inspect.
- **PID reuse**: no identity check (`:73-80`).
- **Dispatcher killed before the request is accepted**: the code cannot distinguish “never sent” from “accepted but not materialised”; it clears on absence anyway.
- **Daemon-side request outliving the CLI**: not addressed; `docker rm -f` + `inspect` prove absence at one instant, and the cleanup worker’s mutation is in argv (`:682-688`), so late materialisation executes without the CLI.
- **Network create/rm**: not fenced (`:577-581`, `:671`; `run_benchmark.py:142-151`).
- **`_container_state` strings**: `context "x" not found` → `gone` (probe).
- **Gate lock ordering**: consistent and non-blocking; contention closes the gate. The defect is duration: the lock is released at `:707` before any lab/model/tool side effect.

Conclusion: write-ahead for the container **name** only; completion proof is a point-in-time lookup plus an unverified kill.

## 4. Does the `--live` gate fire before every lab/model/OOB side effect? At HEAD, no.

Top-level yes: `run_benchmark.py:498` precedes `docker info` `:503`, `Retriever` `:510`, the OOB listener `:510-517`, and `load_backend` `:527-535`; only the manifest write `:473-484` precedes it (filesystem-only).

Per-lab no (`VERIFIED BY THIS RUN`): docker_image starts `docker network inspect` (`:275`/`:147`), `docker run -d` (`:287`), DVWA bootstrap (`:298`) and VAMPI oracle (`:303`) before `GATE` `:311`; compose `docker compose up -d` (`:262`) and external (`:252`) have no gate; `use_net` False skips the gate and proceeds with error `""`. Mid-run policy loss is not caught, and `agent/runner.py:290-308` has no gate. `TOCTOU`: the gate releases `_Lock` before the lab starts, so a concurrent `cleanup()` can intervene.

## 5. Can F00a be called PASS? No.

Findings 2, 3, 4, 6, 7 remain; 1 and 5 are partial; new host-control defects exist. Round 10 reports normal cycles and a synthetic stale name/PID only; it never exercises owner death with a pending dispatch, an empty fence, PID reuse, a network mutation, or the lab-gate order (`REPORTED IN ARTIFACT`). The 125 passing tests (`VERIFIED BY THIS RUN`: `.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider` → `125 passed in 9.31s`) stub `_container_state`/`_kill_process`/`_container_cleanup`, and `tests/test_improvements.py:1733-1764` asserts the early clear, so they cannot detect findings 3–4.

**Minimal v13 acceptance rows** (additive; none replaces A1–A3, B1–B4, C1–C3, D1, E1–E2, F1, G1–G4, H1–H3):

| Row | Fault injection | Expected |
|---|---|---|
| V13-1 | Zero-byte, unreadable, partial fence; failpoint truncate→write | Reconcile False; fence remains; gate False. HEAD: True/deleted. |
| V13-2 | Four failpoints around `Popen`/PID write, then owner death | No admission unless terminality proven; unrecorded dispatcher keeps gate closed. HEAD: `name 0` admitted. |
| V13-3 | Inspect stderr `context "x" not found`, `no such file or directory`; control exact `No such container: <name>` | unknown/unknown/gone only for exact. HEAD: first is `gone`. |
| V13-4 | `_container_state` sequence `gone,present`; PATH shim delays create past the poll; owner killed mid-dispatch | No clear on first `gone`; install/gate closed until delayed worker observed and removed. HEAD: True in 0.001 s. |
| V13-5 | Timeout path with `_container_cleanup` False but `_container_gone` True | Fence remains. HEAD: cleared. |
| V13-6 | PATH shim delays `network create`/`rm`; owner death; next `install()`/gate | Closed until network finality proven; ops fenced or explicitly out of scope. HEAD: no record. |
| V13-7 | Force `_verify_fail_closed` False for docker_image/compose/external; record subprocess calls | Zero lab/network calls; no compose/HTTP readiness; gate first for every kind. HEAD: run before gate; compose/external ungated; `use_net` False skips. |
| V13-8 | `_vm` returns `*filter\nCOMMIT\n`, comment-only COMMIT, truncated dump | `_iptables_absent()` False for all; True only for a complete parsed table. HEAD: True for the first. |
| V13-9 | Sentinel PID in fence; blocking network inspect | Sentinel survives; gate False within a bound. HEAD: kill/hang. |

## 6. Benchmark necessity vs scope expansion

**Necessary (keep):** unconditional live gate; effective-policy `verify`; atomic restore; strict network profile; cleanup residue proof; the OS lock; and a fence that **blocks** on any uncertainty.

**Not required by A–H (production-platform):** owner-death auto-recovery by PID kill, process-tree termination, 5 s polling, foreign-network classification, network-mutation transactionality. The frozen rows ask for install/verify/cleanup/gate under a documented quiescent start, not a control plane for arbitrary concurrent writers.

**Simpler, stricter alternative (no weakening):** make the fence a quarantine token. Any fence at startup ⇒ `install`/`cleanup`/`ensure_networks`/`live_gate_open` return False; an explicit operator `--reconcile` (precondition: no in-flight Docker mutation, no `secbench-*` worker) removes it. This deletes PID tracking, polling and identity checks, is stricter than HEAD, and closes C-01/C-02/C-04.

**Scope flags:** v6–v12 added recovery, supervision and network transactional work the frozen rows never demanded; `run_benchmark.py:161,167` (`_ensure_fail_closed_networks`, `_apply_fail_closed_rules`) are dead code, so live runs depend on an undocumented operator install; `_ensure_docker_network` (`:142-151`) duplicates network lifecycle; per-tool re-checks may exceed quiescent start — decide explicitly.

## 7. What I could not verify

- `BLOCKED`: no live Docker/daemon run; no H1–H3/B2/C2/E1/G2 reproduction. All live claims above are `REPORTED IN ARTIFACT`.
- `NOT RUN`: actual PID-reuse kill, real `taskkill`, and daemon request lifetime after client death. The interleavings are static traces plus the probes listed; daemon scheduling is `HYPOTHESIS`.
- `NOT RUN`: cross-process `_Lock` exclusion beyond the unit test; round 7’s live result is `REPORTED IN ARTIFACT`.
- Not verified: provenance of the uncommitted edits; the v13 review’s independence; whether HEAD moved.

What would change the verdict: an atomic, durable fence whose empty/unreadable state is closed; a terminality proof (or quarantine) for the dispatcher/daemon request; identity-checked or no PID kill; a gate at the first line of every `LabSession` and before each tool launch; fenced network mutations; and an absence proof that parses a complete table. Until then F00a remains **FAIL-at-v12 / fix-unreviewed-at-HEAD**.

---

**INTEGRATOR-NOTE (18:07).** After this track froze, the epoch guard it saw as uncommitted was committed as `f843c91`; the tracked tree is clean. The v13 review still refers to `fb6f0d5`, so this track's `FAIL-at-v12/fix-unreviewed` label is superseded by **FAIL-at-v13 / epoch-guard-committed-unreviewed**. The code-level findings above remain the v14 test list; the integrated report adds the timeout/direct-clear epoch caveat.




