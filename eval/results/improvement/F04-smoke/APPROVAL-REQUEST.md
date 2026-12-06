# F04 readiness / reset smoke test - approval request (small, bounded)

Status: **REQUESTED - not executed.** This is a request for ONE bounded live action. It is not an
authorization for any other roadmap item (F05 baseline, model runs, scanning, exploitation,
training, cloud, promotion all remain separately gated).

## What would run

| Item | Value |
|---|---|
| Targets | `owasp:juice-shop`, `control:nginx-benign` (2 targets, already in the catalog, no exploit content) |
| Images | digests pinned IN the driver (`APPROVED_DIGESTS`, same as [`digests.proposed.json`](digests.proposed.json)); preflight refuses unless each is present locally; LabSession starts digest-pinned images with `--pull never` |
| Cycles | 3 start -> ready -> read -> teardown cycles per target (at most 6 container starts) |
| Traffic | host -> `127.0.0.1:<published port>` HTTP GET only: readiness polling + strict readiness URL and Juice Shop `GET /api/Challenges`; the driver installs a process-wide urllib opener with NO proxy (env or registry) and NO redirect following, so every request goes directly to loopback |
| Model / agent / scanners | **none** (no LLM, no `run_tool`, no `run_exploit`, no nmap/nuclei/etc.) |
| Docker daemon | the driver refuses unless `DOCKER_HOST` is exactly `tcp://127.0.0.1:2375` and `DOCKER_CONTEXT` is unset (no remote daemon) |
| Network | apps on the existing `secbench-net` (never created by this run; no `AGENT_BENCH_NETWORK` override); lab start refused unless `fail_closed.live_gate_open()` is True |
| Duration | estimate 10-15 min wall clock (not an enforced deadline) |
| Driver | [`f04_smoke.py`](f04_smoke.py): `--plan` (default) prints the plan; `--execute` refuses unless `F04_SMOKE_APPROVED` equals the approval id recorded below, consumes it atomically, and the F00a gate is open |

Command (only after approval):

```powershell
$env:DOCKER_HOST="tcp://127.0.0.1:2375"; $env:F04_SMOKE_APPROVED="<the approval id recorded below>"
.\.venv\Scripts\python.exe eval/results/improvement/F04-smoke/f04_smoke.py --execute
```

## Acceptance (every check enforced; the first failure stops the run)

1. Each target becomes ready within its `startup_timeout` and its readiness URL returns HTTP 200
   without redirect, on all 3 cycles.
2. No `secbench-*` container exists before each start or after each teardown (a `docker ps`
   failure counts as failure); LabSession creates and removes the container by the immutable ID
   recorded from its own `docker run -d`, and the driver verifies that ID is gone. If an interrupt
   lands between container creation and ID capture, the report lists it as an UNRESOLVED cleanup
   (not a verified rollback). Both targets must be `docker_image` targets on the existing
   `secbench-net` (LabSession now refuses instead of falling back to the default bridge).
3. Juice Shop: oracle read `read_ok=True`, `solved_ids_complete=True`, `solved_ids == []` and
   `solved == 0` on each fresh instance; non-empty unique inventory consistent with `total`; the
   inventory of cycles 2 and 3 equals cycle 1.
4. Juice Shop: the PROVISIONAL `oracle_outcomes` declaration is non-empty, validates, and every
   declared key exists in the live inventory - the prerequisite for using the B03 solved-ID channel
   in any measured run. Not established by this smoke: key-to-class semantics (needs a human check
   against the challenge categories) and positive reporting of a newly solved challenge.
5. The run writes only `F04-smoke/run-<utc>/results.json` and the consumed-approval marker
   `F04-smoke/approvals-used/<id>`.

Stop conditions (driver-enforced): F00a gate refusal, any readiness or acceptance failure, any
leftover container, any exception or interrupt -> stop, remove ONLY the containers this run
created (by immutable ID, verified), write a partial report, exit non-zero. Unexpected outbound
traffic is **not** monitored (see residual risk).

## Residual risk - operator must explicitly accept or reject

- [ ] **Unmonitored app egress.** Lab app containers attach to `secbench-net`, which is not one of
  the two fail-closed tool networks (`secbench-scoped`, `secbench-ext`); the app images are not
  egress-filtered by `SECBENCH_FILTER`, and the driver has no outbound-connection monitor. No
  outbound traffic is expected from these two images. Alternative: put the apps on a filtered
  network first (a separate, reviewable code change).
- The approval id is single use: it is consumed atomically (O_EXCL marker) before live work and
  the marker is intentionally kept.
- A pre-existing `secbench-*` container causes a refusal and is left untouched.

## Preconditions already in place (offline)

- F00a fail-closed networks + `SECBENCH_FILTER` verified live earlier (critic v39 PASS).
- `LabSession.__enter__` refuses **before** `docker compose up` / `docker run` when the gate is
  closed (previously the docker_image path started the container before the gate check and the
  compose path had no per-lab gate). Regression: `test_labsession_gate_precedes_any_lab_start`.
- Offline driver tests: `tests/test_f04_smoke_driver.py`.

## Explicitly NOT requested

Agent/model trials, any scanner or exploit tool, WebGoat/VAmPI/DVWA, Vulhub compose labs, the new
development cohort, internet egress, training, cloud, or promotion.

## Rollback

Containers are `--rm` and removed per cycle (verified by ID). Deleting `run-<utc>/` reverts the
results; the approval marker is intentionally retained so the id cannot be reused.

## Approval needed

- [ ] Operator approves this exact scope (targets, digests, cycles, traffic), accepts or rejects the
      residual egress risk above (the driver refuses unless the line below reads exactly
      `Residual egress: ACCEPTED`), and replaces the approval-id placeholder.

Residual egress: <ACCEPTED or REJECTED - pending-operator>
Approval id: <pending-operator>
