# F04 readiness / reset smoke test â€” approval request (small, bounded)

Status: **REQUESTED â€” not executed.** This is a request for ONE bounded live action. It is not an
authorization for any other roadmap item (F05 baseline, model runs, scanning, exploitation,
training, cloud, promotion all remain separately gated).

## What would run

| Item | Value |
|---|---|
| Targets | `owasp:juice-shop`, `control:nginx-benign` (2 targets, already in the catalog, no exploit content) |
| Images | digests pinned IN the driver (`APPROVED_DIGESTS`, same as [`digests.proposed.json`](digests.proposed.json)); preflight refuses unless each is present locally (no pull) |
| Cycles | 3 start â†’ ready â†’ read â†’ teardown cycles per target (6 container starts total) |
| Traffic | host â†’ `127.0.0.1:<published port>` HTTP GET only: readiness URL and Juice Shop `GET /api/Challenges` |
| Model / agent / scanners | **none** (no LLM, no `run_tool`, no `run_exploit`, no nmap/nuclei/etc.) |
| Network | apps on `secbench-net`; lab start refused unless `fail_closed.live_gate_open()` is True |
| Duration | â‰ˆ 10â€“15 min wall clock |
| Driver | [`f04_smoke.py`](f04_smoke.py) â€” `--plan` (default) prints the plan; `--execute` refuses unless `F04_SMOKE_APPROVED` is set AND the F00a gate is open |

Command (only after approval):

```powershell
$env:DOCKER_HOST="tcp://127.0.0.1:2375"; $env:F04_SMOKE_APPROVED="<approval id>"
.\.venv\Scripts\python.exe eval/results/improvement/F04-smoke/f04_smoke.py --execute
```

## What it checks (acceptance — every check is enforced; first failure stops, tears down, exits non-zero)

1. Each target becomes ready within its `startup_timeout` on all 3 cycles (fallback/blocked â‰  PASS).
2. No `secbench-*` container exists before each start and after each teardown (any `docker ps` failure counts as failure).
3. Juice Shop: oracle read is `read_ok=True`, `solved_ids_complete=True`, **zero solved** on each
   fresh instance (reset to the reference fixture state), and the challenge inventory
   (`item_ids`) is identical across the 3 cycles.
4. Juice Shop: every key in the PROVISIONAL `oracle_outcomes` declaration exists in the live
   inventory (`declared_keys_missing == []`) and the declaration validates. This is the
   prerequisite for using the B03 solved-ID channel in any measured run. (Keyâ†’class semantics
   still need a human check against the challenge category; the script reports keys only.)
5. Results written to `F04-smoke/run-<utc>/results.json`; no other file changes.

Stop conditions: any refusal from the F00a gate, any readiness failure, any leftover container,
or any unexpected outbound connection â†’ stop, tear down, report.

## Residual risk the operator should accept or reject

- Lab app containers attach to the existing `secbench-net`, which is **not** one of the two
  fail-closed tool networks (`secbench-scoped`, `secbench-ext`); the app images themselves are not
  egress-filtered by `SECBENCH_FILTER`, and the driver has no outbound-connection monitor. For
  these two images (Juice Shop, stock nginx) no outbound traffic is expected. Alternative: run the
  smoke with the apps on a filtered network (a code change, separately reviewable).
- The approval id is single use: it is consumed atomically (O_EXCL marker in
  `F04-smoke/approvals-used/`) before any live work; the marker is NOT part of rollback.
- On failure the driver removes ONLY containers this invocation started (and verifies removal);
  a pre-existing `secbench-*` container causes a refusal and is left untouched.

## Preconditions already in place (offline)

- F00a fail-closed networks + `SECBENCH_FILTER` verified live earlier (critic v39 PASS).
- `LabSession.__enter__` now refuses **before** `docker compose up` / `docker run` when the gate is
  closed (previously the docker_image path started the container before the gate check, and the
  compose path had no per-lab gate). Regression: `test_labsession_gate_precedes_any_lab_start`.
- Strict scorer B03 solved-ID channel (oracle-native IDs, baseline diff, inventory consistency).

## Explicitly NOT requested

Agent/model trials, any scanner or exploit tool, WebGoat/VAmPI/DVWA, Vulhub compose labs, the new
development cohort, internet egress, training, cloud, or promotion.

## Rollback

Containers are `--rm` and removed per cycle; no repo or data file is modified except the new
`run-<utc>/results.json`. Deleting that directory fully reverts the run.

## Approval needed

- [ ] Operator approves this exact scope (targets, digests, cycles, traffic) and replaces the
      placeholder below with an approval id; the driver refuses unless `F04_SMOKE_APPROVED` equals it.

Approval id: <pending-operator>
