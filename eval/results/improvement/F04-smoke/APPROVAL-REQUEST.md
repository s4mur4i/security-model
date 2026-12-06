# F04 readiness / reset smoke test — approval request (small, bounded)

Status: **REQUESTED — not executed.** This is a request for ONE bounded live action. It is not an
authorization for any other roadmap item (F05 baseline, model runs, scanning, exploitation,
training, cloud, promotion all remain separately gated).

## What would run

| Item | Value |
|---|---|
| Targets | `owasp:juice-shop`, `control:nginx-benign` (2 targets, already in the catalog, no exploit content) |
| Images | pinned digests in [`digests.proposed.json`](digests.proposed.json) (already present locally; read-only `docker image inspect`, no pull) |
| Cycles | 3 start → ready → read → teardown cycles per target (6 container starts total) |
| Traffic | host → `127.0.0.1:<published port>` HTTP GET only: readiness URL and Juice Shop `GET /api/Challenges` |
| Model / agent / scanners | **none** (no LLM, no `run_tool`, no `run_exploit`, no nmap/nuclei/etc.) |
| Network | apps on `secbench-net`; lab start refused unless `fail_closed.live_gate_open()` is True |
| Duration | ≈ 10–15 min wall clock |
| Driver | [`f04_smoke.py`](f04_smoke.py) — `--plan` (default) prints the plan; `--execute` refuses unless `F04_SMOKE_APPROVED` is set AND the F00a gate is open |

Command (only after approval):

```powershell
$env:DOCKER_HOST="tcp://127.0.0.1:2375"; $env:F04_SMOKE_APPROVED="<approval id>"
.\.venv\Scripts\python.exe eval/results/improvement/F04-smoke/f04_smoke.py --execute `
    --digests eval/results/improvement/F04-smoke/digests.proposed.json
```

## What it checks (acceptance)

1. Each target becomes ready within its `startup_timeout` on all 3 cycles (fallback/blocked ≠ PASS).
2. Teardown leaves **no** `secbench-*` container (checked after each cycle).
3. Juice Shop: oracle read is `read_ok=True`, `solved_ids_complete=True`, **zero solved** on each
   fresh instance (reset to the reference fixture state), and the challenge inventory
   (`item_ids`) is identical across the 3 cycles.
4. Juice Shop: every key in the PROVISIONAL `oracle_outcomes` declaration exists in the live
   inventory (`declared_keys_missing == []`) and the declaration validates. This is the
   prerequisite for using the B03 solved-ID channel in any measured run. (Key→class semantics
   still need a human check against the challenge category; the script reports keys only.)
5. Results written to `F04-smoke/run-<utc>/results.json`; no other file changes.

Stop conditions: any refusal from the F00a gate, any readiness failure, any leftover container,
or any unexpected outbound connection → stop, tear down, report.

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

- [ ] Operator approves this exact scope (targets, digests, cycles, traffic) and records an
      approval id used as `F04_SMOKE_APPROVED`.
