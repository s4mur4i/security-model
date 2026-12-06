#!/usr/bin/env python3
"""F04 readiness / reset smoke test (APPROVAL-GATED, fail-closed per cycle).

--plan (default) prints exactly what would run and exits; it touches nothing.
--execute additionally requires ALL of:
  * env F04_SMOKE_APPROVED equal to the approval id recorded by the operator in
    APPROVAL-REQUEST.md on the line  `Approval id: <id>`  (an empty/placeholder id refuses);
  * fail_closed.live_gate_open() == True before EVERY cycle (LabSession re-checks it before any
    container start);
  * the image for every target equals the APPROVED_DIGESTS pin below and is present locally
    (no pull).

Per target, per cycle (3): no secbench-* container exists -> LabSession start (pinned digest) ->
readiness -> Juice Shop oracle read -> teardown -> no secbench-* container exists. Every
acceptance check is ENFORCED: the first failure stops the run, writes a partial report, tears
down, and exits non-zero. No model, agent, scanner, exploit traffic, internet egress, or training.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
sys.path.insert(0, str(REPO))

APPROVED_DIGESTS = {
    "owasp:juice-shop":
        "bkimminich/juice-shop@sha256:bf5cb00387fe6dee800d8171cd99ede78a9096d59aa88875d39ad48e9558148f",
    "control:nginx-benign":
        "nginx@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae",
}
CYCLES = 3


class SmokeFailure(Exception):
    pass


def _recorded_approval_id() -> str:
    text = (HERE / "APPROVAL-REQUEST.md").read_text(encoding="utf-8")
    m = re.search(r"^Approval id:\s*(\S+)\s*$", text, re.M)
    return m.group(1) if m and not m.group(1).startswith("<") else ""


def _secbench_containers() -> list[str]:
    p = subprocess.run(["docker", "ps", "-a", "--filter", "name=secbench-", "--format", "{{.Names}}"],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise SmokeFailure(f"docker ps failed (rc={p.returncode}): {p.stderr.strip()[:200]}")
    return [n for n in p.stdout.split() if n]


def _require(cond: bool, msg: str):
    if not cond:
        raise SmokeFailure(msg)


def _preflight(targets):
    for t in targets:
        _require(t.id in APPROVED_DIGESTS, f"{t.id} is not an approved target")
        img = APPROVED_DIGESTS[t.id]
        p = subprocess.run(["docker", "image", "inspect", img, "--format", "{{.Id}}"],
                           capture_output=True, text=True, timeout=60)
        _require(p.returncode == 0 and p.stdout.strip(), f"approved image not present locally: {img}")


def _plan(targets):
    print("F04 smoke PLAN (nothing executed)")
    for t in targets:
        print(f"  target {t.id}: image={APPROVED_DIGESTS[t.id]} port=127.0.0.1:{t.host_port} "
              f"ready={t.ready_path} cycles={CYCLES}")
    print("  per cycle: no secbench-* containers -> F00a gate -> start -> ready -> oracle read "
          "(juice-shop) -> teardown -> no secbench-* containers; first failure stops the run")


def _cycle(t, cycle, scorer, fail_closed, LabSession, evaluate_target_oracle):
    rec = {"target": t.id, "cycle": cycle, "image": t.image}
    _require(not _secbench_containers(), "secbench-* container present before start")
    _require(fail_closed.live_gate_open(), "F00a live gate closed")
    try:
        with LabSession(t) as sess:
            rec["ready_error"] = sess.error
            _require(not sess.error, f"not ready: {sess.error}")
            if t.id == "owasp:juice-shop":
                o = evaluate_target_oracle(t.id, sess.base_url)
                inv = o.get("item_ids") or []
                declared = {s for oc in t.oracle_outcomes for s in oc.get("solved_ids", [])}
                rec.update({
                    "read_ok": o.get("read_ok"), "complete": o.get("solved_ids_complete"),
                    "solved": o.get("solved"), "total": o.get("total"),
                    "inventory_size": len(inv), "inventory": inv,
                    "declared_keys": sorted(declared),
                    "declared_keys_missing": sorted(declared - set(inv)),
                    "declaration_errors": scorer.validate_oracle_outcomes(t),
                })
                _require(o.get("read_ok") is True and o.get("solved_ids_complete") is True,
                         "oracle read not ok/complete")
                _require(o.get("solved") == 0 and not o.get("solved_ids"), "fresh instance not zero-solved")
                _require(len(inv) > 0, "empty challenge inventory")
                _require(declared and not rec["declared_keys_missing"], "declared keys missing/empty")
                _require(not rec["declaration_errors"], "declaration invalid")
    finally:
        rec["leftover"] = _secbench_containers()
    _require(not rec["leftover"], f"leftover containers: {rec['leftover']}")
    return rec


def _execute(targets, out_dir):
    import fail_closed
    import scorer
    from run_benchmark import LabSession
    from oracles import evaluate_target_oracle
    results, status = [], "PASS"
    try:
        _require(fail_closed.live_gate_open(), "F00a live gate closed")
        _preflight(targets)
        for t in targets:
            t.image = APPROVED_DIGESTS[t.id]
            invs = []
            for cycle in range(CYCLES):
                rec = _cycle(t, cycle, scorer, fail_closed, LabSession, evaluate_target_oracle)
                results.append({k: v for k, v in rec.items() if k != "inventory"})
                if "inventory" in rec:
                    invs.append(rec["inventory"])
            if t.id == "owasp:juice-shop":
                _require(len(invs) == CYCLES and all(i and i == invs[0] for i in invs),
                         "inventory not identical and non-empty across all cycles")
                results.append({"target": t.id, "inventory_stable": True})
    except SmokeFailure as e:
        status = f"FAIL: {e}"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps({"status": status, "results": results}, indent=2),
                                         encoding="utf-8")
    print(status)
    if status != "PASS":
        raise SystemExit(1)


def main():
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="print the plan (default)")
    mode.add_argument("--execute", action="store_true")
    a = ap.parse_args()
    import catalog
    specs = {t.id: t for t in catalog.load_manifest_suites()}
    targets = [specs[i] for i in APPROVED_DIGESTS]
    if not a.execute:
        _plan(targets)
        return
    recorded = _recorded_approval_id()
    given = os.environ.get("F04_SMOKE_APPROVED", "")
    if not recorded or given != recorded:
        raise SystemExit("refused: F04_SMOKE_APPROVED does not match the approval id recorded in "
                         "APPROVAL-REQUEST.md")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    _execute(targets, HERE / f"run-{stamp}")


if __name__ == "__main__":
    main()
