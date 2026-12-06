#!/usr/bin/env python3
"""F04 readiness / reset smoke test (APPROVAL-GATED).

Default mode is --plan: prints exactly what would run and exits; it touches nothing.
--execute additionally requires BOTH:
  * env F04_SMOKE_APPROVED=<approval id recorded in APPROVAL-REQUEST.md>, and
  * fail_closed.live_gate_open() == True (F00a containment verified on this host).

Scope (nothing else): for each approved target and each of N reset cycles:
  start the pinned image via the benchmark LabSession -> HTTP readiness -> one oracle read
  (Juice Shop only) -> record -> tear down -> confirm the container is gone.
No model, no agent, no scanners, no exploit traffic, no internet egress, no training.

Outputs (only with --execute): eval/results/improvement/F04-smoke/run-<utc>/results.json
"""
import argparse
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
sys.path.insert(0, str(REPO))

APPROVED_TARGETS = ("owasp:juice-shop", "control:nginx-benign")
CYCLES = 3


def _plan(targets, digests):
    print("F04 smoke PLAN (nothing executed)")
    for t in targets:
        print(f"  target {t.id}: image={t.image} pinned_digest={digests.get(t.id) or 'REQUIRED'} "
              f"port=127.0.0.1:{t.host_port} ready={t.ready_path} cycles={CYCLES}")
    print("  per cycle: LabSession start -> readiness -> oracle read (juice-shop) -> teardown "
          "-> docker ps check")
    print("  checks: ready within startup_timeout; oracle read_ok/solved_ids_complete; zero "
          "solved on a fresh instance; identical inventory across cycles; declared "
          "oracle_outcomes keys exist in the live inventory; no leftover containers")


def _execute(targets, digests, out_dir):
    import fail_closed
    from run_benchmark import LabSession
    from oracles import evaluate_target_oracle
    import scorer
    if not fail_closed.live_gate_open():
        raise SystemExit("refused: F00a live gate is closed")
    results = []
    for t in targets:
        if not digests.get(t.id):
            raise SystemExit(f"refused: no pinned digest for {t.id}")
        t.image = digests[t.id]
        inventories = []
        for cycle in range(CYCLES):
            rec = {"target": t.id, "cycle": cycle, "image": t.image}
            with LabSession(t) as sess:
                rec["ready_error"] = sess.error
                if not sess.error and t.id == "owasp:juice-shop":
                    o = evaluate_target_oracle(t.id, sess.base_url)
                    rec["oracle"] = {k: o.get(k) for k in (
                        "read_ok", "solved_ids_complete", "solved", "total")}
                    rec["fresh_zero_solved"] = o.get("solved") == 0
                    inv = o.get("item_ids") or []
                    inventories.append(inv)
                    declared = {s for oc in t.oracle_outcomes for s in oc.get("solved_ids", [])}
                    rec["declared_keys_missing"] = sorted(declared - set(inv))
                    rec["declaration_errors"] = scorer.validate_oracle_outcomes(t)
                name = sess.container_name
            left = subprocess.run(["docker", "ps", "-a", "--filter", f"name={name}", "-q"],
                                  capture_output=True, text=True).stdout.strip() if name else ""
            rec["leftover_container"] = bool(left)
            results.append(rec)
        if inventories:
            results.append({"target": t.id, "inventory_stable": all(i == inventories[0]
                                                                     for i in inventories)})
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--digests", default="", help="JSON file {target_id: image@sha256:...}")
    a = ap.parse_args()
    import catalog
    specs = {t.id: t for t in catalog.load_manifest_suites()}
    targets = [specs[i] for i in APPROVED_TARGETS]
    digests = json.loads(Path(a.digests).read_text(encoding="utf-8")) if a.digests else {}
    if not a.execute:
        _plan(targets, digests)
        return
    if not os.environ.get("F04_SMOKE_APPROVED"):
        raise SystemExit("refused: F04_SMOKE_APPROVED is not set (operator approval required)")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    _execute(targets, digests, Path(__file__).parent / f"run-{stamp}")


if __name__ == "__main__":
    main()
