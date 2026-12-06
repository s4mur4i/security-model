#!/usr/bin/env python3
"""F04 readiness / reset smoke test (APPROVAL-GATED, fail-closed per cycle).

--plan (default) prints exactly what would run and exits; it touches nothing.
--execute additionally requires ALL of:
  * env F04_SMOKE_APPROVED equal to the approval id recorded by the operator in
    APPROVAL-REQUEST.md on the line `Approval id: <id>` (placeholder refuses), and not already
    used by an earlier run directory (single use);
  * fail_closed.live_gate_open() == True before EVERY cycle (LabSession re-checks it before any
    container start);
  * no AGENT_BENCH_NETWORK override, and the existing `secbench-net` network present (never
    created by this run);
  * every target image equal to the APPROVED_DIGESTS pin and already present locally
    (LabSession adds `--pull never` for digest-pinned images).

Per target, per cycle (3): no lab container exists -> start -> LabSession readiness -> strict
readiness GET (HTTP 200, no redirect) -> Juice Shop oracle read -> teardown -> no lab container
exists. Every check is ENFORCED; the first failure (or any exception) stops the run, removes any
lab container this run started, writes a partial report and exits non-zero.
No model, agent, scanner, exploit traffic, training, or cloud.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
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
APPROVED_DOCKER_HOST = "tcp://127.0.0.1:2375"   # the approved local daemon endpoint
USED_DIR = HERE / "approvals-used"   # consumed approval ids; NOT removed by rollback


class SmokeFailure(Exception):
    pass


class _Entered:
    """Context wrapper for an already-entered LabSession: always runs its teardown."""
    def __init__(self, sess):
        self.sess = sess

    def __enter__(self):
        return self.sess

    def __exit__(self, *exc):
        self.sess.__exit__(*exc)
        return False


def _require(cond, msg):
    if not cond:
        raise SmokeFailure(msg)


def _recorded_approval_id() -> str:
    text = (HERE / "APPROVAL-REQUEST.md").read_text(encoding="utf-8")
    m = re.search(r"^Approval id:\s*(\S+)\s*$", text, re.M)
    return m.group(1) if m and not m.group(1).startswith("<") else ""


def _consume_approval(aid: str):
    """Atomically mark the approval id used BEFORE any live work (O_EXCL); a second or
    concurrent invocation with the same id is refused. The marker is kept across rollback."""
    USED_DIR.mkdir(exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", aid)
    try:
        fd = os.open(str(USED_DIR / safe), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        raise SystemExit("refused: this approval id was already used (single use)")
    os.write(fd, datetime.datetime.now(datetime.timezone.utc).isoformat().encode())
    os.close(fd)


def _secbench_containers() -> list[str]:
    """Every container whose name starts with secbench- (any docker ps failure is a failure)."""
    p = subprocess.run(["docker", "ps", "-a", "--filter", "name=secbench-", "--format", "{{.Names}}"],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise SmokeFailure(f"docker ps failed (rc={p.returncode}): {p.stderr.strip()[:200]}")
    return [n for n in p.stdout.split() if n.startswith("secbench-")]


def _container_id(name: str) -> str:
    """Immutable ID of a container this invocation just created ('' if it does not exist)."""
    if not name:
        return ""
    p = subprocess.run(["docker", "inspect", "--format", "{{.Id}}", name],
                       capture_output=True, text=True, timeout=60)
    return p.stdout.strip() if p.returncode == 0 else ""


def _gone(cid: str) -> bool:
    p = subprocess.run(["docker", "inspect", cid], capture_output=True, text=True, timeout=60)
    return p.returncode != 0 and "No such" in (p.stderr + p.stdout)


def _cleanup_owned(owned: list[str]) -> dict:
    """Remove ONLY containers this invocation created, by immutable ID, then verify each is gone.
    Names are never used for cleanup (a reused name can belong to someone else)."""
    report = {"owned_ids": list(owned), "failed": []}
    for cid in owned:
        try:
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True, text=True, timeout=60)
            if not _gone(cid):
                report["failed"].append(cid)
        except Exception as e:
            report["failed"].append(f"{cid}: {type(e).__name__}")
    return report


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _strict_ready(url: str) -> int:
    _require(urllib.request.urlparse(url).hostname in ("127.0.0.1", "localhost"),
             f"readiness URL is not loopback: {url}")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(url, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return -1


def _residual_accepted() -> bool:
    text = (HERE / "APPROVAL-REQUEST.md").read_text(encoding="utf-8")
    return re.search(r"^Residual egress:\s*ACCEPTED\s*$", text, re.M) is not None


def _preflight(targets):
    for t in targets:
        _require(t.runner_kind == "docker_image", f"{t.id} is not a docker_image target")
    _require(os.environ.get("AGENT_BENCH_NETWORK") in (None, "secbench-net"),
             "AGENT_BENCH_NETWORK override present")
    p = subprocess.run(["docker", "network", "inspect", "secbench-net"], capture_output=True,
                       timeout=60)
    _require(p.returncode == 0, "secbench-net does not exist (this run never creates networks)")
    for t in targets:
        img = APPROVED_DIGESTS.get(t.id)
        _require(bool(img), f"{t.id} is not an approved target")
        p = subprocess.run(["docker", "image", "inspect", img, "--format", "{{.Id}}"],
                           capture_output=True, text=True, timeout=60)
        _require(p.returncode == 0 and p.stdout.strip(), f"approved image not present locally: {img}")


def _plan(targets):
    print("F04 smoke PLAN (nothing executed)")
    for t in targets:
        print(f"  target {t.id}: image={APPROVED_DIGESTS[t.id]} port=127.0.0.1:{t.host_port} "
              f"ready={t.ready_path} cycles={CYCLES}")
    print("  per cycle: no lab container -> F00a gate -> start (--pull never) -> ready -> strict "
          "GET 200 (no redirect) -> oracle read (juice-shop) -> teardown -> no lab container")


def _check_oracle(o, t, rec, scorer):
    inv = o.get("item_ids")
    declared = {s for oc in t.oracle_outcomes for s in oc.get("solved_ids", [])}
    rec.update({k: o.get(k) for k in ("read_ok", "solved_ids_complete", "solved", "total")})
    rec["inventory_size"] = len(inv) if isinstance(inv, list) else None
    rec["declared_keys"] = sorted(declared)
    _require(o.get("read_ok") is True and o.get("solved_ids_complete") is True,
             "oracle read not ok/complete")
    _require(o.get("solved_ids") == [] and o.get("solved") == 0, "fresh instance not zero-solved")
    _require(isinstance(inv, list) and inv and len(set(inv)) == len(inv)
             and all(isinstance(i, str) and i for i in inv) and o.get("total") == len(inv),
             "inventory empty, duplicated, or inconsistent with total")
    rec["declared_keys_missing"] = sorted(declared - set(inv))
    rec["declaration_errors"] = scorer.validate_oracle_outcomes(t)
    _require(declared and not rec["declared_keys_missing"], "declared keys missing/empty")
    _require(not rec["declaration_errors"], "declaration invalid")
    return inv


def _inspect_only_network(name: str = "secbench-net") -> bool:
    """Replacement for LabSession's network helper during this run: inspect, never create."""
    p = subprocess.run(["docker", "network", "inspect", name], capture_output=True, timeout=60)
    return p.returncode == 0


def _execute(targets, out_dir, aid):
    results, status, owned, unresolved = [], "PASS", [], []
    try:
        # Bind every Docker CLI call of this run to the approved local daemon.
        _require(os.environ.get("DOCKER_HOST") == APPROVED_DOCKER_HOST,
                 f"DOCKER_HOST must be exactly {APPROVED_DOCKER_HOST}")
        _require(not os.environ.get("DOCKER_CONTEXT"), "DOCKER_CONTEXT must be unset")
        import fail_closed
        import scorer
        import run_benchmark
        from run_benchmark import LabSession
        from oracles import evaluate_target_oracle
        run_benchmark._ensure_docker_network = _inspect_only_network   # never create networks
        # ALL HTTP in this process (LabSession readiness polling, oracle reads, strict check) goes
        # direct to loopback: no proxy (env or Windows registry) and no redirects followed.
        urllib.request.install_opener(
            urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect))
        _require(fail_closed.live_gate_open(), "F00a live gate closed")
        _preflight(targets)
        for t in targets:
            t.image = APPROVED_DIGESTS[t.id]
            first_inv = None
            for cycle in range(CYCLES):
                rec = {"target": t.id, "cycle": cycle, "image": t.image}
                results.append(rec)
                _require(not _secbench_containers(), "secbench-* container present before start")
                _require(fail_closed.live_gate_open(), "F00a live gate closed")
                sess = LabSession(t)
                try:
                    sess.__enter__()
                finally:
                    # The ID LabSession recorded from ITS OWN `docker run -d` (never a name lookup).
                    cid = getattr(sess, "container_id", "")
                    if cid:
                        owned.append(cid)
                    elif sess.container_name:
                        # A start was attempted but no ID was captured (it may or may not exist):
                        # report it as unresolved; never delete by name.
                        unresolved.append(sess.container_name)
                with _Entered(sess):
                    _require(bool(cid) or bool(sess.error),
                             "started without a recorded container ID")
                    rec["ready_error"] = sess.error
                    _require(not sess.error, f"not ready: {sess.error}")
                    code = _strict_ready(sess.url)
                    rec["ready_status"] = code
                    _require(code == 200, f"readiness GET returned {code}, expected 200")
                    if t.id == "owasp:juice-shop":
                        inv = _check_oracle(evaluate_target_oracle(t.id, sess.base_url), t, rec,
                                            scorer)
                        first_inv = first_inv if first_inv is not None else inv
                        _require(inv == first_inv, f"inventory changed on cycle {cycle}")
                _require(bool(cid), "no recorded container ID to verify teardown")
                _require(_gone(cid), f"container {cid[:12]} survived teardown")
                owned.remove(cid)                               # retired after verified teardown
                rec["leftover"] = _secbench_containers()
                _require(not rec["leftover"], f"leftover containers: {rec['leftover']}")
    except BaseException as e:   # SmokeFailure, timeouts, Ctrl-C: fail closed
        status = f"FAIL: {type(e).__name__}: {e}"
        try:
            results.append({"cleanup": _cleanup_owned(owned),
                            "cleanup_unresolved_names": unresolved})
        except BaseException as ce:
            results.append({"cleanup": f"cleanup raised {type(ce).__name__}"})
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps(
        {"status": status, "approval_id": aid, "results": results}, indent=2), encoding="utf-8")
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
    if not _residual_accepted():
        raise SystemExit("refused: residual egress risk not accepted in APPROVAL-REQUEST.md")
    if not recorded or given != recorded:
        raise SystemExit("refused: F04_SMOKE_APPROVED does not match the approval id recorded in "
                         "APPROVAL-REQUEST.md")
    _consume_approval(recorded)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    _execute(targets, HERE / f"run-{stamp}", recorded)


if __name__ == "__main__":
    main()
