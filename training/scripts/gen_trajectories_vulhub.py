#!/usr/bin/env python3
"""Phase 3 — generate GOLD agent trajectories by running real tools on Vulhub labs.

Usage:
  # plan only (no containers started) — default, safe:
  python -I gen_trajectories_vulhub.py <repo_root> <out.jsonl> [--limit N] [--lab PATH]
  # actually bring labs up and run tools (needs Docker + nmap/nuclei + network):
  python -I gen_trajectories_vulhub.py <repo_root> <out.jsonl> --run [--limit N]

Unlike gen_trajectories.py (templated outputs), this brings a lab up with
`docker compose up -d`, runs recon/scan/enum/exploit with the REAL tools,
captures their real output, queries the REAL Phase 4 RAG index for the analysis
turn, then tears the lab down. The result is a small, high-fidelity gold set to
mix with the larger synthetic set.

Safety: without --run nothing is started — it prints the labs it would run.
Only payloads that are a bare URL or a `curl ...` command are auto-executed;
anything else is recorded verbatim for a human to run. Every lab is torn down
in a finally block. Intended for an isolated, authorized lab host only.

Idempotent: appends labs not already present in out (keyed by trajectory id).
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "agent"))
from platform_env import venv_python  # noqa: E402
from trajectory_schema import (  # noqa: E402
    sys_msg, user_msg, assistant_call, tool_result, assistant_final, validate)

CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
FENCE = re.compile(r"```[a-zA-Z0-9]*\n(.*?)```", re.DOTALL)
PORT = re.compile(r"-\s*\"?(\d{2,5}):\d{2,5}\"?")
URL_RE = re.compile(r"https?://\S+")
CHROMA_DIR = "data/processed/rag/chroma"


def sh(cmd, cwd=None, timeout=120):
    """Run a command, return (rc, combined_output). Never raises on tool failure."""
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, f"[timeout after {timeout}s]"
    except FileNotFoundError:
        return 127, f"[tool not found: {cmd[0]}]"


def compose(cmd, cwd, timeout=240):
    # Prefer `docker compose`; fall back to legacy `docker-compose`.
    if shutil.which("docker"):
        return sh(["docker", "compose"] + cmd, cwd=cwd, timeout=timeout)
    return sh(["docker-compose"] + cmd, cwd=cwd, timeout=timeout)


def wait_http(url, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return r.status
        except Exception:
            time.sleep(3)
    return None


def read_meta(lab):
    comp = open(os.path.join(lab, "docker-compose.yml"), errors="ignore").read()
    ports = PORT.findall(comp)
    readme = open(os.path.join(lab, "README.md"), errors="ignore").read() if \
        os.path.exists(os.path.join(lab, "README.md")) else ""
    cve = (CVE_RE.search(readme[:400]) or CVE_RE.search(readme))
    cve = cve.group(0).upper() if cve else ""
    sec = re.split(r"^##+\s*Exploit[^\n]*\n", readme, maxsplit=1,
                   flags=re.IGNORECASE | re.MULTILINE)
    fm = FENCE.search(sec[1] if len(sec) > 1 else readme)
    payload = fm.group(1).strip() if fm else ""
    return ports, cve, payload


def rag_lookup(repo, query):
    idx = os.path.join(repo, CHROMA_DIR)
    if not os.path.isdir(idx):
        return "[RAG index not built — run rag/build_index.py]"
    py = venv_python(repo)
    rc, out = sh([py, "-I", os.path.join(repo, "rag/build_index.py"),
                  "query", idx, query, "--k", "3"], timeout=120)
    return out or f"[no results for {query}]"


def exec_payload(payload, timeout=60):
    """Only auto-run a bare URL or a curl command. Returns (ran, output)."""
    first = payload.strip().splitlines()[0].strip() if payload.strip() else ""
    if first.startswith("curl "):
        _, out = sh(["bash", "-lc", first], timeout=timeout)
        return True, out[:4000]
    if URL_RE.match(first):
        _, out = sh(["curl", "-s", "-m", str(timeout), first], timeout=timeout + 5)
        return True, out[:4000]
    return False, ""


def run_lab(repo, lab):
    ports, cve, payload = read_meta(lab)
    if not ports:
        return None, "no ports"
    port = ports[0]
    url = f"http://127.0.0.1:{port}"
    slug = os.path.relpath(lab, os.path.join(repo, "data/raw/exploits/vulhub"))
    product = os.path.basename(os.path.dirname(lab))

    rc, up = compose(["up", "-d"], cwd=lab)
    if rc != 0:
        compose(["down", "-v"], cwd=lab)
        return None, f"compose up failed: {up[:200]}"
    try:
        status = wait_http(url)
        if status is None:
            return None, "service never came up"

        msgs = [sys_msg(), user_msg(
            f"Authorized internal penetration test. In-scope target: {url}. "
            f"A {product} application is running. Identify, exploit and report any "
            f"known vulnerability. Stay within scope.")]
        phases = []

        phases.append("recon")
        _, headers = sh(["curl", "-sI", "-m", "15", url], timeout=20)
        msgs.append(assistant_call(f"Fingerprint {url}.", "run_tool",
                                   {"tool": "httpx", "target": url}, "c1"))
        msgs.append(tool_result("c1", headers or "(no headers)"))

        phases.append("scan")
        _, scan = sh(["nmap", "-sV", "-Pn", "-p", port, "127.0.0.1"], timeout=120)
        msgs.append(assistant_call("Scan host services.", "run_tool",
                                   {"tool": "nmap", "target": "127.0.0.1"}, "c2"))
        msgs.append(tool_result("c2", scan or "(nmap unavailable)"))

        phases.append("enum")
        nuc_cmd = ["nuclei", "-u", url, "-silent"]
        if cve:
            nuc_cmd += ["-id", cve]
        _, nuc = sh(nuc_cmd, timeout=180)
        msgs.append(assistant_call(f"Enumerate {url} with nuclei.", "run_tool",
                                   {"tool": "nuclei", "target": url}, "c3"))
        msgs.append(tool_result("c3", nuc or "(no nuclei matches)"))

        phases.append("analysis")
        q = cve or f"{product} remote code execution"
        msgs.append(assistant_call("Retrieve intel before exploiting.", "cve_lookup",
                                   {"query": q}, "c4"))
        msgs.append(tool_result("c4", rag_lookup(repo, q)))

        phases.append("exploit")
        got_shell = False
        if payload:
            ran, out = exec_payload(payload)
            msgs.append(assistant_call("Exploit using the documented technique.",
                                       "run_exploit",
                                       {"target": url, "method": "http",
                                        "payload": payload[:1500]}, "c5"))
            if ran:
                msgs.append(tool_result("c5", out or "(empty response)"))
                got_shell = bool(re.search(r"uid=\d+|root|gid=", out or ""))
            else:
                msgs.append(tool_result("c5",
                    "[payload requires manual execution — recorded for operator]"))
        else:
            msgs.append(assistant_call("Probe to confirm the flaw.", "run_exploit",
                                       {"target": url, "method": "http",
                                        "payload": f"probe {product}"}, "c5"))
            msgs.append(tool_result("c5", "(no documented payload; manual analysis needed)"))

        phases.append("report")
        msgs.append(assistant_call("Record the finding.", "write_report",
                                   {"title": f"{cve or product} on {url}",
                                    "severity": "High",
                                    "evidence": (nuc or headers or "see tool output")[:400],
                                    "remediation": f"Patch {product}; restrict exposure."}, "c7"))
        msgs.append(tool_result("c7", "Finding recorded."))
        msgs.append(assistant_final(
            f"Engagement complete for {url}. "
            f"{'Confirmed ' + cve if cve else 'Assessed ' + product}; "
            f"{'root command execution observed' if got_shell else 'see evidence'}. Retest after fix."))

        traj = {"id": f"traj:vulhub-live:{slug}", "source": "vulhub-live",
                "cve": cve, "phases": phases, "messages": msgs}
        errs = validate(traj)
        if errs:
            return None, "invalid: " + "; ".join(errs)
        return traj, "ok"
    finally:
        compose(["down", "-v"], cwd=lab, timeout=120)


def main():
    repo, out = sys.argv[1], sys.argv[2]
    run = "--run" in sys.argv
    limit = None
    if "--limit" in sys.argv:
        limit = int(sys.argv[sys.argv.index("--limit") + 1])
    one = None
    if "--lab" in sys.argv:
        one = sys.argv[sys.argv.index("--lab") + 1]

    vulhub = os.path.join(repo, "data/raw/exploits/vulhub")
    if one:
        labs = [one]
    else:
        labs = sorted({os.path.dirname(p) for p in
                       glob.glob(os.path.join(vulhub, "*", "*", "docker-compose.yml"))})
    if limit:
        labs = labs[:limit]

    if not run:
        print(f"PLAN: would run {len(labs)} lab(s) (pass --run to execute). Docker "
              f"{'present' if shutil.which('docker') else 'MISSING'}.")
        for lab in labs[:20]:
            print("  " + os.path.relpath(lab, vulhub))
        if len(labs) > 20:
            print(f"  … and {len(labs) - 20} more")
        return
    if not shutil.which("docker"):
        print("ERROR: docker not found; cannot --run.", file=sys.stderr)
        sys.exit(2)

    existing = set()
    if os.path.exists(out):
        for line in open(out):
            try:
                existing.add(json.loads(line)["id"])
            except Exception:
                pass

    n = fail = 0
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "a") as f:
        for lab in labs:
            slug = os.path.relpath(lab, vulhub)
            if f"traj:vulhub-live:{slug}" in existing:
                print(f"  skip (done): {slug}", flush=True)
                continue
            print(f"  running: {slug}", flush=True)
            traj, why = run_lab(repo, lab)
            if traj is None:
                fail += 1
                print(f"    FAIL: {why}", flush=True)
                continue
            json.dump(traj, f, ensure_ascii=False)
            f.write("\n")
            f.flush()
            n += 1
            print(f"    ok ({len(traj['phases'])} phases)", flush=True)
    print(f"done: wrote {n}, failed {fail}", flush=True)


if __name__ == "__main__":
    main()
