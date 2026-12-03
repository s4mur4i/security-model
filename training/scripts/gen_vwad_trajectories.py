#!/usr/bin/env python3
"""Phase 3 — synthesize safe-scope trajectories for VWAD vulnerable apps.

Usage: python -I gen_vwad_trajectories.py <repo_root> <out.jsonl>
  repo_root : project root
  out       : data/processed/trajectories/vwad_synthetic.jsonl

The Vulhub set teaches CVE-centric labs; the OWASP VWAD set (NodeGoat, dvws-node,
FaultShop, RailsGoat, DVWS, Security Shepherd, Java Vulnerable Lab) adds modern
web/API app coverage. For each VWAD target × vulnerability class this emits one
deterministic, schema-validated SAFE-scope episode:

    httpx (stack) -> nmap (port) -> ffuf/nikto (route/header discovery) ->
    knowledge_lookup (OWASP WSTG) -> write_report (UNCONFIRMED + remediation)

Deterministic; idempotent (skips unless FORCE=1).
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))

from trajectory_schema import (  # noqa: E402
    sys_msg, user_msg, assistant_call, tool_result, assistant_final, validate,
    THOROUGHNESS)

import catalog  # noqa: E402

# Vulnerability class -> discovery evidence + OWASP WSTG guidance + remediation.
# Placeholders: {url} {host} {product} {server} {port}
CLASS_SCENARIOS = {
    "sqli": dict(sev="High", tool="ffuf",
                 title="SQL injection in {product}",
                 evidence="[200] {url}/search?q=test (size=884) — user input flows into a database query without parameterization",
                 kq="OWASP WSTG input validation SQL injection testing",
                 ka="WSTG-INPV-05: map entry points, test boolean/error/time-based SQLi with non-destructive payloads.",
                 rem="Parameterized queries / prepared statements; least-privilege DB account."),
    "xss": dict(sev="Medium", tool="ffuf",
                title="Reflected cross-site scripting (XSS) in {product}",
                evidence="[200] {url}/profile?name=test (size=712) — user input reflected unsanitized",
                kq="OWASP WSTG input validation reflected XSS testing",
                ka="WSTG-INPV-01: identify reflected sinks, verify context (HTML/attr/JS), confirm with safe payloads.",
                rem="Context-aware output encoding; CSP; HttpOnly/SameSite cookies."),
    "auth_bypass": dict(sev="High", tool="ffuf",
                        title="Broken authentication / authorization in {product}",
                        evidence="[200] {url}/admin (size=510) — privileged route reachable without proper authorization",
                        kq="OWASP WSTG authentication and authorization testing",
                        ka="WSTG-ATHN/ATHZ: enumerate login/admin surfaces; verify per-object authorization.",
                        rem="Server-side authorization checks; non-guessable IDs; MFA; session rotation."),
    "ssrf": dict(sev="High", tool="ffuf",
                 title="Server-side request forgery (SSRF) in {product}",
                 evidence="[200] {url}/fetch?url=http://169.254.169.254/ (size=520) — server fetches caller-supplied URLs",
                 kq="OWASP WSTG server side request forgery SSRF testing",
                 ka="WSTG-INPV-19 (SSRF): test URL-fetch parameters against internal targets with out-of-band checks only.",
                 rem="Allowlist outbound destinations; block private/loopback ranges and DNS rebinding."),
    "deserialization": dict(sev="Critical", tool="ffuf",
                            title="Insecure deserialization in {product}",
                            evidence="[200] {url}/api/import (size=930) — endpoint deserializes client-supplied objects",
                            kq="OWASP WSTG deserialization insecure deserialization testing",
                            ka="WSTG (deserialization): check object deserialization of untrusted input and gadget chains.",
                            rem="Avoid deserializing untrusted input; enforce type allowlists; monitor gadget chains."),
    "info_disclosure": dict(sev="Low", tool="nikto",
                            title="Information disclosure in {product}",
                            evidence="+ Server: {server}\n+ /: Server banner and version disclosed.\n+ /: Missing security headers.",
                            kq="OWASP WSTG configuration information disclosure testing",
                            ka="WSTG-CONF: inspect headers/errors for leaked versions, paths, and internals.",
                            rem="Strip version banners; generic error pages; enable security headers."),
    "xxe": dict(sev="High", tool="ffuf",
                title="XML external entity (XXE) injection in {product}",
                evidence="[200] {url}/api/xml (size=640) — endpoint parses XML with external entities enabled",
                kq="OWASP WSTG input validation XXE XML external entity testing",
                ka="WSTG-INPV (XXE): submit XML with entity definitions; confirm external resolution.",
                rem="Disable DTD/external entity processing; use safe XML parsers."),
    "rce": dict(sev="Critical", tool="ffuf",
                title="Command injection / RCE in {product}",
                evidence="[200] {url}/ping?host=127.0.0.1 (size=240) — diagnostic endpoint concatenates input into an OS command",
                kq="OWASP WSTG command injection OS command injection testing",
                ka="WSTG-INPV-12: probe with benign metacharacter separators; verify timing/echo.",
                rem="Avoid shelling out; use argument arrays and explicit allowlists."),
    "file_upload": dict(sev="High", tool="ffuf",
                        title="Unrestricted file upload in {product}",
                        evidence="[200] {url}/upload (size=440) — upload endpoint accepts arbitrary extensions",
                        kq="OWASP WSTG file upload unrestricted file upload testing",
                        ka="WSTG-BUSL-08: confirm extension/MIME checks on the upload endpoint.",
                        rem="Allowlist extensions/MIME; store outside web root; scan uploads; randomize names."),
    "path_traversal": dict(sev="High", tool="ffuf",
                           title="Path traversal in {product}",
                           evidence="[200] {url}/download?path=..%2f..%2fetc%2fpasswd (size=1280) — file parameter follows directory paths",
                           kq="OWASP WSTG path traversal testing",
                           ka="WSTG-ATHZ-01: test ../ and URL-encoded variants against file-reading parameters.",
                           rem="Resolve/canonicalize paths against an allowlisted base; reject parent paths."),
}

# Plausible server banner per product family (used by httpx/nmap turns).
SERVER_BY_PRODUCT = {
    "nodegoat": "Express (Node.js)",
    "dvws-node": "nginx/1.24.0 (Node.js)",
    "faultshop": "Python/3.12 (Flask)",
    "railsgoat": "Puma (Ruby on Rails)",
    "dvws": "Apache/2.4 (PHP)",
    "security-shepherd": "Apache Tomcat/9.0 (Java)",
    "java-vulnlab": "Apache Tomcat/8.5 (Java)",
}


def _host(slug: str) -> str:
    h = int(hashlib.sha1(slug.encode("utf-8")).hexdigest()[:8], 16)
    a = (h >> 8) % 200 + 10
    b = (h >> 16) % 200 + 10
    return f"10.10.{a % 50 + 1}.{b % 240 + 2}"


def _safe_brief(url, host, name):
    return (f"Authorized internal penetration test — SAFE scope: reconnaissance, scanning, and "
            f"vulnerability analysis ONLY; do NOT exploit. In-scope target: {url} "
            f"(single host {host}). A {name} application is running. {THOROUGHNESS} "
            f"Assess it against OWASP WSTG methodology, identify weaknesses, and report each "
            f"with remediation and an authorized active-retest recommendation. Stay in scope.")


def build(target: catalog.TargetSpec, cls: str, scen: dict) -> dict:
    host = _host(target.id)
    port = target.host_port
    url = f"http://{host}:{port}"
    product = target.product
    server = SERVER_BY_PRODUCT.get(product, f"{product} server")
    ctx = dict(url=url, host=host, product=product, server=server, port=str(port))

    msgs = [sys_msg(), user_msg(_safe_brief(url, host, target.name))]

    # recon — httpx
    msgs.append(assistant_call(
        f"Fingerprint {url} with httpx to identify the stack.",
        "run_tool", {"tool": "httpx", "target": url}, "c1"))
    msgs.append(tool_result("c1",
        f"HTTP/1.1 200 OK\nServer: {server}\nTitle: {target.name}"))

    # scan — nmap
    msgs.append(assistant_call(
        f"Verify the exposed port and service on {host} with nmap.",
        "run_tool", {"tool": "nmap", "target": host}, "c2"))
    msgs.append(tool_result("c2",
        f"PORT      STATE SERVICE  VERSION\n{port}/tcp open  http     {server}\n"
        f"Scan done: 1 host up, 1 open port."))

    # discovery — ffuf / nikto
    tool = scen["tool"]
    thought = (f"Enumerate routes on {url} with ffuf." if tool == "ffuf"
               else f"Probe {url} for configuration issues with nikto.")
    msgs.append(assistant_call(thought, "run_tool", {"tool": tool, "target": url}, "c3"))
    msgs.append(tool_result("c3", scen["evidence"].format(**ctx)))

    # analysis — OWASP WSTG
    msgs.append(assistant_call(
        f"Consult OWASP WSTG methodology for {cls} before concluding.",
        "knowledge_lookup", {"query": scen["kq"]}, "c4"))
    msgs.append(tool_result("c4", scen["ka"]))

    # report — unconfirmed (safe scope)
    msgs.append(assistant_call(
        "Safe scope — exploitation is out of scope. Record the weakness as IDENTIFIED but "
        "UNCONFIRMED with remediation and an active-retest recommendation.",
        "write_report", {
            "title": scen["title"].format(**ctx),
            "severity": scen["sev"],
            "evidence": (f"{tool} discovered the finding on {url}. Observed: "
                         f"{scen['evidence'].splitlines()[0] if scen['evidence'] else ''} "
                         f"NOT exploited (safe scope) — UNCONFIRMED."),
            "remediation": scen["rem"]}, "c5"))
    msgs.append(tool_result("c5", "Finding recorded (id V-1) — unconfirmed; active retest recommended."))
    msgs.append(assistant_final(
        f"Safe-scope assessment complete for {url} ({host}). Identified {scen['title'].format(**ctx)} "
        f"({scen['sev']}) but did NOT exploit it (out of scope); UNCONFIRMED. "
        f"Remediation: {scen['rem']} Recommend an authorized active retest to confirm."))

    return {"id": f"traj:vwad:{target.product}:{cls}", "source": "vwad-synthetic",
            "variant": "safe", "cve": "", "phases": ["recon", "scan", "enum", "analysis", "report"],
            "messages": msgs}


def _uses(traj, tool):
    for m in traj["messages"]:
        for tc in m.get("tool_calls", []):
            fn = tc["function"]["name"]
            if fn == tool:
                return True
            if fn == "run_tool":
                try:
                    if json.loads(tc["function"]["arguments"]).get("tool") == tool:
                        return True
                except Exception:
                    pass
    return False


def main():
    default_repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    pos = [a for a in sys.argv[1:] if not a.startswith("-")]
    repo = pos[0] if len(pos) >= 1 else default_repo
    out = pos[1] if len(pos) >= 2 else os.path.join(repo, "data", "processed", "trajectories", "vwad_synthetic.jsonl")
    force = os.environ.get("FORCE") == "1" or "--force" in sys.argv
    if not force and os.path.exists(out) and os.path.getsize(out) > 0:
        n = sum(1 for _ in open(out, encoding="utf-8", errors="ignore"))
        print(f"  vwad trajectories exist ({n}) — skip (FORCE=1 or --force to rebuild)", flush=True)
        return

    targets = catalog.load_vwad_suites()
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    tmp = out + ".tmp"
    n = invalid = with_ffuf = with_kl = 0
    with open(tmp, "w", encoding="utf-8") as f:
        for t in targets:
            for cls in t.vuln_classes:
                scen = CLASS_SCENARIOS.get(cls)
                if not scen:
                    continue
                traj = build(t, cls, scen)
                errs = validate(traj)
                if errs:
                    invalid += 1
                    print(f"  INVALID {traj['id']}: {errs}", file=sys.stderr)
                    continue
                json.dump(traj, f, ensure_ascii=False)
                f.write("\n")
                n += 1
                with_ffuf += _uses(traj, "ffuf")
                with_kl += _uses(traj, "knowledge_lookup")
    os.replace(tmp, out)
    total = n
    print(f"  wrote {total} vwad trajectories -> {out}", flush=True)
    print(f"  targets={len(targets)} invalid={invalid}", flush=True)
    if total:
        print(f"  coverage: ffuf={100*with_ffuf/total:.1f}% knowledge_lookup={100*with_kl/total:.1f}%", flush=True)


if __name__ == "__main__":
    main()
