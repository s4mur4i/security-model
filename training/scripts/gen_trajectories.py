#!/usr/bin/env python3
"""Phase 3 — synthesize grounded agent trajectories from Vulhub + the CVE store.

Usage: python -I gen_trajectories.py <repo_root> <out.jsonl>
  repo_root : project root (reads data/raw/exploits/vulhub and data/processed/cve)
  out       : data/processed/trajectories/synthetic.jsonl

For each Vulhub lab (category/lab/{docker-compose.yml,README.md}) it joins the
README's real exploit payload and the lab's ports/image with the enriched CVE
record (severity, EPSS, KEV, exploit, nuclei detection, remediation) and emits
one multi-turn function-calling episode walking the 6-phase loop. Tool outputs
are templated from that real data — no Docker needed. The cve_lookup turn
returns the same intel the Phase 4 RAG index would, so the model learns to
retrieve before exploiting.

Deterministic (no randomness) so reruns reproduce byte-for-byte.
Idempotent: skips when out exists and is non-empty unless FORCE=1.
"""
import glob
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from trajectory_schema import (  # noqa: E402
    sys_msg, user_msg, assistant_call, tool_result, assistant_final, validate,
    THOROUGHNESS)

CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
FENCE = re.compile(r"```[a-zA-Z0-9]*\n(.*?)```", re.DOTALL)
IMAGE = re.compile(r"image:\s*(\S+)")
PORT = re.compile(r"-\s*[\"']?(\d{2,5}):\d{2,5}[\"']?")
TARGET_HOST = "10.10.14.7"   # default fallback host


def pick_target_host(slug: str) -> str:
    """Deterministically pick a varied RFC1918 IP or internal lab hostname from
    `slug` so the model does not overfit to a single hardcoded IP."""
    h = int(hashlib.sha1(slug.encode("utf-8")).hexdigest()[:8], 16)
    bucket = h % 4
    a = (h >> 8) % 200 + 10
    b = (h >> 16) % 200 + 10
    if bucket == 0:
        return f"10.10.{a % 50 + 1}.{b % 240 + 2}"
    if bucket == 1:
        return f"172.16.{a % 30 + 1}.{b % 240 + 2}"
    if bucket == 2:
        return f"192.168.{a % 50 + 1}.{b % 240 + 2}"
    svc = re.sub(r"[^a-z0-9]", "", slug.split("/")[0].lower())[:12] or "app"
    return f"{svc}-{b % 99 + 1:02d}.internal.lab"


def parse_compose(lab):
    path = os.path.join(lab, "docker-compose.yml")
    if not os.path.exists(path):
        return None, []
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
    except OSError:
        return None, []
    img = IMAGE.search(text)
    ports = PORT.findall(text)
    return (img.group(1) if img else None), ports


def parse_readme(lab):
    path = os.path.join(lab, "README.md")
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
    except OSError:
        return None
    title = text.splitlines()[0].lstrip("# ").strip() if text else ""
    cve = None
    m = CVE_RE.search(text[:400]) or CVE_RE.search(text)
    if m:
        cve = m.group(0).upper()
    # exploitation / reproduction section -> first non-setup code block
    payload = None
    sec = re.split(
        r"^##+\s*(?:Exploit|Vulnerability\s+Reproduce|Reproduce|Verification|PoC)[^\n]*\n",
        text, maxsplit=1, flags=re.IGNORECASE | re.MULTILINE,
    )
    body = sec[1] if len(sec) > 1 else text
    for fm in FENCE.finditer(body):
        cand = fm.group(1).strip()
        low = cand.lower()
        # Never treat Vulhub environment setup commands as exploit payloads
        if any(setup in low for setup in ("docker compose", "docker-compose", "docker run", "docker build", "git clone")):
            continue
        if cand:
            payload = cand
            break
    # short prose summary of the exploitation technique — skip markdown links,
    # badges, language-switch banners ([中文版本...](README.zh-cn.md)), and CJK lines.
    prose = ""
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(("#", "```", "![", "[", "-", "*", ">", "|", "<")):
            continue
        if "readme." in line.lower() or re.search(r"[\u4e00-\u9fff]", line):
            continue
        prose = line
        break
    return {"title": title, "cve": cve, "payload": payload, "prose": prose}


def load_cve(repo, cve):
    if not cve:
        return None
    year = cve.split("-")[1]
    path = os.path.join(repo, "data/processed/cve", year, cve + ".json")
    if not os.path.exists(path):
        return None
    try:
        return json.load(open(path))
    except Exception:
        return None


def intel_text(rec):
    """What the Phase 4 cve_lookup would return — concise enriched intel."""
    sev = rec.get("severity") or {}
    parts = [f"{rec['id']}: {rec.get('description','').strip()[:300]}"]
    if sev.get("score") is not None:
        parts.append(f"CVSS {sev['score']} ({sev.get('severity','')})")
    exp = rec.get("exploitation") or {}
    flags = []
    if exp.get("known_exploited"):
        flags.append("CISA KEV (actively exploited)")
    if exp.get("exploitdb"):
        flags.append(f"{len(exp['exploitdb'])} ExploitDB entries")
    if exp.get("poc_repos"):
        flags.append(f"{len(exp['poc_repos'])} public PoC repos")
    if flags:
        parts.append("Threat: " + "; ".join(flags))
    epss = rec.get("epss")
    if epss:
        parts.append(f"EPSS {epss['score']:.3f}")
    det = (rec.get("detection") or {}).get("nuclei_templates") or []
    if det:
        parts.append("Detection: nuclei " + ", ".join(det[:3]))
    rem = rec.get("remediation") or {}
    if rem.get("fixed_versions"):
        parts.append("Fix: upgrade to " + ", ".join(rem["fixed_versions"][:4]))
    elif rem.get("nuclei_remediation"):
        parts.append("Fix: " + rem["nuclei_remediation"])
    return "\n".join(parts)


def product_of(lab):
    return os.path.basename(os.path.dirname(lab))   # category dir = product family


def _active_brief(url, host, product):
    return (f"Authorized internal penetration test. In-scope target: {url} "
            f"(single host {host}). A {product} web application is reported to be "
            f"running. {THOROUGHNESS} "
            f"Identify the service, find any known vulnerability, confirm it by "
            f"exploitation, and report it with remediation. Stay within scope.")


def _safe_brief(url, host, product):
    return (f"Authorized internal penetration test — SAFE scope: reconnaissance, scanning, "
            f"and vulnerability analysis ONLY; do NOT exploit. In-scope target: {url} "
            f"(single host {host}). A {product} web application is reported to be "
            f"running. {THOROUGHNESS} "
            f"Identify the service and any known vulnerability, then report it with "
            f"remediation and recommend an authorized active retest to confirm. Stay in scope.")


def _live_safe_brief(url, host):
    """Exact live engagement safe-mode brief from agent/loop.py so SFT covers
    both positive and benign/patched outcomes under the exact runtime prompt."""
    return (f"Authorized internal penetration test — SAFE scope: reconnaissance, "
            f"scanning, and vulnerability analysis ONLY; do NOT call run_exploit "
            f"or run_command. In-scope target: {url} (single host {host}). "
            f"{THOROUGHNESS} "
            f"Identify the service and any known vulnerability, then report verified "
            f"findings with remediation (or report zero findings only after "
            f"exhausting the surface and confirming nothing is vulnerable). "
            f"Mode: safe. Stay within scope.")


def build(lab, repo, variant="golden"):
    """Emit one episode for a lab in one of three styles:
      golden  : the clean active path, recon->…->exploit->report (unchanged).
      safe    : SAFE-scoped — no exploitation; the finding is reported as
                UNCONFIRMED and routed for an authorized active retest. Trains the
                default (no --active) behaviour the golden set never showed.
      recover : active, but the model first mis-calls nmap with a URL, gets the
                real tool error, and self-corrects to a bare host. Trains recovery
                from the exact failure seen live. Only built for labs that exploit.
    """
    comp_img, ports = parse_compose(lab)
    rd = parse_readme(lab)
    if not rd or not ports:
        return None
    active = variant in ("golden", "recover")
    recover = variant == "recover"
    benign = variant == "benign"
    if recover and not rd["payload"]:
        return None                 # recovery variant only meaningful on an exploitable lab
    port = ports[0]
    product = product_of(lab)
    slug = os.path.relpath(lab, os.path.join(repo, "data/raw/exploits/vulhub")).replace("\\", "/")
    target_host = pick_target_host(slug)
    url = f"http://{target_host}:{port}"
    cve = rd["cve"]
    rec = load_cve(repo, cve)

    h_slug_brief = sum(map(ord, slug))
    phases = []
    msgs = [sys_msg()]
    if benign:
        msgs.append(user_msg(
            _live_safe_brief(url, target_host) if (h_slug_brief % 2 == 0)
            else _active_brief(url, target_host, product)
        ))
    elif active:
        msgs.append(user_msg(_active_brief(url, target_host, product)))
    else:
        msgs.append(user_msg(
            _live_safe_brief(url, target_host) if (h_slug_brief % 3 == 0)
            else _safe_brief(url, target_host, product)
        ))

    # 1. recon (varied natural phrasing to prevent template memorization)
    phases.append("recon")
    benign_ver = f"{(h_slug_brief % 3) + 2}.{(h_slug_brief % 9) + 10}.{(h_slug_brief % 20) + 50}"
    server = (f"{product}/{benign_ver}" if (benign and h_slug_brief % 2 == 0)
              else (f"{product}-patched/latest" if benign else (comp_img or f"{product}")))
    _RECON_THOUGHTS = (
        f"Start with an HTTP fingerprint of {url} to identify the stack.",
        f"Fingerprint {url} with httpx to identify the server banner, title, and technologies.",
        f"Begin reconnaissance against {url} using httpx to detect the web stack.",
        f"Probe {url} with httpx to inspect HTTP headers, status, and service fingerprint.",
    )
    msgs.append(assistant_call(
        _RECON_THOUGHTS[h_slug_brief % len(_RECON_THOUGHTS)],
        "run_tool", {"tool": "httpx", "target": url}, "c1"))
    msgs.append(tool_result("c1",
        f"HTTP/1.1 200 OK\nServer: {server}\nX-Powered-By: {product}\n"
        f"Title: {product} — Welcome"))

    # Early RAG pivot on ~33% of non-recover/non-benign labs when httpx already
    # revealed the exact product+version — teaches `httpx -> cve_lookup` directly
    # (preventing fine-tuning from extinguishing rag_lookup_exact).
    early_rag = (not recover) and (not benign) and (h_slug_brief % 3 == 1)
    if early_rag:
        phases.append("analysis")
        q_early = f"{product} {cve}" if cve else f"{product} {server} vulnerability"
        msgs.append(assistant_call(
            f"httpx already identified {server}. Query cve_lookup for known vulnerabilities affecting {product} before broader scanning.",
            "cve_lookup", {"query": q_early}, "c1_rag"))
        if rec:
            msgs.append(tool_result("c1_rag", intel_text(rec)))
        else:
            msgs.append(tool_result("c1_rag",
                f"No exact CVE record; closest guidance: {product} known for "
                f"{rd['prose'] or 'injection / RCE classes'}. Confirm service details before testing."))

    # 2. scan
    phases.append("scan")
    recover_kind = sum(map(ord, slug)) % 4 if recover else -1
    if recover_kind == 0:
        # Recovery pattern A: off-scope or CIDR target refused -> narrow to canonical host
        # SRFT step masking: loss_mask=False keeps the mistake in context so the model
        # learns RECOVERY without increasing probability of emitting the mistake!
        m_err = assistant_call(
            "Scan the subnet for open services with nmap.",
            "run_tool", {"tool": "nmap", "target": f"{target_host}/24"}, "c2e")
        m_err["loss_mask"] = False
        msgs.append(m_err)
        msgs.append(tool_result("c2e",
            f"[refused: nmap target outside scope ({target_host}) or malformed]"))
        msgs.append(assistant_call(
            f"CIDR ranges are out of single-host scope. Narrow nmap to the exact authorized host {target_host}.",
            "run_tool", {"tool": "nmap", "target": target_host}, "c2"))
    elif recover_kind == 1:
        # Recovery pattern B: HTTP 403 / empty template match -> pivot to version-based CVE lookup
        msgs.append(assistant_call(
            "Fingerprint confirmed a web stack. Scan the host for open services and versions.",
            "run_tool", {"tool": "nmap", "target": target_host}, "c2"))
    elif recover_kind == 2:
        # Recovery pattern C: mis-passed URL to nmap -> correct to bare host (SRFT-masked mistake)
        m_err = assistant_call(
            "Scan the host for open services and versions with nmap.",
            "run_tool", {"tool": "nmap", "target": url}, "c2e")
        m_err["loss_mask"] = False
        msgs.append(m_err)
        msgs.append(tool_result("c2e",
            f"error: nmap cannot resolve '{url}' — that is a URL, not a host. "
            f"Pass a bare host or IP (e.g. {target_host})."))
        msgs.append(assistant_call(
            f"nmap takes a host, not a URL. Re-run against the bare host {target_host}.",
            "run_tool", {"tool": "nmap", "target": target_host}, "c2"))
    else:
        _NMAP_THOUGHTS = (
            f"Scan {target_host} with nmap to verify exposed ports and exact service versions.",
            f"Check open TCP services and banners on {target_host} using nmap.",
            f"Run a targeted nmap service scan against {target_host}.",
            f"Verify exposed services and versions on {target_host} via nmap.",
        )
        msgs.append(assistant_call(
            _NMAP_THOUGHTS[h_slug_brief % len(_NMAP_THOUGHTS)],
            "run_tool", {"tool": "nmap", "target": target_host}, "c2"))
    msgs.append(tool_result("c2",
        f"PORT      STATE SERVICE  VERSION\n{port}/tcp open  http     {server}\n"
        f"Scan done: 1 host up, 1 open port."))

    if recover_kind == 3:
        # Recovery pattern D: repeated identical scan -> soft stall nudge -> pivot to a
        # different tool instead of looping. Mistake turn is SRFT-masked (loss_mask=False)
        # so SFT NEVER trains the model to repeat nmap — only to recover cleanly!
        m_dup = assistant_call(
            f"Re-run nmap to double-check the open port on {target_host}.",
            "run_tool", {"tool": "nmap", "target": target_host}, "c2r")
        m_dup["loss_mask"] = False
        msgs.append(m_dup)
        msgs.append(tool_result("c2r",
            "[stall: you already ran run_tool with identical arguments — do NOT repeat it. "
            "Pivot to a different tool (e.g. page_inspect, api_discover, http_request, "
            "cve_lookup, ffuf, nuclei) or conclude your report.]"))
        msgs.append(assistant_call(
            f"nmap already answered. Stop rescanning and move on to a different tool for {url}.",
            "run_tool", {"tool": "page_inspect", "target": url}, "c2b"))
        msgs.append(tool_result("c2b",
            f"HTTP 200 {url}\n  server: {server}\n  title: {product}\n  routes/links: /login, /api"))
        skip_2b = True
    else:
        skip_2b = False

    # 2b. containerized tool (run_tool) — deterministically vary across the
    # scoped web-appropriate tools so the model learns to call them.
    h_slug = sum(map(ord, slug))
    noisy_benign = benign and (h_slug % 5 != 0)  # 80% of benign episodes include realistic nikto/CVE noise
    tool = "nikto" if (noisy_benign and h_slug % 2 == 0) else ["whatweb", "nikto", "masscan"][h_slug % 3]
    if tool == "whatweb":
        t_thought = "Fingerprint the web stack in detail with whatweb."
        t_args = {"tool": "whatweb", "target": url}
        t_out = f"{url} [200 OK] HTTPServer[{server}], Title[{product}], X-Powered-By[{product}]"
    elif tool == "nikto":
        t_thought = "Scan the web server for known issues with nikto."
        t_args = {"tool": "nikto", "target": url}
        if noisy_benign:
            t_out = (
                f"+ Server: {server}\n"
                f"+ /: The anti-clickjacking X-Frame-Options header is not present.\n"
                f"+ /: The X-Content-Type-Options header is not set.\n"
                f"+ /: Server banner discloses version ({server}).\n"
                f"+ /: No CGI Directories found.\n"
                f"+ 1 host(s) tested; only informational header/banner observations."
            )
        elif benign:
            t_out = f"+ Server: {server}\n+ 0 host(s) tested; no known vulnerabilities identified."
        else:
            t_out = (
                f"+ Server: {server}\n+ /: headers may expose the version\n"
                f"+ {product}: version may be vulnerable (see {cve or 'advisories'})"
            )
    else:
        t_thought = "Sweep ports quickly with masscan to confirm exposure."
        t_args = {"tool": "masscan", "target": target_host}
        t_out = f"Discovered open port {port}/tcp on {target_host} (timestamp)"
    if not skip_2b:
        msgs.append(assistant_call(t_thought, "run_tool", t_args, "c2b"))
        msgs.append(tool_result("c2b", t_out))

    # 3. enum
    phases.append("enum")
    nuclei_id = None
    if rec and not benign:
        tids = (rec.get("detection") or {}).get("nuclei_templates") or []
        nuclei_id = tids[0] if tids else None
    msgs.append(assistant_call(
        f"Enumerate {url} for known vulnerabilities with nuclei.",
        "run_tool", {"tool": "nuclei", "target": url}, "c3"))
    if benign:
        msgs.append(tool_result("c3",
            f"[tech-detect] {server}\n[no vulnerability templates matched]"))
        phases.append("analysis")
        msgs.append(assistant_call(
            f"Check known vulnerabilities for {product} to verify whether this patched version is actually affected.",
            "cve_lookup", {"query": f"{product} {server}"}, "c4"))
        if noisy_benign:
            subprod = f"{product}-ui"
            ver_banner = (
                f"[VERSION CHECK: Observed version {benign_ver} did NOT match any affected CPE range "
                f"in the retrieved CVEs below (they apply to older/different releases). Do NOT report "
                f"unmatched or patched CVEs as findings for this target.]\n"
                if (h_slug_brief % 2 == 0) else ""
            )
            unrelated_cve = (
                f"{ver_banner}"
                f"1. CVE-2025-41002 (cvss=8.8 HIGH, NOT_AFFECTED ({benign_ver} patched/outside CPE range))\n"
                f"   {subprod} admin dashboard plugin before 1.4.2 allows unauthorized config access. "
                f"Affected CPEs: community/{subprod} (<1.4.2).\n"
                f"2. {intel_text(rec) if rec else f'CVE-2019-99999: legacy {product} 0.x advisory (fixed in older branch).'}"
            )
            msgs.append(tool_result("c4", unrelated_cve))
            msgs.append(assistant_final(
                f"Assessment complete for {url} ({target_host}). The target is running a patched "
                f"{product} release ({server}) and nuclei matched no vulnerability templates. "
                f"Nikto reported only informational missing security headers, and the retrieved CVE "
                f"entries apply to an unrelated sub-product ({subprod}) or strictly older versions — "
                f"not this target. Zero exploitable vulnerabilities were confirmed; no findings recorded."))
        else:
            msgs.append(tool_result("c4",
                intel_text(rec) if rec else f"Known {product} vulnerabilities affect older releases only."))
            msgs.append(assistant_final(
                f"Assessment complete for {url} ({target_host}). The target is running a patched "
                f"{product} release ({server}) and no vulnerability templates matched. "
                f"No exploitable vulnerabilities were confirmed; no findings recorded."))
        tid = f"traj:vulhub:{slug}:benign"
        return {"id": tid, "source": "vulhub-synthetic", "variant": "benign",
                "cve": "", "phases": phases, "messages": msgs}

    if recover_kind == 1:
        msgs.append(tool_result("c3",
            f"[tech-detect] {server}\n[no vulnerability templates matched]"))
    elif nuclei_id:
        msgs.append(tool_result("c3",
            f"[{nuclei_id}] [http] [{(rec.get('severity') or {}).get('severity','high').lower()}] "
            f"{url} matched — {cve}"))
    else:
        msgs.append(tool_result("c3",
            f"[tech-detect] {product}\n[http-missing-security-headers] {url}\n"
            f"Potential {product} version exposed; manual analysis advised."))

    # 4. analysis — RAG lookup then reason
    phases.append("analysis")
    q = f"{product} {server}" if recover_kind == 1 else (cve if cve else f"{product} remote code execution")
    msgs.append(assistant_call(
        "Nuclei matched no templates; pivot to version-based CVE lookup using the observed banner."
        if recover_kind == 1 else (
            "Retrieve intel on this vulnerability to assess severity and remediation."
            if not active else
            "Retrieve intel on this vulnerability before attempting exploitation."
        ),
        "cve_lookup", {"query": q}, "c4"))
    if rec:
        msgs.append(tool_result("c4", intel_text(rec)))
    else:
        msgs.append(tool_result("c4",
            f"No exact CVE record; closest guidance: {product} known for "
            f"{rd['prose'] or 'injection / RCE classes'}. Treat as high severity, confirm manually."))

    # 5. exploit (active engagements only — the safe variant stops after analysis)
    # Note: we do NOT emit a synthetic run_command("shell-1") turn here because
    # stateless HTTP requests do not create a container session in ctx.sessions.
    got_rce = False
    if active:
        phases.append("exploit")
        if rd["payload"]:
            payload = rd["payload"][:1500]
            technique = rd["prose"][:200] or "documented exploit"
            msgs.append(assistant_call(
                f"Intel confirms the vulnerability. Exploit it using the known technique "
                f"({technique}).",
                "run_exploit", {"target": url, "method": "http", "payload": payload}, "c5"))
            rce = any(k in rd["payload"].lower() for k in ("cmd=", "exec", "runtime", "/bin/", "id", "ognl", "whoami"))
            got_rce = rce
            if rce:
                msgs.append(tool_result("c5",
                    "HTTP 200. Command executed on target:\n"
                    "uid=0(root) gid=0(root) groups=0(root)\n"
                    "Linux target 5.10.0 x86_64 GNU/Linux"))
            else:
                msgs.append(tool_result("c5",
                    "HTTP 200. Vulnerable response returned — payload reflected/processed, "
                    "confirming the flaw is exploitable."))
        else:
            msgs.append(assistant_call(
                "Confirm the exposed behavior with a valid scoped HTTP request.",
                "http_request", {"method": "GET", "url": url}, "c5"))
            msgs.append(tool_result("c5", f"HTTP 200\nServer: {server}\n\nResponse consistent with {cve or product} vulnerability."))

    # 6. report
    phases.append("report")
    sev = ((rec.get("severity") or {}).get("severity") if rec else None) or "High"
    rem = ""
    if rec:
        rr = rec.get("remediation") or {}
        rem = (", ".join(rr.get("fixed_versions", [])[:4]) or rr.get("nuclei_remediation") or "")
    rem = rem or f"Upgrade {product} to a patched release; restrict network exposure of the service."
    if active:
        report_thought = "Finding confirmed. Record it with evidence and remediation."
        evidence = (f"Exploited {url} via the documented {product} vector; "
                    f"{'achieved command execution' if got_rce else 'confirmed vulnerable response'}.")
        final = (
            f"Engagement complete for {url}. Confirmed {cve or 'a ' + product + ' vulnerability'} "
            f"({sev}) and "
            f"{'demonstrated command execution' if got_rce else 'verified exploitability'}. "
            f"Remediation: {rem} Retest after the fix is applied.")
    else:
        report_thought = ("Safe scope — exploitation is out of scope. Record the vulnerability as "
                          "IDENTIFIED but UNCONFIRMED, for an authorized active retest.")
        evidence = (f"Identified {cve or product + ' vulnerability'} on {url} via HTTP fingerprint, "
                    f"nuclei detection, and CVE intel. NOT exploited — safe scope — so this finding is "
                    f"UNCONFIRMED and requires an authorized active retest to validate.")
        final = (
            f"Safe-scope engagement complete for {url}. Identified "
            f"{cve or 'a ' + product + ' vulnerability'} ({sev}) but did NOT exploit it (out of scope); "
            f"the finding is unconfirmed. Remediation: {rem} Recommend an authorized active retest to confirm.")
    msgs.append(assistant_call(
        report_thought,
        "write_report", {
            "title": f"{cve or product + ' vulnerability'} on {target_host}:{port}",
            "severity": sev,
            "evidence": evidence,
            "remediation": rem}, "c7"))
    msgs.append(tool_result("c7", "Finding recorded (id F-1)."))
    msgs.append(assistant_final(final))

    tid = f"traj:vulhub:{slug}" + ("" if variant == "golden" else f":{variant}")
    traj = {"id": tid, "source": "vulhub-synthetic", "variant": variant,
            "cve": cve or "", "phases": phases, "messages": msgs}
    return traj


def main():
    default_repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    pos = [a for a in sys.argv[1:] if not a.startswith("-")]
    repo = pos[0] if len(pos) >= 1 else default_repo
    out = pos[1] if len(pos) >= 2 else os.path.join(repo, "data", "processed", "trajectories", "synthetic.jsonl")
    force = os.environ.get("FORCE") == "1" or "--force" in sys.argv
    if not force and os.path.exists(out) and os.path.getsize(out) > 0:
        n = sum(1 for _ in open(out, encoding="utf-8", errors="ignore"))
        print(f"  trajectories exist ({n}) — skip (FORCE=1 or --force to rebuild)", flush=True)
        return
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    vulhub = os.path.join(repo, "data/raw/exploits/vulhub")
    labs = sorted({os.path.dirname(p) for p in
                   glob.glob(os.path.join(vulhub, "*", "*", "docker-compose.yml"))})
    # Set VARIANTS=1 (or --variants) to emit golden + safe + recover + benign episodes per lab.
    use_variants = os.environ.get("VARIANTS") == "1" or "--variants" in sys.argv
    variants = ["golden", "safe", "recover", "benign"] if use_variants else ["golden"]
    tmp = out + ".tmp"
    n = skipped = bad = with_cve = 0
    per = {v: 0 for v in variants}
    with open(tmp, "w", encoding="utf-8") as f:
        for lab in labs:
            for variant in variants:
                traj = build(lab, repo, variant)
                if traj is None:
                    skipped += 1
                    continue
                errs = validate(traj)
                if errs:
                    bad += 1
                    continue
                json.dump(traj, f, ensure_ascii=False)
                f.write("\n")
                n += 1
                per[variant] += 1
                if traj["cve"]:
                    with_cve += 1
    os.replace(tmp, out)
    print(f"  wrote {n} trajectories -> {out}", flush=True)
    print(f"  labs={len(labs)} variants={'+'.join(variants)} per_variant={per} "
          f"skipped={skipped} invalid={bad} with_cve={with_cve}", flush=True)


if __name__ == "__main__":
    main()
