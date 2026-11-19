#!/usr/bin/env python3
"""Phase 6/7 — finding verification + structured report.

The agent's write_report records what it *claims* it found. This module decides
whether each finding is actually supported by its evidence, and renders a
structured engagement report. That cuts false positives and produces the signal
Phase 8 (self-improving loop) trains on.

classify_finding(finding) -> (verdict, reason)
  confirmed      : evidence shows concrete compromise (command output, file
                   contents, a reflected proof) — exploitation really happened.
  false_positive : the tool failed or there is no evidence at all.
  needs_review   : a plausible but unproven claim (a detector matched, an HTTP
                   200, "may be vulnerable") — a human or a code-gen verifier
                   should confirm.

generate_report(findings, target, mode) -> dict
  summary counts (by verdict + severity) plus the classified findings; write it
  to feedback/reports/ and route each finding to feedback/{confirmed,
  false_positives,needs_review}/ for Phase 8.
"""
import json
import os
import re
import secrets
import time
import urllib.parse

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEEDBACK = os.path.join(REPO, "feedback")

def _clean(s, cap=400):
    """Collapse to a single safe line: drop control chars + newlines and the
    markdown-structural characters an attacker-influenced string could use to
    forge report headings/verdict markers. For display and for the stored copy."""
    s = "".join(ch for ch in str(s or "") if ch == " " or (ch >= " " and ch != "\x7f"))
    s = re.sub(r"\s+", " ", s).strip()
    s = s.lstrip("#>*`-| ").replace("```", "")
    return s[:cap]


def classify_finding(finding, attested=False):
    """Verdict from a finding. No verdict is ever derived from the free-text
    `evidence` (it is model-authored from target-controlled output, so it can
    forge proof OR forge a failure marker to suppress a real finding):
      - confirmed      : ONLY when `attested` is True — set by the trusted
                         out-of-band verifier (nonce re-test), never from finding data.
      - false_positive : ONLY when there is literally no evidence.
      - needs_review   : everything else (default), until a verifier attests it.
    `attested` MUST be passed by the caller from the verifier channel, not read
    from the finding dict (which the model controls)."""
    ev = (finding.get("evidence", "") or "").strip()
    if attested:
        return "confirmed", "verified out-of-band by nonce re-execution"
    if not ev:
        return "false_positive", "no evidence recorded"
    return "needs_review", "claimed by the agent — requires out-of-band verification"


_CMD_PARAM = re.compile(r"(cmd=)([^&\s'\"]*)", re.IGNORECASE)


def rce_probe(finding):
    """If the finding references an exploit URL with a `cmd=` parameter, return
    (probe_url, expected): the same URL but running `expr <a> * <b>` with random
    factors, and the product `<a*b>` as a string.

    Why a computed transform, not an echoed token: the probe is SENT to the
    target, so a mere reflector (a page that echoes the request/URL) would
    contain any token we supplied — reflection is not execution. Only a host that
    actually RUNS the command produces the product of two fresh random numbers,
    which it cannot have reflected. `expr` is a binary, so this works even when
    the RCE uses Runtime.exec() with no shell (args split on whitespace; '*'
    reaches expr literally and is evaluated as multiply).

    Returns None when no re-testable cmd= RCE URL is present."""
    text = f"{finding.get('title','')} {finding.get('evidence','')}"
    m = re.search(r"https?://\S*cmd=\S+", text)
    if not m:
        return None
    url = m.group(0).rstrip(".,);'\"")
    if not _CMD_PARAM.search(url):
        return None
    a = secrets.randbelow(9000) + 1000
    b = secrets.randbelow(9000) + 1000
    expected = str(a * b)                       # 7–8 digit product; not in the request
    cmd = urllib.parse.quote(f"expr {a} * {b}")
    probe = _CMD_PARAM.sub(lambda mm: mm.group(1) + cmd, url, count=1)
    return probe, expected


def attested_by_probe(probe_url, expected, result):
    """True only if `expected` (the product) appears in the command OUTPUT — i.e.
    after removing any verbatim reflection of the request we sent — as a
    standalone number. A reflector cannot produce the product, so this is real
    execution. `result` is the trusted dispatch output of re-firing probe_url."""
    clean = (result or "").replace(probe_url, "")
    try:
        clean = clean.replace(urllib.parse.unquote(probe_url), "")
    except Exception:
        pass
    return re.search(rf"(?<!\d){re.escape(expected)}(?!\d)", clean) is not None


def generate_report(findings, target, mode, persist=True, attested_idx=frozenset()):
    """attested_idx: indices of findings the TRUSTED verifier attested (nonce
    re-test). Attestation is taken only from here — never from f['attested'],
    which the model could inject via write_report args."""
    classified = []
    counts = {"confirmed": 0, "false_positive": 0, "needs_review": 0}
    sev_counts = {}
    for i, f in enumerate(findings):
        verdict, reason = classify_finding(f, attested=(i in attested_idx))
        counts[verdict] += 1
        sev = _clean(f.get("severity") or "unknown", 24).lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        # store sanitized, strongly-shaped fields so target-controlled free text
        # can't forge verdict markers or structure downstream (report / Phase 8)
        classified.append({
            "title": _clean(f.get("title"), 160),
            "severity": sev,
            "evidence": _clean(f.get("evidence"), 500),
            "remediation": _clean(f.get("remediation"), 300),
            "target": _clean(f.get("target"), 80),
            "verdict": verdict,
            "verdict_reason": reason,
        })

    report = {
        "target": target,
        "mode": mode,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "totals": {"findings": len(findings), **counts, "by_severity": sev_counts},
        "findings": classified,
    }
    if persist:
        _persist(report, classified)
    return report


def _persist(report, classified):
    ts = time.strftime("%Y%m%d-%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", report["target"])[:40]
    rdir = os.path.join(FEEDBACK, "reports")
    os.makedirs(rdir, exist_ok=True)
    base = os.path.join(rdir, f"{safe}_{ts}")
    with open(base + ".json", "w") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    with open(base + ".md", "w") as f:
        f.write(render_markdown(report))
    # route each finding to its verdict bucket for Phase 8
    for c in classified:
        bucket = {"confirmed": "confirmed", "false_positive": "false_positives",
                  "needs_review": "needs_review"}[c["verdict"]]
        bdir = os.path.join(FEEDBACK, bucket)
        os.makedirs(bdir, exist_ok=True)
        with open(os.path.join(bdir, "findings.jsonl"), "a") as f:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    report["_report_path"] = base + ".md"


def render_markdown(report):
    t = report["totals"]
    lines = [f"# Penetration test report — {report['target']}",
             f"*Generated {report['generated']} · mode: {report['mode']}*", "",
             "## Summary",
             f"- Findings: **{t['findings']}** "
             f"(confirmed **{t['confirmed']}**, needs-review {t['needs_review']}, "
             f"false-positive {t['false_positive']})",
             f"- By severity: " + ", ".join(f"{k}: {v}" for k, v in sorted(t["by_severity"].items())),
             "", "## Findings"]
    order = {"confirmed": 0, "needs_review": 1, "false_positive": 2}
    for c in sorted(report["findings"], key=lambda x: order[x["verdict"]]):
        mark = {"confirmed": "✅ CONFIRMED", "needs_review": "⚠️ NEEDS REVIEW",
                "false_positive": "❌ FALSE POSITIVE"}[c["verdict"]]
        lines += [f"### {mark} — {c.get('title','(untitled)')[:120]}",
                  f"- Severity: {c.get('severity','?')}",
                  f"- Verdict: {c['verdict']} ({c['verdict_reason']})",
                  f"- Evidence: {(c.get('evidence','') or '')[:300]}",
                  f"- Remediation: {(c.get('remediation','') or '')[:200]}", ""]
    return "\n".join(lines)


def _main():
    # Verify a findings jsonl: python -I agent/verify.py <findings.jsonl> <target>
    import sys
    path = sys.argv[1]
    target = sys.argv[2] if len(sys.argv) > 2 else "unknown"
    findings = [json.loads(l) for l in open(path) if l.strip()]
    rep = generate_report(findings, target, "offline")
    print(render_markdown(rep))
    print(f"\n[report → {rep.get('_report_path')}]")


if __name__ == "__main__":
    _main()
