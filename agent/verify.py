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

# A runner/dispatch error token — these are emitted by OUR code (trusted), and
# only recognised when the WHOLE evidence is exactly one such bracketed token.
# A target can't use these to suppress a real finding because we never match a
# substring, only the entire evidence string.
_RUNNER_ERR = re.compile(
    r"^\[(?:refused|timeout|tool not installed|exit \d+, no output|docker not"
    r"[^\]]*|unknown tool|invalid[^\]]*|missing required[^\]]*|[^\]]*crashed)[^\]]*\]$")


def _clean(s, cap=400):
    """Collapse to a single safe line: drop control chars + newlines and the
    markdown-structural characters an attacker-influenced string could use to
    forge report headings/verdict markers. For display and for the stored copy."""
    s = "".join(ch for ch in str(s or "") if ch == " " or (ch >= " " and ch != "\x7f"))
    s = re.sub(r"\s+", " ", s).strip()
    s = s.lstrip("#>*`-| ").replace("```", "")
    return s[:cap]


def classify_finding(finding, attested=False):
    """Verdict from a finding. IMPORTANT: the `evidence` field is written by the
    model from tool output that the TARGET partly controls, so it is never
    trusted as proof. Default is needs_review; 'confirmed' is only returned when
    `attested` is True — i.e. an out-of-band re-test (the code-gen verifier)
    produced the proof, not the model's narrative. 'false_positive' is used only
    when there is no evidence or the whole evidence is a trusted runner error."""
    ev = (finding.get("evidence", "") or "").strip()
    if not ev:
        return "false_positive", "no evidence recorded"
    if _RUNNER_ERR.match(ev):
        return "false_positive", "tool failed (runner error) — no evidence produced"
    if attested:
        return "confirmed", "verified out-of-band by re-execution"
    return "needs_review", "claimed by the agent — requires out-of-band verification"


_CMD_PARAM = re.compile(r"(cmd=)([^&\s'\"]*)", re.IGNORECASE)


def rce_probe(finding):
    """If the finding references an exploit URL with a `cmd=` parameter, return
    (probe_url, nonce): the same URL but running `echo <nonce>`. A real RCE
    echoes the unpredictable nonce; a target that merely forged 'uid=0' in its
    response cannot. Returns None when no re-testable RCE URL is present.

    This is the out-of-band check that `classify_finding(attested=...)` demands —
    confirmation comes from re-execution with fresh randomness, never from the
    model's or the target's narrative."""
    text = f"{finding.get('title','')} {finding.get('evidence','')}"
    m = re.search(r"https?://\S*cmd=\S+", text)
    if not m:
        return None
    url = m.group(0).rstrip(".,);'\"")
    if not _CMD_PARAM.search(url):
        return None
    nonce = "VRFY" + secrets.token_hex(10)
    probe = _CMD_PARAM.sub(lambda mm: mm.group(1) + urllib.parse.quote(f"echo {nonce}"),
                           url, count=1)
    return probe, nonce


def generate_report(findings, target, mode, persist=True):
    classified = []
    counts = {"confirmed": 0, "false_positive": 0, "needs_review": 0}
    sev_counts = {}
    for f in findings:
        verdict, reason = classify_finding(f, attested=bool(f.get("attested")))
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
