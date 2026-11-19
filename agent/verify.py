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
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEEDBACK = os.path.join(REPO, "feedback")

# Concrete proof of code execution / data access — real compromise.
_STRONG = [
    r"uid=\d+\(", r"\bgid=\d+", r"root:.*:0:0:", r"/etc/passwd",
    r"/bin/(?:ba)?sh\b", r"\b[0-9a-f]{32}\b.*(?:reflected|echoed)",
    r"command executed", r"groups=\d+\(",
]
# The tool didn't actually run or returned nothing.
_FAILED = [
    r"^\[refused", r"^\[timeout", r"^\[tool not installed", r"^\[exit \d+, no output",
    r"^\[docker not", r"no output", r"\bconnection refused\b",
]
# Plausible but unproven language.
_WEAK = [
    "may be vulnerable", "potentially", "could be", "version may", "appears to",
    "possible", "might be", "likely vulnerable", "manual analysis", "advised",
]


def classify_finding(finding):
    ev = (finding.get("evidence", "") or "").strip()
    low = ev.lower()
    if not ev:
        return "false_positive", "no evidence recorded"
    if any(re.search(p, low, re.MULTILINE) for p in _STRONG):
        return "confirmed", "evidence shows concrete command execution / data access"
    if any(re.search(p, low, re.MULTILINE) for p in _FAILED):
        return "false_positive", "tool failed or returned no evidence"
    if any(w in low for w in _WEAK):
        return "needs_review", "plausible but unproven — speculative evidence"
    return "needs_review", "no concrete proof of exploitation in evidence"


def generate_report(findings, target, mode, persist=True):
    classified = []
    counts = {"confirmed": 0, "false_positive": 0, "needs_review": 0}
    sev_counts = {}
    for f in findings:
        verdict, reason = classify_finding(f)
        counts[verdict] += 1
        sev = (f.get("severity") or "unknown").lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        classified.append({**f, "verdict": verdict, "verdict_reason": reason})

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
