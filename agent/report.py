#!/usr/bin/env python3
"""Verified Pentest Pipeline — Code-emitted structured report & feedback routing.

Core invariant:
  `evidence` in every finding is the captured `proof_artifact` from a tool or
  proof-shape — NEVER model-authored prose. The model only narrates an optional
  executive summary over already-verified facts.
"""
import json
import os
import re
import time

import candidates as C
import verify as V

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_FEEDBACK = os.path.join(REPO_ROOT, "feedback")

_VERDICT_ORDER = {
    V.CONFIRMED_HARD: 0,
    V.CONFIRMED_OBSERVED: 1,
    V.INCONCLUSIVE: 2,
    V.SKIPPED: 3,
    V.REFUTED: 4,
}

_VERDICT_BADGE = {
    V.CONFIRMED_HARD: "CONFIRMED (HARD)",
    V.CONFIRMED_OBSERVED: "CONFIRMED (OBSERVED)",
    V.REFUTED: "REFUTED",
    V.INCONCLUSIVE: "INCONCLUSIVE",
    V.SKIPPED: "SKIPPED",
}


def build_report(records: list[C.Candidate], target: str, mode: str, summary: str = "") -> dict:
    """Build structured JSON report strictly from verified Candidate records."""
    by_verdict: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    findings = []

    for c in records:
        v = c.verdict if c.verdict in V.PIPELINE_VERDICTS else V.INCONCLUSIVE
        by_verdict[v] = by_verdict.get(v, 0) + 1
        sev = V._clean(c.severity or "unknown", 24).lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        rem = V._clean((c.enrichment or {}).get("remediation", ""), 300)
        findings.append({
            "id": c.id,
            "kind": c.kind,
            "title": V._clean(c.title, 160),
            "target": V._clean(c.target or target, 80),
            "service": V._clean(c.service, 60),
            "version": V._clean(c.version, 40),
            "cve": V._clean(c.cve, 32),
            "port": c.port,
            "severity": sev,
            "verdict": v,
            "verdict_reason": V._clean(c.verdict_reason, 200),
            "evidence": V._clean(c.proof_artifact, 500),   # captured proof artifact ONLY
            "provenance": V._clean(c.provenance, 240),
            "remediation": rem,
        })

    return {
        "target": V._clean(target, 120),
        "mode": V._clean(mode, 24),
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "summary": V._clean(summary, 1200),
        "totals": {
            "candidates": len(records),
            "by_verdict": by_verdict,
            "by_severity": by_severity,
        },
        "findings": findings,
    }


def render_markdown(report: dict) -> str:
    """Render structured report grouped by verdict (confirmed first)."""
    totals = report.get("totals") or {}
    by_v = totals.get("by_verdict") or {}
    by_s = totals.get("by_severity") or {}
    findings = report.get("findings") or []

    lines = [
        f"# Verified Penetration Test Report — {report.get('target', 'unknown')}",
        f"*Generated {report.get('generated', '')} · mode: {report.get('mode', 'safe')}*",
        "",
    ]
    if report.get("summary"):
        lines += ["## Executive Summary", report["summary"], ""]

    lines += [
        "## Totals",
        f"- Candidates evaluated: **{totals.get('candidates', len(findings))}**",
    ]
    if by_v:
        v_parts = ", ".join(f"{k}: **{v}**" for k, v in sorted(by_v.items(), key=lambda kv: _VERDICT_ORDER.get(kv[0], 9)))
        lines.append(f"- By verdict: {v_parts}")
    if by_s:
        s_parts = ", ".join(f"{k}: {v}" for k, v in sorted(by_s.items()))
        lines.append(f"- By severity: {s_parts}")
    lines += ["", "## Findings", ""]

    if not findings:
        lines.append("No findings recorded.")
        return "\n".join(lines)

    for f in sorted(findings, key=lambda x: _VERDICT_ORDER.get(x.get("verdict", ""), 9)):
        badge = _VERDICT_BADGE.get(f.get("verdict", ""), f.get("verdict", "UNKNOWN").upper())
        lines += [
            f"### [{badge}] {f.get('title', '(untitled)')}",
            f"- Kind: `{f.get('kind', '')}` · Severity: `{f.get('severity', 'unknown')}`"
            + (f" · CVE: `{f['cve']}`" if f.get("cve") else ""),
            f"- Verdict: `{f.get('verdict', '')}` ({f.get('verdict_reason', '')})",
            f"- Provenance: `{f.get('provenance', '')}`",
            f"- Evidence (captured proof): {f.get('evidence') or '(none)'}",
        ]
        if f.get("remediation"):
            lines.append(f"- Remediation: {f['remediation']}")
        lines.append("")

    return "\n".join(lines)


def persist_report(report: dict, feedback_dir: str = DEFAULT_FEEDBACK) -> str:
    """Write <target>_<ts>.{json,md} and route each finding into verdict buckets:
      confirmed_hard / confirmed_observed -> feedback/confirmed/findings.jsonl
      refuted                             -> feedback/refuted/findings.jsonl
      inconclusive / skipped              -> feedback/inconclusive/findings.jsonl
    Returns the markdown report path.
    """
    ts = time.strftime("%Y%m%d-%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", report.get("target", "target"))[:40]
    rdir = os.path.join(feedback_dir, "reports")
    os.makedirs(rdir, exist_ok=True)
    base = os.path.join(rdir, f"{safe}_{ts}")

    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    md_path = base + ".md"
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(report))

    for f in report.get("findings") or []:
        v = f.get("verdict", V.INCONCLUSIVE)
        if v in (V.CONFIRMED_HARD, V.CONFIRMED_OBSERVED):
            bucket = "confirmed"
        elif v == V.REFUTED:
            bucket = "refuted"
        else:
            bucket = "inconclusive"
        bdir = os.path.join(feedback_dir, bucket)
        os.makedirs(bdir, exist_ok=True)
        with open(os.path.join(bdir, "findings.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(f, ensure_ascii=False) + "\n")

    report["_report_path"] = md_path
    return md_path


def save_back_curated(cand: C.Candidate) -> None:
    """Reserved seam (Spec Decision #13): promote a human-approved Tier-2
    proof-shape confirmation back into the Tier-1 curated detector library.
    Intentionally a no-op until curated save-back is implemented behind the
    approve_findings human gate.
    """
    pass
