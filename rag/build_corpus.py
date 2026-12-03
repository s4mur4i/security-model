#!/usr/bin/env python3
"""Build the RAG retrieval corpus from the enriched per-CVE store.

Usage: python -I build_corpus.py <enriched_cve_dir> <out.jsonl>
  enriched_cve_dir = data/processed/cve  (Phase 1.5 output, <year>/CVE-*.json)
  out             = data/processed/rag/cve_corpus.jsonl

Each CVE -> one retrieval document:
  {"id", "type":"cve", "text": <self-contained prose>, "metadata": {...}}

The text is what the embedder sees and the agent reads back during loop phase 3
(vuln analysis); the metadata is for pre-filtering retrieval (by KEV, EPSS,
severity, ecosystem, exploit availability). Text is kept compact and factual —
retrieval quality drops when documents are padded with raw reference-URL dumps.

Idempotent: skips when out exists and is non-empty unless FORCE=1.
"""
import glob
import json
import os
import sys

MAX_AFFECTED = 12          # cap affected-package lines in the text
MAX_POC = 5                # cap PoC links
MAX_EXPLOITS = 5           # cap exploitdb entries
MAX_REFS = 5


def sev_tier(score):
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def render_text(r):
    """Self-contained retrieval prose for one enriched CVE record."""
    cid = r["id"]
    sev = r.get("severity") or {}
    score = sev.get("score")
    parts = [f"{cid}", r.get("description", "").strip()]

    meta_line = []
    if score is not None:
        meta_line.append(f"CVSS {score} ({sev.get('severity') or sev_tier(score)})")
    if r.get("weaknesses"):
        meta_line.append("Weakness " + ", ".join(r["weaknesses"]))
    if meta_line:
        parts.append(" | ".join(meta_line))

    # Threat intel — the signal that drives prioritization in the loop.
    ti = []
    if r.get("exploitation", {}).get("known_exploited"):
        ti.append("ACTIVELY EXPLOITED (CISA KEV)")
        if r["exploitation"].get("ransomware"):
            ti.append("used in ransomware campaigns")
    epss = r.get("epss")
    if epss:
        ti.append(f"EPSS {epss['score']:.3f} (percentile {epss['percentile']:.2f})")
    if ti:
        parts.append("Threat intel: " + "; ".join(ti))

    aff = r.get("affected") or []
    if aff:
        lines = []
        for a in aff[:MAX_AFFECTED]:
            fix = f", fixed in {a['fixed']}" if a.get("fixed") else ", no fix listed"
            lines.append(f"- {a.get('ecosystem','')}:{a.get('package','')} "
                         f"({a.get('vulnerable_range','')}{fix})")
        extra = f"\n  …and {len(aff) - MAX_AFFECTED} more packages" if len(aff) > MAX_AFFECTED else ""
        parts.append("Affected packages:\n" + "\n".join(lines) + extra)

    cpes = r.get("affected_cpes") or []
    if cpes:
        cpe_bits = []
        for c in cpes[:MAX_AFFECTED]:
            vp = f"{c.get('vendor','')}/{c.get('product','')}".strip("/")
            rng = c.get("range", "*")
            cpe_bits.append(f"{vp} ({rng})" if rng and rng != "*" else vp)
        parts.append("Affected CPEs: " + ", ".join(cpe_bits))

    rem = r.get("remediation") or {}
    if rem.get("fixed_versions"):
        parts.append("Remediation: upgrade to " + ", ".join(rem["fixed_versions"][:MAX_AFFECTED]))
    elif rem.get("nuclei_remediation"):
        parts.append("Remediation: " + rem["nuclei_remediation"])

    exp = r.get("exploitation") or {}
    ex_lines = []
    for e in (exp.get("exploitdb") or [])[:MAX_EXPLOITS]:
        ex_lines.append(f"- ExploitDB: {e.get('title','')} ({e.get('platform','')}) [{e.get('path','')}]")
    for u in (exp.get("poc_repos") or [])[:MAX_POC]:
        ex_lines.append(f"- PoC: {u}")
    if ex_lines:
        parts.append("Exploitation:\n" + "\n".join(ex_lines))

    det = r.get("detection") or {}
    if det.get("nuclei_templates"):
        parts.append("Detection: nuclei templates " + ", ".join(det["nuclei_templates"][:MAX_EXPLOITS]))

    return "\n\n".join(p for p in parts if p)


def render_metadata(r):
    sev = r.get("severity") or {}
    exp = r.get("exploitation") or {}
    epss = r.get("epss") or {}
    ecosystems = sorted({a.get("ecosystem", "") for a in (r.get("affected") or []) if a.get("ecosystem")})
    cpe_products = sorted({c.get("product", "") for c in (r.get("affected_cpes") or []) if c.get("product")})[:12]
    year = r["id"].split("-")[1] if "-" in r["id"] else ""
    return {
        "cve": r["id"],
        "year": int(year) if year.isdigit() else None,
        "cvss": sev.get("score"),
        "severity": sev.get("severity") or sev_tier(sev.get("score")),
        "kev": bool(exp.get("known_exploited")),
        "ransomware": bool(exp.get("ransomware")),
        "epss": epss.get("score"),
        "cwes": r.get("weaknesses") or [],
        "ecosystems": ecosystems,
        "cpe_products": cpe_products,
        "has_exploit": bool(exp.get("exploitdb") or exp.get("poc_repos")),
        "has_detection": bool((r.get("detection") or {}).get("nuclei_templates")),
        "sources": r.get("sources") or [],
    }


def main():
    cve_dir, out = sys.argv[1], sys.argv[2]
    if os.environ.get("FORCE") != "1" and os.path.exists(out) and os.path.getsize(out) > 0:
        n = sum(1 for _ in open(out))
        print(f"  corpus exists ({n} docs) — skip (FORCE=1 to rebuild)", flush=True)
        return
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmp = out + ".tmp"
    n = 0
    stats = {"kev": 0, "with_exploit": 0, "with_detection": 0}
    with open(tmp, "w") as f:
        for path in glob.iglob(os.path.join(cve_dir, "[0-9]" * 4, "CVE-*.json")):
            r = json.load(open(path))
            doc = {"id": r["id"], "type": "cve",
                   "text": render_text(r), "metadata": render_metadata(r)}
            json.dump(doc, f, ensure_ascii=False)
            f.write("\n")
            n += 1
            if doc["metadata"]["kev"]:
                stats["kev"] += 1
            if doc["metadata"]["has_exploit"]:
                stats["with_exploit"] += 1
            if doc["metadata"]["has_detection"]:
                stats["with_detection"] += 1
    os.replace(tmp, out)
    print(f"  wrote {n} CVE retrieval docs -> {out}", flush=True)
    print(f"  KEV={stats['kev']}  with_exploit={stats['with_exploit']}  "
          f"with_detection={stats['with_detection']}", flush=True)


if __name__ == "__main__":
    main()
