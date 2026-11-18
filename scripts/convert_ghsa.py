#!/usr/bin/env python3
"""GitHub Security Advisories -> instruction/output JSONL.

Usage: python -I convert_ghsa.py <ghsa_dir> <out.jsonl>
  ghsa_dir holds <type>/page_*.json (reviewed, malware).

reviewed -> package-vulnerability Q/A (ecosystem, vulnerable range, fix version):
  the signal NVD lacks. malware -> supply-chain awareness, but boilerplate is
  near-identical, so malware examples are deduped hard by the shared text hash
  and capped by GHSA_MALWARE_MAX (default 5000).
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jsonl_lib import ExampleWriter  # noqa: E402


def affected(adv):
    rows = []
    for v in adv.get("vulnerabilities", []):
        pkg = v.get("package") or {}
        name = pkg.get("name")
        if not name:
            continue
        eco = pkg.get("ecosystem", "")
        rng = v.get("vulnerable_version_range", "unspecified")
        fix = v.get("first_patched_version")
        line = f"- {eco}:{name} — vulnerable {rng}"
        line += f", fixed in {fix}" if fix else ", no fix available"
        rows.append(line)
    return rows


def main():
    ghsa_dir, out = sys.argv[1], sys.argv[2]
    malware_max = int(os.environ.get("GHSA_MALWARE_MAX", "5000"))
    w = ExampleWriter(out, "ghsa")
    if w.skip():
        return

    # reviewed: rich package Q/A
    for page in sorted(glob.glob(os.path.join(ghsa_dir, "reviewed", "page_*.json"))):
        for adv in json.load(open(page)):
            if adv.get("withdrawn_at"):
                continue
            summary = (adv.get("summary") or "").strip()
            desc = (adv.get("description") or "").strip()
            rows = affected(adv)
            if not rows or not (summary or desc):
                continue
            sev = adv.get("severity", "")
            cve = adv.get("cve_id")
            body = [summary] if summary else []
            if desc and desc != summary:
                body.append(desc)
            body.append("Affected packages:\n" + "\n".join(rows))
            meta = []
            if sev:
                meta.append(f"Severity: {sev}")
            if cve:
                meta.append(f"CVE: {cve}")
            if meta:
                body.append(" | ".join(meta))
            output = "\n\n".join(body)

            pkgs = ", ".join(sorted({(v.get("package") or {}).get("name", "")
                                     for v in adv.get("vulnerabilities", [])
                                     if (v.get("package") or {}).get("name")}))
            w.add(f"Which versions of {pkgs} are affected by {adv.get('ghsa_id','this advisory')}, and how is it fixed?",
                  output)

    # malware: capped + deduped supply-chain awareness
    added = 0
    for page in sorted(glob.glob(os.path.join(ghsa_dir, "malware", "page_*.json"))):
        if added >= malware_max:
            break
        for adv in json.load(open(page)):
            if added >= malware_max:
                break
            desc = (adv.get("description") or adv.get("summary") or "").strip()
            pkgs = [(v.get("package") or {}).get("name") for v in adv.get("vulnerabilities", [])]
            pkgs = [p for p in pkgs if p]
            if not desc or not pkgs:
                continue
            before = w.kept
            w.add(f"Is the package '{pkgs[0]}' known to be malicious, and why?",
                  f"{desc}\n\nAffected package(s): {', '.join(pkgs)}")
            added += w.kept - before
    w.close()


if __name__ == "__main__":
    main()
