#!/usr/bin/env python3
"""NVD CVE 2.0 JSON pages -> instruction/output JSONL.

Usage: python -I convert_nvd.py <nvd_dir> <out.jsonl>
Env:   NVD_MIN_CVSS (default 0.0) — skip CVEs below this base score to cut the
       long tail of low-signal entries; NVD_YEAR_FROM (default 0) — skip CVEs
       published before this year. Both default to "keep all".

One example per CVE: English description + CWE(s) + CVSS + top references.
Rejected/withdrawn CVEs and empty descriptions are dropped.
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jsonl_lib import ExampleWriter  # noqa: E402


def english(cve):
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def cvss(cve):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in m and m[key]:
            data = m[key][0].get("cvssData", {})
            score = data.get("baseScore")
            sev = (data.get("baseSeverity")
                   or m[key][0].get("baseSeverity", ""))
            return score, sev
    return None, ""


def cwes(cve):
    out = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v and v != "NVD-CWE-noinfo" and v not in out:
                out.append(v)
    return out


def main():
    nvd_dir, out = sys.argv[1], sys.argv[2]
    min_cvss = float(os.environ.get("NVD_MIN_CVSS", "0"))
    year_from = int(os.environ.get("NVD_YEAR_FROM", "0"))
    w = ExampleWriter(out, "nvd")
    if w.skip():
        return

    for page in sorted(glob.glob(os.path.join(nvd_dir, "cves_*.json"))):
        for item in json.load(open(page)).get("vulnerabilities", []):
            cve = item["cve"]
            cid = cve["id"]
            if cve.get("vulnStatus") in ("Rejected", "Received"):
                continue
            if year_from and cve.get("published", "")[:4].isdigit():
                if int(cve["published"][:4]) < year_from:
                    continue
            desc = english(cve)
            if not desc or desc.lower().startswith("** rejected"):
                continue
            score, sev = cvss(cve)
            if min_cvss and (score is None or score < min_cvss):
                continue

            parts = [desc.strip()]
            cw = cwes(cve)
            if cw:
                parts.append(f"Weakness: {', '.join(cw)}")
            if score is not None:
                parts.append(f"CVSS base score: {score}"
                              + (f" ({sev})" if sev else ""))
            refs = [r["url"] for r in cve.get("references", [])][:4]
            if refs:
                parts.append("References:\n" + "\n".join(f"- {u}" for u in refs))
            output = "\n\n".join(parts)

            w.add(f"Analyze {cid} and describe the vulnerability, its weakness class, and severity.",
                  output)
    w.close()


if __name__ == "__main__":
    main()
