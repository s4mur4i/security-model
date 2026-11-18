#!/usr/bin/env python3
"""Phase 1.5 — build one enriched JSON record per CVE, joined across all sources.

Usage: python -I enrich_cve.py <raw_dir> <out_dir>
  out_dir/<year>/CVE-YYYY-N.json  one structured record per CVE
  out_dir/STATS.txt               coverage counts

Join key is the CVE id. NVD is the spine (identity + description + severity +
CWE + references); GHSA adds affected packages and fixed versions; ExploitDB and
trickest add exploitation; nuclei adds detection. MITRE ATT&CK does not map to
CVEs and is left to the knowledge converters.

Cleanups: English description only, reserved/rejected CVEs dropped, reference
URLs deduped, trickest's NVD-duplicate prose dropped (PoC links kept).

Resumable at year granularity: a <year>/.done marker means that year is complete
and is skipped unless FORCE=1.
"""
import csv
import glob
import json
import os
import re
import sys

CVE_RE = re.compile(r"CVE-\d{4}-\d+")


def norm_url(u):
    return u.rstrip(").,'\"").strip()


# --- source indexes (CVE id -> contribution) -------------------------------
def index_ghsa(raw):
    idx = {}
    for page in glob.glob(os.path.join(raw, "cve/ghsa/reviewed/page_*.json")):
        for a in json.load(open(page)):
            cid = a.get("cve_id")
            if not cid or a.get("withdrawn_at"):
                continue
            affected, fixed = [], []
            for v in a.get("vulnerabilities", []):
                pkg = v.get("package") or {}
                if not pkg.get("name"):
                    continue
                row = {"ecosystem": pkg.get("ecosystem", ""),
                       "package": pkg["name"],
                       "vulnerable_range": v.get("vulnerable_version_range", ""),
                       "fixed": (v.get("first_patched_version") or None)}
                affected.append(row)
                if row["fixed"]:
                    fixed.append(f"{pkg['name']} {row['fixed']}")
            idx.setdefault(cid, {"affected": [], "fixed": [], "ghsa_id": a.get("ghsa_id"),
                                 "severity": a.get("severity")})
            idx[cid]["affected"] += affected
            idx[cid]["fixed"] += fixed
    return idx


def index_exploitdb(raw):
    idx = {}
    csv_path = os.path.join(raw, "exploits/exploitdb/files_exploits.csv")
    if not os.path.exists(csv_path):
        return idx
    csv.field_size_limit(10 * 1024 * 1024)
    for row in csv.DictReader(open(csv_path, newline="")):
        for cid in CVE_RE.findall(row.get("codes", "") or ""):
            idx.setdefault(cid, []).append({
                "title": (row.get("description") or "").strip(),
                "path": (row.get("file") or "").strip(),
                "platform": (row.get("platform") or "").strip(),
                "type": (row.get("type") or "").strip(),
            })
    return idx


def index_trickest(raw):
    idx = {}
    for path in glob.glob(os.path.join(raw, "exploits/trickest-cve/[0-9]*/CVE-*.md")):
        cid = os.path.splitext(os.path.basename(path))[0]
        text = open(path, errors="ignore").read()
        urls = []
        for u in re.findall(r"https?://\S+", text):
            u = norm_url(u)
            if u not in urls:
                urls.append(u)
        if urls:
            idx[cid] = urls
    return idx


def index_nuclei(raw):
    import yaml
    idx = {}
    for path in glob.glob(os.path.join(raw, "tools/nuclei-templates/**/*.yaml"), recursive=True):
        try:
            doc = yaml.safe_load(open(path))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        info = doc.get("info") or {}
        cls = info.get("classification") or {}
        cids = CVE_RE.findall(str(cls.get("cve-id", ""))) or CVE_RE.findall(doc.get("id", "") or "")
        for cid in cids:
            idx.setdefault(cid, []).append({
                "template_id": doc.get("id", ""),
                "name": info.get("name", ""),
                "severity": info.get("severity", ""),
                "remediation": (info.get("remediation") or "").strip() or None,
            })
    return idx


# --- NVD spine -------------------------------------------------------------
def english(cve):
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def severity(cve):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if m.get(key):
            d = m[key][0].get("cvssData", {})
            return {"score": d.get("baseScore"),
                    "vector": d.get("vectorString"),
                    "severity": d.get("baseSeverity") or m[key][0].get("baseSeverity", "")}
    return None


def weaknesses(cve):
    out = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in out:
                out.append(v)
    return out


def build_record(cve, ghsa, edb, trick, nuclei):
    cid = cve["id"]
    desc = english(cve)
    low = desc.lower()
    if not desc or any(low.startswith(p) for p in ("** rejected", "** reserved", "** disputed")):
        return None
    if cve.get("vulnStatus") in ("Rejected", "Received"):
        return None

    refs = []
    for r in cve.get("references", []):
        u = norm_url(r.get("url", ""))
        if u and u not in refs:
            refs.append(u)

    g = ghsa.get(cid, {})
    rec = {
        "id": cid,
        "published": cve.get("published"),
        "modified": cve.get("lastModified"),
        "description": desc.strip(),
        "severity": severity(cve),
        "weaknesses": weaknesses(cve),
        "affected": g.get("affected", []),
        "exploitation": {
            "exploitdb": edb.get(cid, []),
            "poc_repos": trick.get(cid, []),
            "known_exploited": None,   # CISA KEV — not yet collected (Phase 1 gap)
        },
        "detection": {
            "nuclei_templates": [t["template_id"] for t in nuclei.get(cid, [])],
        },
        "remediation": {
            "fixed_versions": g.get("fixed", []),
            "patch_refs": [u for u in refs if "patch" in u.lower() or "commit" in u.lower()],
        },
        "references": refs,
        "sources": ["nvd"],
    }
    if cid in ghsa:
        rec["sources"].append("ghsa")
    if cid in edb:
        rec["sources"].append("exploitdb")
    if cid in trick:
        rec["sources"].append("trickest")
    if cid in nuclei:
        rec["sources"].append("nuclei")
    # nuclei remediation as a fallback when GHSA gave no fix
    if not rec["remediation"]["fixed_versions"]:
        for t in nuclei.get(cid, []):
            if t.get("remediation"):
                rec["remediation"]["nuclei_remediation"] = t["remediation"]
                break
    return rec


def main():
    raw, out = sys.argv[1], sys.argv[2]
    force = os.environ.get("FORCE") == "1"
    print("  indexing GHSA…", flush=True);      ghsa = index_ghsa(raw)
    print("  indexing ExploitDB…", flush=True); edb = index_exploitdb(raw)
    print("  indexing trickest…", flush=True);  trick = index_trickest(raw)
    print("  indexing nuclei…", flush=True);    nuclei = index_nuclei(raw)
    print(f"  index sizes: ghsa={len(ghsa)} exploitdb={len(edb)} "
          f"trickest={len(trick)} nuclei={len(nuclei)}", flush=True)

    counts = {"total": 0, "dropped": 0, "ghsa": 0, "exploitdb": 0, "trickest": 0, "nuclei": 0, "multi": 0}
    # Write per year; buffer open file handles minimally by grouping writes.
    for page in sorted(glob.glob(os.path.join(raw, "cve/nvd/cves_*.json"))):
        for item in json.load(open(page)).get("vulnerabilities", []):
            rec = build_record(item["cve"], ghsa, edb, trick, nuclei)
            if rec is None:
                counts["dropped"] += 1
                continue
            year = rec["id"].split("-")[1]
            ydir = os.path.join(out, year)
            done = os.path.join(ydir, ".done")
            if os.path.exists(done) and not force:
                continue
            os.makedirs(ydir, exist_ok=True)
            fp = os.path.join(ydir, rec["id"] + ".json")
            tmp = fp + ".tmp"
            with open(tmp, "w") as f:
                json.dump(rec, f, ensure_ascii=False, indent=2)
            os.replace(tmp, fp)
            counts["total"] += 1
            for s in ("ghsa", "exploitdb", "trickest", "nuclei"):
                if s in rec["sources"]:
                    counts[s] += 1
            if len(rec["sources"]) > 1:
                counts["multi"] += 1

    # Stamp .done for every year dir we produced.
    for ydir in glob.glob(os.path.join(out, "[0-9]" * 4)):
        open(os.path.join(ydir, ".done"), "w").close()

    report = [
        "# Phase 1.5 enriched CVE store",
        f"records written : {counts['total']}",
        f"dropped (reserved/rejected/no-en-desc) : {counts['dropped']}",
        f"enriched with GHSA (affected/fix)      : {counts['ghsa']}",
        f"enriched with ExploitDB (code)         : {counts['exploitdb']}",
        f"enriched with trickest (PoC links)     : {counts['trickest']}",
        f"enriched with nuclei (detection)       : {counts['nuclei']}",
        f"records with >1 source                 : {counts['multi']}",
    ]
    os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "STATS.txt"), "w").write("\n".join(report) + "\n")
    print("\n".join(report), flush=True)


if __name__ == "__main__":
    main()
