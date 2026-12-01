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
import gzip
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
    with open(csv_path, encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            for cid in CVE_RE.findall(row.get("codes", "") or ""):
                idx.setdefault(cid, []).append({
                    "title": (row.get("description") or "").strip(),
                    "path": (row.get("file") or "").strip(),
                    "platform": (row.get("platform") or "").strip(),
                    "type": (row.get("type") or "").strip(),
                })
    return idx


def index_trickest(raw):
    # Keep only real PoC repos (github.com). Drop shields.io badge images and
    # reference pages (mitre/nvd/vendor advisories) that pollute the markdown.
    # Cap per CVE — trickest lists many near-identical forks.
    # The trickest tree is ~186k markdown files; reading them all is I/O- and
    # AV-bound, so cache the result and reuse it unless FORCE=1.
    cache = os.path.join(os.path.dirname(raw), "processed", "trickest_index.json")
    if os.environ.get("FORCE") != "1" and os.path.exists(cache):
        try:
            with open(cache, encoding="utf-8") as fh:
                cached = json.load(fh)
            if cached:
                return cached
        except Exception:
            pass
    idx = {}
    skipped = 0
    for path in glob.glob(os.path.join(raw, "exploits/trickest-cve/[0-9]*/CVE-*.md")):
        cid = os.path.splitext(os.path.basename(path))[0]
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            skipped += 1
            continue
        urls = []
        for u in re.findall(r"https?://\S+", text):
            u = norm_url(u)
            if "github.com" not in u or "img.shields.io" in u:
                continue
            if u not in urls:
                urls.append(u)
        if urls:
            idx[cid] = urls[:15]
    if skipped:
        print(f"    (trickest: skipped {skipped} unreadable/AV-blocked file(s))", flush=True)
    try:
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        with open(cache, "w", encoding="utf-8") as fh:
            json.dump(idx, fh)
    except OSError:
        pass
    return idx


def index_kev(raw):
    """CISA KEV -> {cve_id: {"ransomware": bool}} (presence = actively exploited)."""
    idx = {}
    path = os.path.join(raw, "cve/kev/known_exploited_vulnerabilities.json")
    if not os.path.exists(path):
        return idx
    for v in json.load(open(path)).get("vulnerabilities", []):
        cid = v.get("cveID")
        if cid:
            idx[cid] = {"ransomware": v.get("knownRansomwareCampaignUse", "").lower() == "known"}
    return idx


def index_epss(raw):
    """FIRST EPSS gz CSV -> {cve_id: {"score": float, "percentile": float}}."""
    idx = {}
    path = os.path.join(raw, "cve/epss/epss_scores-current.csv.gz")
    if not os.path.exists(path):
        return idx
    with gzip.open(path, "rt") as fh:
        for line in fh:
            if line.startswith("#") or line.startswith("cve,"):
                continue
            parts = line.strip().split(",")
            if len(parts) >= 3:
                try:
                    idx[parts[0]] = {"score": float(parts[1]), "percentile": float(parts[2])}
                except ValueError:
                    continue
    return idx


def index_nuclei(raw):
    import yaml
    idx = {}
    for path in glob.glob(os.path.join(raw, "tools/nuclei-templates/**/*.yaml"), recursive=True):
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                doc = yaml.safe_load(fh)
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


def extract_cpes(cve, max_entries=30):
    """Extract normalized vendor/product/version-range entries from NVD CPE 2.3
    configurations (`cpe:2.3:<part>:<vendor>:<product>:<version>:...`).

    Application CPEs (part ``a``) are prioritized ahead of OS/firmware CPEs
    (part ``o``/``h``) before capping, so the core affected *product* is not
    truncated away by dozens of embedded-firmware CPEs (as happens with log4j,
    whose first 30 CPEs are Siemens firmware and would otherwise exclude the
    actual ``apache/log4j`` entry)."""
    entries = []  # (is_non_application, original_order, entry)
    seen = set()
    order = 0
    for cfg in cve.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if m.get("vulnerable") is False:
                    continue
                crit = m.get("criteria") or m.get("cpe23Uri") or ""
                parts = crit.split(":")
                if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
                    continue
                part = parts[2]
                vendor = parts[3].replace("\\", "").strip()
                product = parts[4].replace("\\", "").strip()
                version = parts[5].replace("\\", "").strip()
                if not product or product in ("*", "-"):
                    continue
                bounds = []
                if version and version not in ("*", "-"):
                    bounds.append(f"={version}")
                if m.get("versionStartIncluding"):
                    bounds.append(f">={m['versionStartIncluding']}")
                elif m.get("versionStartExcluding"):
                    bounds.append(f">{m['versionStartExcluding']}")
                if m.get("versionEndIncluding"):
                    bounds.append(f"<={m['versionEndIncluding']}")
                elif m.get("versionEndExcluding"):
                    bounds.append(f"<{m['versionEndExcluding']}")
                vrange = " ".join(bounds) if bounds else "*"
                key = (vendor, product, vrange)
                if key in seen:
                    continue
                seen.add(key)
                entries.append((part != "a", order,
                                {"vendor": vendor, "product": product, "range": vrange}))
                order += 1
    entries.sort(key=lambda e: (e[0], e[1]))
    return [e[2] for e in entries[:max_entries]]


def build_record(cve, ghsa, edb, trick, nuclei, kev, epss):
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
        "affected_cpes": extract_cpes(cve),
        "exploitation": {
            "exploitdb": edb.get(cid, []),
            "poc_repos": trick.get(cid, []),
            "known_exploited": cid in kev,                       # CISA KEV
            "ransomware": kev.get(cid, {}).get("ransomware", False),
        },
        "epss": epss.get(cid),                                   # {score, percentile} or None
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
    if cid in kev:
        rec["sources"].append("kev")
    if cid in epss:
        rec["sources"].append("epss")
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
    print("  indexing KEV…", flush=True);        kev = index_kev(raw)
    print("  indexing EPSS…", flush=True);       epss = index_epss(raw)
    print(f"  index sizes: ghsa={len(ghsa)} exploitdb={len(edb)} "
          f"trickest={len(trick)} nuclei={len(nuclei)} kev={len(kev)} epss={len(epss)}", flush=True)

    counts = {k: 0 for k in ("total", "dropped", "ghsa", "exploitdb", "trickest",
                             "nuclei", "kev", "epss", "multi")}
    # Write per year; buffer open file handles minimally by grouping writes.
    for page in sorted(glob.glob(os.path.join(raw, "cve/nvd/cves_*.json"))):
        for item in json.load(open(page)).get("vulnerabilities", []):
            rec = build_record(item["cve"], ghsa, edb, trick, nuclei, kev, epss)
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
            for s in ("ghsa", "exploitdb", "trickest", "nuclei", "kev", "epss"):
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
        f"enriched with KEV (actively exploited) : {counts['kev']}",
        f"enriched with EPSS (probability)       : {counts['epss']}",
        f"records with >1 source                 : {counts['multi']}",
    ]
    os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "STATS.txt"), "w").write("\n".join(report) + "\n")
    print("\n".join(report), flush=True)


if __name__ == "__main__":
    main()
