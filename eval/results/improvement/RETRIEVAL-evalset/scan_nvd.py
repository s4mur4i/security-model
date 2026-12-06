"""Stage 1b (deterministic, offline): scan the RAW NVD API pages
E:\\model\\data\\raw\\cve\\nvd\\cves_*.json and extract every *vulnerable* CPE 2.3
match (uncapped â€” the processed store caps `affected_cpes` at 30 entries) for the
seed products defined in scan_cpe.py.  Output cache:
  _cache/nvd_seed_index.json.gz = {"entries": [[cve, vendor, product, version, update,
        vsi, vse, vei, vee, raw_file, conditional]], "status": {cve: vulnStatus}, "n_pages": int}
Does NOT touch the retriever, Chroma, or fts.sqlite.
"""
import gzip
import json
import os
import sys
from multiprocessing import Pool

from scan_cpe import _keep

NVD_ROOT = r"E:\model\data\raw\cve\nvd"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_cache", "nvd_seed_index.json.gz")
# frozen evidence for scoring: every CVE id with >=1 vulnerable CPE match (any product) in raw NVD
OUT_ANY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_cache", "cves_with_nvd_cpe.txt.gz")


def scan_page(path: str):
    rows, status, anycpe = [], {}, set()
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    base = os.path.basename(path)
    for v in d.get("vulnerabilities") or []:
        c = v.get("cve") or {}
        cid = c.get("id")
        if not cid:
            continue
        st = c.get("vulnStatus") or ""
        hit = False
        for cfg in c.get("configurations") or []:
            # conditional = the vulnerable match only applies together with another node
            # (NVD "running on/with" AND configuration)
            cond = "1" if (str(cfg.get("operator") or "").upper() == "AND" and len(cfg.get("nodes") or []) > 1) else "0"
            for node in cfg.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    if m.get("vulnerable") is not True:
                        continue
                    parts = (m.get("criteria") or "").split(":")
                    if len(parts) < 7 or parts[0] != "cpe":
                        continue
                    anycpe.add(cid)
                    prod = parts[4].replace("\\", "").lower()
                    if not _keep(prod):
                        continue
                    hit = True
                    rows.append([cid, parts[3].replace("\\", "").lower(), prod,
                                 parts[5].replace("\\", ""), parts[6].replace("\\", ""),
                                 m.get("versionStartIncluding") or "", m.get("versionStartExcluding") or "",
                                 m.get("versionEndIncluding") or "", m.get("versionEndExcluding") or "",
                                 base, cond])
        if hit:
            status[cid] = st
    return rows, status, anycpe


def main():
    pages = sorted(os.path.join(NVD_ROOT, p) for p in os.listdir(NVD_ROOT) if p.endswith(".json"))
    with Pool(min(8, os.cpu_count() or 2)) as pool:
        res = pool.map(scan_page, pages, chunksize=4)
    entries = sorted({tuple(x) for r in res for x in r[0]})
    status = {}
    for r in res:
        status.update(r[1])
    with gzip.open(OUT, "wt", encoding="utf-8") as f:
        json.dump({"n_pages": len(pages), "entries": [list(e) for e in entries],
                   "status": dict(sorted(status.items()))}, f)
    allc = sorted({c for r in res for c in r[2]})
    with gzip.open(OUT_ANY, "wt", encoding="utf-8") as f:
        f.write("\n".join(allc) + "\n")
    print(f"cves_with_any_vulnerable_cpe={len(allc)} -> {OUT_ANY}")
    print(f"pages={len(pages)} entries={len(entries)} cves={len(status)} -> {OUT}")


if __name__ == "__main__":
    sys.exit(main())
