#!/usr/bin/env python3
"""Incremental daily threat-intel refresher (Phase 4 ops).

Refreshes fast-moving threat intelligence without rebuilding the full 402K CVE
store from scratch:
  1. Downloads latest CISA KEV JSON + FIRST EPSS CSV.gz
  2. Optionally fetches recently modified NVD CVEs (last --days N, default 7)
  3. Updates affected per-CVE JSON records under data/processed/cve/<year>/
  4. Incrementally upserts changed docs into FTS5 (fts.sqlite) and ChromaDB

Schedule via cron (macOS/Linux) or Task Scheduler (Windows):
  python -I scripts/refresh_intel.py --days 7
"""
import argparse
import csv
import datetime as dt
import gzip
import json
import os
import sqlite3
import sys
import urllib.parse
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "rag"))

from build_corpus import render_metadata, render_text  # noqa: E402
from build_fts import upsert_docs  # noqa: E402
from build_index import DEFAULT_MODEL, flat_meta, get_collection, pick_device  # noqa: E402

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _download_any(urls: list[str], dest: str):
    last_err = None
    for u in urls:
        try:
            _download(u, dest)
            return
        except Exception as e:
            last_err = e
    raise last_err


def _download(url: str, dest: str, headers: dict | None = None):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "security-model-refresh/1.0"})
    tmp = dest + ".part"
    with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)
    os.replace(tmp, dest)


def load_kev(path: str) -> dict:
    idx = {}
    if not os.path.exists(path):
        return idx
    data = json.load(open(path, encoding="utf-8"))
    for v in data.get("vulnerabilities", []):
        cid = v.get("cveID")
        if cid:
            idx[cid] = {"ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"}
    return idx


def load_epss(path: str) -> dict:
    idx = {}
    if not os.path.exists(path):
        return idx
    with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if line.startswith("#") or line.startswith("cve,"):
                continue
            parts = line.strip().split(",")
            if len(parts) >= 3:
                try:
                    idx[parts[0]] = {"score": float(parts[1]), "percentile": float(parts[2])}
                except ValueError:
                    pass
    return idx


def fetch_recent_nvd(days: int) -> list[dict]:
    now = dt.datetime.now(dt.timezone.utc)
    start = now - dt.timedelta(days=days)
    params = {
        "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": "2000",
    }
    headers = {"User-Agent": "security-model-refresh/1.0"}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    url = NVD_API + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return [v.get("cve", {}) for v in data.get("vulnerabilities", [])]


def _nvd_to_record(cve: dict, kev: dict, epss: dict) -> dict | None:
    cid = cve.get("id")
    if not cid or cve.get("vulnStatus") in ("Rejected", "Reserved"):
        return None
    desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    if not desc:
        return None
    metrics = cve.get("metrics") or {}
    sev = {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            cvss = arr[0].get("cvssData") or {}
            sev = {"score": cvss.get("baseScore"), "severity": cvss.get("baseSeverity")}
            break
    cwes = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in cwes:
                cwes.append(v)
    exp = {}
    if cid in kev:
        exp["known_exploited"] = True
        exp["ransomware"] = kev[cid]["ransomware"]
    rec = {
        "id": cid,
        "description": desc,
        "severity": sev,
        "weaknesses": cwes,
        "exploitation": exp,
        "sources": ["nvd-refresh"],
    }
    if cid in epss:
        rec["epss"] = epss[cid]
    return rec


def apply_updates(records: list[dict], cve_dir: str, fts_db: str, chroma_dir: str, skip_chroma: bool = False):
    rag_docs = []
    for rec in records:
        cid = rec["id"]
        year = cid.split("-")[1] if "-" in cid else "unknown"
        ydir = os.path.join(cve_dir, year)
        os.makedirs(ydir, exist_ok=True)
        path = os.path.join(ydir, f"{cid}.json")
        if os.path.exists(path):
            try:
                old = json.load(open(path, encoding="utf-8"))
                old.update({k: v for k, v in rec.items() if v})
                rec = old
            except Exception:
                pass
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(rec, fh, ensure_ascii=False)
        rag_docs.append({
            "id": cid,
            "type": "cve",
            "text": render_text(rec),
            "metadata": render_metadata(rec),
        })

    if not rag_docs:
        return 0

    if os.path.exists(fts_db) or os.path.isdir(os.path.dirname(fts_db)):
        os.makedirs(os.path.dirname(fts_db), exist_ok=True)
        conn = sqlite3.connect(fts_db)
        upsert_docs(conn, "cve", rag_docs)
        conn.close()

    if not skip_chroma and os.path.isdir(chroma_dir):
        from sentence_transformers import SentenceTransformer
        model = SentenceTransformer(DEFAULT_MODEL, device=pick_device())
        col = get_collection(chroma_dir, "cve", create=True)
        texts = [d["text"] for d in rag_docs]
        embs = model.encode(texts, batch_size=128, show_progress_bar=False,
                            normalize_embeddings=True, convert_to_numpy=True).tolist()
        col.upsert(
            ids=[d["id"] for d in rag_docs],
            documents=texts,
            embeddings=embs,
            metadatas=[flat_meta(d["metadata"]) for d in rag_docs],
        )
    return len(rag_docs)


def main():
    ap = argparse.ArgumentParser(description="Incremental KEV/EPSS/NVD refresh into RAG")
    ap.add_argument("--days", type=int, default=7, help="Fetch NVD CVEs modified in last N days")
    ap.add_argument("--skip-nvd", action="store_true", help="Only refresh KEV + EPSS")
    ap.add_argument("--skip-chroma", action="store_true", help="Update JSON + FTS5 only")
    ap.add_argument("--dry-run", action="store_true", help="Print plan without network calls")
    args = ap.parse_args()

    raw = os.path.join(REPO_ROOT, "data/raw")
    cve_dir = os.path.join(REPO_ROOT, "data/processed/cve")
    rag_dir = os.path.join(REPO_ROOT, "data/processed/rag")
    kev_p = os.path.join(raw, "cve/kev/known_exploited_vulnerabilities.json")
    epss_p = os.path.join(raw, "cve/epss/epss_scores-current.csv.gz")
    fts_db = os.path.join(rag_dir, "fts.sqlite")
    chroma_dir = os.path.join(rag_dir, "chroma")

    if args.dry_run:
        print(f"DRY RUN: would refresh KEV, EPSS, and last {args.days}d NVD -> {cve_dir}, {fts_db}, {chroma_dir}")
        return

    print("[1/3] Downloading CISA KEV + FIRST EPSS...", flush=True)
    _download_any(KEV_URLS, kev_p)
    _download(EPSS_URL, epss_p)
    kev = load_kev(kev_p)
    epss = load_epss(epss_p)
    print(f"  KEV={len(kev)} EPSS={len(epss)}", flush=True)

    records = []
    if not args.skip_nvd:
        print(f"[2/3] Fetching NVD CVEs modified in last {args.days} days...", flush=True)
        for cve in fetch_recent_nvd(args.days):
            r = _nvd_to_record(cve, kev, epss)
            if r:
                records.append(r)
        print(f"  fetched {len(records)} updated NVD records", flush=True)

    print("[3/3] Upserting into enriched store + FTS5 + Chroma...", flush=True)
    n = apply_updates(records, cve_dir, fts_db, chroma_dir, skip_chroma=args.skip_chroma)
    print(f"Done: refreshed {n} CVE records.", flush=True)


if __name__ == "__main__":
    main()
