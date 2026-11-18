#!/usr/bin/env python3
"""Paginate the NVD CVE API 2.0 into per-page JSON files (idempotent).

Usage: python -I fetch_nvd.py <out_dir>
Env:   NVD_API_KEY (optional, raises rate limit); start/stop via NVD_START/NVD_MAX.

Resume rule: pages are fetched in order, so only the highest-numbered cached page
can be partial. Every cached page below it is skipped; that last page is always
re-fetched (fresh totalResults), and the loop keeps going until a short page.
New CVEs published since the last run are therefore picked up.
(Modified older CVEs are not re-pulled — use the lastModStartDate API for that.)
"""
import glob
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000  # max resultsPerPage allowed by NVD


def fetch(url, key):
    req = urllib.request.Request(url, headers={"User-Agent": "security-llm-build"})
    if key:
        req.add_header("apiKey", key)
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503) and attempt < 4:
                time.sleep(10 * (attempt + 1))
                continue
            raise
    raise RuntimeError("exhausted retries")


def page_path(out, start):
    return os.path.join(out, f"cves_{start:07d}.json")


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    key = os.environ.get("NVD_API_KEY", "").strip()
    delay = 0.8 if key else 6.5  # NVD rate limits: ~50 req/30s with key, 5 without
    start = int(os.environ.get("NVD_START", "0"))
    hard_max = int(os.environ.get("NVD_MAX", "0"))  # 0 = all
    print(f"  NVD: key={'yes' if key else 'NO (slow)'} delay={delay}s", flush=True)

    cached = [int(os.path.basename(p)[5:12]) for p in glob.glob(os.path.join(out, "cves_*.json"))]
    last_cached = max(cached) if cached else -1
    skipped = 0

    while True:
        path = page_path(out, start)
        is_cached = os.path.exists(path) and os.path.getsize(path) > 0
        if start < last_cached and is_cached:
            skipped += 1
        else:
            data = fetch(f"{API}?resultsPerPage={PAGE}&startIndex={start}", key)
            total = data.get("totalResults", 0)
            n = len(data.get("vulnerabilities", []))
            if n == 0:
                print(f"  no CVEs at startIndex={start} (total={total}) — up to date", flush=True)
                break
            tmp = path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f)
            os.replace(tmp, path)
            print(f"  wrote {os.path.basename(path)} ({n} CVEs, total={total})", flush=True)
            time.sleep(delay)
            if n < PAGE or start + PAGE >= total:
                break
        start += PAGE
        if hard_max and start >= hard_max:
            print(f"  stop at NVD_MAX={hard_max}", flush=True)
            break

    if skipped:
        print(f"  skipped {skipped} cached full pages", flush=True)


if __name__ == "__main__":
    main()
