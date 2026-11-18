#!/usr/bin/env python3
"""Paginate the NVD CVE API 2.0 into per-page JSON files (idempotent).

Usage: python -I fetch_nvd.py <out_dir>
Env:   NVD_API_KEY (optional, raises rate limit); start/stop via NVD_START/NVD_MAX.
Pages already on disk are skipped, so re-runs resume.
"""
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
            if e.code in (403, 503) and attempt < 4:
                time.sleep(10 * (attempt + 1))
                continue
            raise
    raise RuntimeError("exhausted retries")


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    key = os.environ.get("NVD_API_KEY", "").strip()
    delay = 0.8 if key else 6.5  # NVD rate limits: ~50 req/30s with key, 5 without
    start = int(os.environ.get("NVD_START", "0"))
    hard_max = int(os.environ.get("NVD_MAX", "0"))  # 0 = all
    total = None
    print(f"  NVD: key={'yes' if key else 'NO (slow)'} delay={delay}s", flush=True)

    while True:
        page_file = os.path.join(out, f"cves_{start:07d}.json")
        if os.path.exists(page_file) and os.path.getsize(page_file) > 0:
            # Learn total from the cached page so we know when to stop.
            if total is None:
                try:
                    total = json.load(open(page_file)).get("totalResults")
                except Exception:
                    total = None
            print(f"  skip  {os.path.basename(page_file)} (cached)", flush=True)
        else:
            url = f"{API}?resultsPerPage={PAGE}&startIndex={start}"
            data = fetch(url, key)
            total = data.get("totalResults", 0)
            n = len(data.get("vulnerabilities", []))
            with open(page_file, "w") as f:
                json.dump(data, f)
            print(f"  wrote {os.path.basename(page_file)} ({n} CVEs, total={total})", flush=True)
            time.sleep(delay)
            if n == 0:
                break

        start += PAGE
        if total is not None and start >= total:
            break
        if hard_max and start >= hard_max:
            print(f"  stop at NVD_MAX={hard_max}", flush=True)
            break


if __name__ == "__main__":
    main()
