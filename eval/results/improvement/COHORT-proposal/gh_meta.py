#!/usr/bin/env python3
"""Fetch compact public GitHub metadata (license, archived, pushed_at) for candidate sources.

Read-only network metadata lookup (GitHub REST API, unauthenticated). Writes
gh_meta.json next to this script. No repo files are touched; no images pulled.
Usage: python gh_meta.py owner/repo [owner/repo ...]
"""
import json
import sys
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parent / "gh_meta.json"


def fetch(full):
    req = urllib.request.Request(f"https://api.github.com/repos/{full}",
                                 headers={"User-Agent": "cohort-proposal", "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            d = json.load(r)
    except Exception as e:  # noqa: BLE001
        return {"repo": full, "error": str(e)[:120]}
    lic = d.get("license") or {}
    return {"repo": d.get("full_name", full), "license": lic.get("spdx_id"), "archived": d.get("archived"),
            "pushed_at": (d.get("pushed_at") or "")[:10], "stars": d.get("stargazers_count"),
            "default_branch": d.get("default_branch")}


def main():
    prev = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    for full in sys.argv[1:]:
        m = fetch(full)
        prev[full] = m
        print(json.dumps(m))
    OUT.write_text(json.dumps(prev, indent=1, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    main()
