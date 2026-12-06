#!/usr/bin/env python3
"""Check Docker Hub repository/tag existence via the public Hub API (metadata only; NO pull).

Usage: python hub_meta.py ns/repo[:tag] ...   (official images: library/<name>:tag)
Writes hub_meta.json next to this script. A tag digest printed here is informational only;
the approval gate requires re-resolving and pinning the digest at execution time.
"""
import json
import sys
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parent / "hub_meta.json"


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "cohort-proposal"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def check(ref):
    repo, _, tag = ref.partition(":")
    out = {"ref": ref}
    try:
        d = get(f"https://hub.docker.com/v2/repositories/{repo}/")
        out.update(last_updated=(d.get("last_updated") or "")[:10], pulls=d.get("pull_count"))
        if tag:
            t = get(f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}")
            out.update(tag_exists=True, tag_digest=(t.get("digest") or "")[:19] + "...",
                       tag_pushed=(t.get("tag_last_pushed") or "")[:10])
    except Exception as e:  # noqa: BLE001
        out["error"] = str(e)[:100]
    return out


def main():
    prev = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    for ref in sys.argv[1:]:
        m = check(ref)
        prev[ref] = m
        print(json.dumps(m))
    OUT.write_text(json.dumps(prev, indent=1, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    main()
