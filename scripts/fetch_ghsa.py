#!/usr/bin/env python3
"""Download every GitHub Security Advisory via the REST API (one-time, resumable).

Usage: python -I fetch_ghsa.py <out_dir>
Env:   GITHUB_TOKEN (required). GHSA_MAX caps pages per type (testing; 0 = all).
       GHSA_TYPES overrides the type list (default: reviewed,malware;
       "unreviewed" also accepted but duplicates NVD — see TYPES below).

Layout: <out_dir>/<type>/page_NNNNN.json  (list of advisories, full objects)
        <out_dir>/<type>/.cursor          next-page URL while in progress
        <out_dir>/<type>/.complete        written once the type is fully pulled

REST (not GraphQL) because it covers every advisory type and returns every
affected package per advisory, with no nested-connection cap. A type that has a
.complete marker is skipped on later runs, so the full pull happens only once.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

API = "https://api.github.com/advisories"
# "unreviewed" is excluded by default: it is an auto-import of NVD CVEs with no
# package mapping (100% overlap with the NVD pull, ~0% have affected packages),
# so it only duplicates NVD in training. Opt in with GHSA_TYPES if ever needed.
TYPES = ["reviewed", "malware"]
PER_PAGE = 100
NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def get(url, token):
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "security-llm-build",
    })
    for attempt in range(8):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r), r.headers.get("Link", "")
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                # Rate limited: wait for reset (primary) or retry-after (secondary).
                retry = e.headers.get("Retry-After")
                reset = e.headers.get("X-RateLimit-Reset")
                if retry:
                    wait = int(retry)
                elif e.headers.get("X-RateLimit-Remaining") == "0" and reset:
                    wait = max(int(reset) - int(time.time()), 0) + 5
                else:
                    wait = 60
                print(f"  rate limited ({e.code}); sleeping {wait}s", flush=True)
                time.sleep(wait)
                continue
            if e.code >= 500 and attempt < 7:
                time.sleep(10 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt < 7:
                print(f"  network error ({e}); retrying", flush=True)
                time.sleep(10 * (attempt + 1))
                continue
            raise
    raise RuntimeError(f"exhausted retries: {url}")


def pull_type(out, kind, token, hard_max):
    d = os.path.join(out, kind)
    os.makedirs(d, exist_ok=True)
    complete = os.path.join(d, ".complete")
    cursor_file = os.path.join(d, ".cursor")
    if os.path.exists(complete):
        print(f"  {kind}: complete (skip) — {open(complete).read().strip()}", flush=True)
        return

    # Oldest first: advisories published mid-pull land at the end, never shift pages.
    url = f"{API}?type={kind}&per_page={PER_PAGE}&sort=published&direction=asc"
    page = 0
    if os.path.exists(cursor_file):
        state = json.load(open(cursor_file))
        url, page = state["next"], state["page"]
        print(f"  {kind}: resume after page {page}", flush=True)

    fetched = 0
    while True:
        items, link = get(url, token)
        page += 1
        write_json(os.path.join(d, f"page_{page:05d}.json"), items)
        m = NEXT_RE.search(link)
        if page % 25 == 0 or not m:
            print(f"  {kind}: page {page} ({len(items)} advisories)", flush=True)
        if not m:
            # Last page: count everything on disk and mark done; drop the cursor.
            total = sum(len(json.load(open(os.path.join(d, f))))
                        for f in os.listdir(d) if f.startswith("page_"))
            with open(complete, "w") as f:
                f.write(f"{total} advisories, {page} pages, {time.strftime('%FT%TZ', time.gmtime())}\n")
            if os.path.exists(cursor_file):
                os.remove(cursor_file)
            print(f"  {kind}: done — {total} advisories", flush=True)
            return
        url = m.group(1)
        write_json(cursor_file, {"next": url, "page": page})
        fetched += 1
        if hard_max and fetched >= hard_max:
            print(f"  {kind}: stop at GHSA_MAX={hard_max} (not complete)", flush=True)
            return


def main():
    out = sys.argv[1]
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        print("  GHSA: GITHUB_TOKEN unset — cannot fetch (set it in .env.local)", file=sys.stderr)
        sys.exit(2)
    hard_max = int(os.environ.get("GHSA_MAX", "0"))
    types = [t for t in os.environ.get("GHSA_TYPES", ",".join(TYPES)).split(",") if t]
    for kind in types:
        pull_type(out, kind, token, hard_max)


if __name__ == "__main__":
    main()
