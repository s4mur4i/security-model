#!/usr/bin/env python3
"""Paginate GitHub Security Advisories (GraphQL) into per-page JSON files.

Usage: python -I fetch_ghsa.py <out_dir>
Env:   GITHUB_TOKEN (required). GHSA_MAX caps pages (0 = all).
Resumable: a cursor file records progress; existing page files are kept.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

GQL = "https://api.github.com/graphql"
QUERY = """
query($after: String) {
  securityAdvisories(first: 100, after: $after, orderBy: {field: PUBLISHED_AT, direction: ASC}) {
    pageInfo { hasNextPage endCursor }
    nodes {
      ghsaId summary description severity publishedAt updatedAt
      identifiers { type value }
      references { url }
      vulnerabilities(first: 10) {
        nodes {
          package { ecosystem name }
          vulnerableVersionRange
          firstPatchedVersion { identifier }
        }
      }
    }
  }
}
"""


def post(token, after):
    body = json.dumps({"query": QUERY, "variables": {"after": after}}).encode()
    req = urllib.request.Request(
        GQL, data=body,
        headers={
            "Authorization": f"bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "security-llm-build",
        },
    )
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 502, 503) and attempt < 4:
                time.sleep(10 * (attempt + 1))
                continue
            raise
    raise RuntimeError("exhausted retries")


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        print("  GHSA: GITHUB_TOKEN unset — skipping", flush=True)
        return
    hard_max = int(os.environ.get("GHSA_MAX", "0"))

    cursor_file = os.path.join(out, ".cursor")
    after = None
    page = 0
    if os.path.exists(cursor_file):
        state = json.load(open(cursor_file))
        after, page = state.get("after"), state.get("page", 0)
        print(f"  GHSA: resume page={page}", flush=True)

    while True:
        res = post(token, after)
        if "errors" in res:
            raise RuntimeError(f"GraphQL errors: {res['errors']}")
        conn = res["data"]["securityAdvisories"]
        nodes = conn["nodes"]
        page += 1
        with open(os.path.join(out, f"ghsa_{page:05d}.json"), "w") as f:
            json.dump(nodes, f)
        print(f"  wrote ghsa_{page:05d}.json ({len(nodes)} advisories)", flush=True)

        info = conn["pageInfo"]
        after = info["endCursor"]
        json.dump({"after": after, "page": page}, open(cursor_file, "w"))
        if not info["hasNextPage"]:
            break
        if hard_max and page >= hard_max:
            print(f"  stop at GHSA_MAX={hard_max}", flush=True)
            break
        time.sleep(0.5)


if __name__ == "__main__":
    main()
