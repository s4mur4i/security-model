#!/usr/bin/env python3
"""Phase 4 — build a SQLite FTS5 BM25 lexical index for true Hybrid RAG (RRF).

Usage:
  python -I rag/build_fts.py build <corpus.jsonl> <fts.sqlite> --table cve|knowledge
  python -I rag/build_fts.py query <fts.sqlite> "<text>" --table cve|knowledge [--k 5] [--kev]
  python -I rag/build_fts.py stats <fts.sqlite>

Why this exists:
  Dense semantic retrieval alone (all-MiniLM-L6-v2 over 402K CVEs) misses exact
  product names, version strings, and CVE numbers outside its top-40 candidate
  window. A stdlib SQLite FTS5 BM25 index takes ~10–30s to build, needs zero
  extra dependencies, and fuses with Chroma dense results via Reciprocal Rank
  Fusion (RRF) in agent/dispatch.py.

Idempotent: skips ids already present; FORCE=1 rebuilds the table from scratch.
"""
import argparse
import json
import os
import re
import sqlite3

TABLES = ("cve", "knowledge")
_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,}")


def _ensure_schema(conn: sqlite3.Connection, table: str):
    if table not in TABLES:
        raise ValueError(f"table must be one of {TABLES}")
    conn.execute(
        f"CREATE VIRTUAL TABLE IF NOT EXISTS {table}_fts "
        f"USING fts5(id UNINDEXED, text, tokenize='unicode61 remove_diacritics 2')"
    )
    conn.execute(
        f"CREATE TABLE IF NOT EXISTS {table}_meta ("
        f"id TEXT PRIMARY KEY, "
        f"kev INTEGER DEFAULT 0, "
        f"cvss REAL, "
        f"year INTEGER, "
        f"severity TEXT, "
        f"meta_json TEXT)"
    )
    conn.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_kev ON {table}_meta(kev)")


def upsert_docs(conn: sqlite3.Connection, table: str, docs: list[dict]) -> int:
    """Upsert a list of corpus docs ({id, text, metadata}) into FTS5 + meta."""
    _ensure_schema(conn, table)
    n = 0
    with conn:
        for d in docs:
            cid = str(d["id"])
            text = str(d.get("text") or "")
            meta = d.get("metadata") or {}
            conn.execute(f"DELETE FROM {table}_fts WHERE id = ?", (cid,))
            conn.execute(f"INSERT INTO {table}_fts(id, text) VALUES (?, ?)", (cid, text))
            conn.execute(
                f"INSERT OR REPLACE INTO {table}_meta(id, kev, cvss, year, severity, meta_json) "
                f"VALUES (?, ?, ?, ?, ?, ?)",
                (
                    cid,
                    1 if meta.get("kev") else 0,
                    meta.get("cvss"),
                    meta.get("year"),
                    meta.get("severity"),
                    json.dumps(meta, ensure_ascii=False),
                ),
            )
            n += 1
    return n


def build_from_jsonl(corpus_path: str, db_path: str, table: str, force: bool = False) -> tuple[int, int]:
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    if force:
        conn.execute(f"DROP TABLE IF EXISTS {table}_fts")
        conn.execute(f"DROP TABLE IF EXISTS {table}_meta")
    _ensure_schema(conn, table)

    existing = {row[0] for row in conn.execute(f"SELECT id FROM {table}_meta")}
    added = skipped = 0
    batch = []

    def flush():
        nonlocal added
        if not batch:
            return
        with conn:
            conn.executemany(
                f"INSERT INTO {table}_fts(id, text) VALUES (?, ?)",
                [(b[0], b[1]) for b in batch],
            )
            conn.executemany(
                f"INSERT OR REPLACE INTO {table}_meta(id, kev, cvss, year, severity, meta_json) "
                f"VALUES (?, ?, ?, ?, ?, ?)",
                [(b[0], b[2], b[3], b[4], b[5], b[6]) for b in batch],
            )
        added += len(batch)
        batch.clear()

    with open(corpus_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            cid = str(d["id"])
            if cid in existing:
                skipped += 1
                continue
            meta = d.get("metadata") or {}
            batch.append((
                cid,
                str(d.get("text") or ""),
                1 if meta.get("kev") else 0,
                meta.get("cvss"),
                meta.get("year"),
                meta.get("severity"),
                json.dumps(meta, ensure_ascii=False),
            ))
            if len(batch) >= 5000:
                flush()
    flush()
    conn.close()
    return added, skipped


def query_fts(db_path: str, table: str, text: str, k: int = 5, kev: bool = False):
    toks = []
    seen = set()
    for t in _TOKEN_RE.findall(text or ""):
        tl = t.lower()
        if tl in seen or tl in ("and", "or", "not", "near"):
            continue
        seen.add(tl)
        toks.append('"' + t.replace('"', "") + '"')
        if len(toks) >= 16:
            break
    if not toks:
        return []
    q = " OR ".join(toks)
    conn = sqlite3.connect(db_path)
    sql = (
        f"SELECT f.id, f.text, m.meta_json, bm25({table}_fts) AS score "
        f"FROM {table}_fts f LEFT JOIN {table}_meta m ON f.id = m.id "
        f"WHERE {table}_fts MATCH ? "
    )
    params = [q]
    if kev:
        sql += "AND m.kev = 1 "
    sql += "ORDER BY score LIMIT ?"
    params.append(k)
    rows = []
    for cid, doc, mjson, score in conn.execute(sql, params):
        rows.append((cid, doc, json.loads(mjson) if mjson else {}, score))
    conn.close()
    return rows


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build")
    b.add_argument("corpus")
    b.add_argument("db")
    b.add_argument("--table", default="cve", choices=TABLES)

    q = sub.add_parser("query")
    q.add_argument("db")
    q.add_argument("text")
    q.add_argument("--table", default="cve", choices=TABLES)
    q.add_argument("--k", type=int, default=5)
    q.add_argument("--kev", action="store_true")

    s = sub.add_parser("stats")
    s.add_argument("db")

    args = ap.parse_args()
    if args.cmd == "build":
        force = os.environ.get("FORCE") == "1"
        added, skipped = build_from_jsonl(args.corpus, args.db, args.table, force=force)
        print(f"  FTS5 '{args.table}': added={added} skipped={skipped} -> {args.db}", flush=True)
    elif args.cmd == "query":
        for i, (cid, doc, meta, score) in enumerate(
            query_fts(args.db, args.table, args.text, k=args.k, kev=args.kev), 1
        ):
            print(f"{i}. {cid} (bm25={score:.2f} cvss={meta.get('cvss')} kev={meta.get('kev')})")
            print("   " + " ".join(doc.split())[:160])
    elif args.cmd == "stats":
        conn = sqlite3.connect(args.db)
        for t in TABLES:
            try:
                n = conn.execute(f"SELECT COUNT(*) FROM {t}_meta").fetchone()[0]
                k = conn.execute(f"SELECT COUNT(*) FROM {t}_meta WHERE kev = 1").fetchone()[0]
                print(f"  {t:12s}: {n} docs (kev={k})")
            except Exception:
                print(f"  {t:12s}: (not built)")
        conn.close()


if __name__ == "__main__":
    main()
