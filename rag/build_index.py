#!/usr/bin/env python3
"""Phase 4 — embed the CVE retrieval corpus into a persistent ChromaDB index.

Usage:
  python -I build_index.py build <corpus.jsonl> <chroma_dir> [--model NAME] [--batch N]
  python -I build_index.py query <chroma_dir> "<text>" [--k N]
                                 [--kev] [--min-cvss X] [--year Y] [--severity S]
  python -I build_index.py stats <chroma_dir>

build : streams the corpus (one JSON doc per line from rag/build_corpus.py),
        encodes `text` with a sentence-transformers model, and upserts into a
        Chroma collection with scalar metadata for pre-filtering. Resumable:
        re-running skips ids already present; FORCE=1 wipes and rebuilds.
query : smoke-test retrieval with optional metadata filters.
stats : collection count + a metadata sanity breakdown.

Chroma `where` filters only match scalar metadata, so list fields (cwes,
ecosystems, sources) are stored joined with '|' for display/`where_document`
contains checks, not as primary filter keys. Filterable scalars: year, cvss,
severity, kev, ransomware, epss, has_exploit, has_detection.
"""
import argparse
import json
import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.join(_REPO_ROOT, "agent") not in sys.path:
    sys.path.insert(0, os.path.join(_REPO_ROOT, "agent"))
try:
    import platform_env  # noqa: F401 — safe Windows TEMP fallback + .env.local HF_TOKEN
except Exception:
    pass

DEFAULT_COLLECTION = "cve"
DEFAULT_MODEL = os.environ.get("AGENT_EMBED_MODEL", "all-MiniLM-L6-v2")
EMBED_BATCH = 512                     # sentence-transformers encode batch
ADD_BATCH = 5000                      # docs per Chroma upsert


def pick_device():
    try:
        import torch
        if torch.backends.mps.is_available():
            return "mps"
        if torch.cuda.is_available():
            return "cuda"
    except Exception:
        pass
    return "cpu"


def flat_meta(m):
    """Chroma metadata must be scalar. Join lists with '|', drop None (Chroma
    rejects it), keep bool/int/float/str. Works for both the CVE corpus and the
    knowledge corpus — no fixed schema."""
    out = {}
    for k, v in m.items():
        if v is None:
            continue
        if isinstance(v, (list, tuple)):
            out[k] = "|".join(str(x) for x in v)
        elif isinstance(v, bool):
            out[k] = v
        elif isinstance(v, (int, float, str)):
            out[k] = v
        else:
            out[k] = str(v)
    return out


def get_collection(chroma_dir, collection, create=False, embed_model=None):
    import chromadb
    client = chromadb.PersistentClient(path=chroma_dir)
    if create:
        meta = {"hnsw:space": "cosine", "embed_model": embed_model or DEFAULT_MODEL}
        return client.get_or_create_collection(collection, metadata=meta)
    return client.get_collection(collection)


def cmd_build(args):
    from sentence_transformers import SentenceTransformer
    force = os.environ.get("FORCE") == "1"
    os.makedirs(args.chroma_dir, exist_ok=True)

    if force:
        import chromadb
        client = chromadb.PersistentClient(path=args.chroma_dir)
        try:
            client.delete_collection(args.collection)
            print("  FORCE — dropped existing collection", flush=True)
        except Exception:
            pass
    col = get_collection(args.chroma_dir, args.collection, create=True, embed_model=args.model)

    existing = set()
    have = col.count()
    if have and not force:
        print(f"  collection has {have} docs — resuming (skip ids already present)", flush=True)
        # Pull existing ids in pages to skip them cheaply.
        off = 0
        while off < have:
            got = col.get(include=[], limit=100000, offset=off)["ids"]
            if not got:
                break
            existing.update(got)
            off += len(got)

    device = pick_device()
    print(f"  model={args.model} device={device}", flush=True)
    model = SentenceTransformer(args.model, device=device)
    if device == "cuda":
        try:
            model = model.half()
        except Exception:
            pass

    ids, docs, metas = [], [], []
    added = skipped = 0

    def flush():
        nonlocal added
        if not ids:
            return
        embs = model.encode(docs, batch_size=EMBED_BATCH, show_progress_bar=False,
                            normalize_embeddings=True, convert_to_numpy=True)
        col.upsert(ids=ids, documents=docs, embeddings=embs.tolist(), metadatas=metas)
        added += len(ids)
        print(f"    +{len(ids)} (total {added}, skipped {skipped})", flush=True)
        ids.clear(); docs.clear(); metas.clear()

    with open(args.corpus) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            if d["id"] in existing:
                skipped += 1
                continue
            ids.append(d["id"])
            docs.append(d["text"])
            metas.append(flat_meta(d.get("metadata") or {}))
            if len(ids) >= args.batch:
                flush()
    flush()
    print(f"  done: added={added} skipped={skipped} total={col.count()}", flush=True)


def cmd_query(args):
    from sentence_transformers import SentenceTransformer
    col = get_collection(args.chroma_dir, args.collection)
    model = SentenceTransformer(args.model, device=pick_device())
    q = model.encode([args.text], normalize_embeddings=True, convert_to_numpy=True)[0].tolist()

    conds = []
    if args.kev:
        conds.append({"kev": True})
    if args.min_cvss is not None:
        conds.append({"cvss": {"$gte": args.min_cvss}})
    if args.year is not None:
        conds.append({"year": args.year})
    if args.severity:
        conds.append({"severity": args.severity.upper()})
    where = None if not conds else (conds[0] if len(conds) == 1 else {"$and": conds})

    res = col.query(query_embeddings=[q], n_results=args.k, where=where,
                    include=["metadatas", "documents", "distances"])
    for i, cid in enumerate(res["ids"][0]):
        m = res["metadatas"][0][i]
        dist = res["distances"][0][i]
        flags = []
        if m.get("kev"):
            flags.append("KEV")
        if m.get("has_exploit"):
            flags.append("exploit")
        if m.get("has_detection"):
            flags.append("nuclei")
        tag = (" [" + ",".join(flags) + "]") if flags else ""
        print(f"{i+1}. {cid}  cvss={m.get('cvss')} {m.get('severity')} "
              f"epss={m.get('epss')} cos={dist:.3f}{tag}")
        print("    " + res["documents"][0][i].split("\n\n", 2)[1][:140].replace("\n", " "))


def cmd_stats(args):
    col = get_collection(args.chroma_dir, args.collection)
    n = col.count()
    print(f"collection '{args.collection}': {n} docs @ {args.chroma_dir}")
    # Sample-based breakdown (cheap sanity check, not a full scan).
    for label, where in (("KEV", {"kev": True}),
                         ("has_exploit", {"has_exploit": True}),
                         ("has_detection", {"has_detection": True}),
                         ("critical", {"severity": "CRITICAL"})):
        try:
            c = len(col.get(where=where, include=[], limit=1000000)["ids"])
            print(f"  {label:14s}: {c}")
        except Exception as e:
            print(f"  {label:14s}: ? ({e})")


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build")
    b.add_argument("corpus")
    b.add_argument("chroma_dir")
    b.add_argument("--collection", default=DEFAULT_COLLECTION)
    b.add_argument("--model", default=DEFAULT_MODEL)
    b.add_argument("--batch", type=int, default=ADD_BATCH)
    b.set_defaults(func=cmd_build)

    q = sub.add_parser("query")
    q.add_argument("chroma_dir")
    q.add_argument("text")
    q.add_argument("--collection", default=DEFAULT_COLLECTION)
    q.add_argument("--k", type=int, default=5)
    q.add_argument("--model", default=DEFAULT_MODEL)
    q.add_argument("--kev", action="store_true")
    q.add_argument("--min-cvss", type=float, default=None)
    q.add_argument("--year", type=int, default=None)
    q.add_argument("--severity", default=None)
    q.set_defaults(func=cmd_query)

    s = sub.add_parser("stats")
    s.add_argument("chroma_dir")
    s.add_argument("--collection", default=DEFAULT_COLLECTION)
    s.set_defaults(func=cmd_stats)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
