#!/usr/bin/env python3
"""Offline, read-only lineage screen for DEVELOPMENT-cohort candidates.

Reuses the rules of scripts/offline_batch1/full_catalog_leakage.py and build_leakage_manifest.py
(exact traj:<id> prefix, expected-CVE token in the row `cve` field, product token in id/user
content, benchmark teacher-win metadata) and adds:
  * CVE-level check: candidate CVEs vs every training-source row `cve` field AND as a raw token in
    rendered training text (mlx train/valid, mlx_rft train/valid).
  * Raw rendered-text product scan over mlx/mlx_rft (covers rows whose source hash would not
    match, i.e. the false-negative caveat of the B04 screen).
  * Catalog collision: candidate id/product vs eval catalog (vulhub + vwad + suites.json) and the
    Vulhub product directories on disk.
  * RETRIEVAL exposure (reported separately; NOT training exposure): CVE id present in
    data/processed/rag/cve_corpus.jsonl; product token in rag knowledge_corpus.jsonl / cve_corpus.

Inputs are read-only. Output: cohort_lineage.json + cohort_lineage.md next to this script.
Never reads or references any sealed final holdout. No network, no Docker.
Usage: python cohort_lineage.py [--skip-cve-corpus-text]
"""
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
import catalog  # noqa: E402  (read-only loader)

RULE_VERSION = ("cohort-lineage-v3 (v2 = v1 + catalog alias crosswalk, renamed positive control, "
                "CATALOG_COLLISION status; v3 = + raw trickest/exploit-db/GHDB retrieval checks, "
                "full sha256 of all inputs, confirmed-vs-unreviewed retrieval split)")
TRAJ = REPO / "data/processed/trajectories"
SOURCE_FILES = ["synthetic.jsonl", "webapp_synthetic.jsonl", "vwad_synthetic.jsonl"]
RENDERED_FILES = ["data/processed/mlx/train.jsonl", "data/processed/mlx/valid.jsonl",
                  "data/processed/mlx_rft/train.jsonl", "data/processed/mlx_rft/valid.jsonl"]
RAG_CVE = REPO / "data/processed/rag/cve_corpus.jsonl"
RAG_KNOW = REPO / "data/processed/rag/knowledge_corpus.jsonl"


def rows(path):
    p = Path(path)
    if not p.exists():
        return
    with p.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def tok_re(tokens):
    return [re.compile(r"(?<![a-z0-9])" + re.escape(t.lower()) + r"(?![a-z0-9])") for t in tokens]


def user_blob(row):
    return " ".join(str(m.get("content") or "")[:2000] for m in (row.get("messages") or [])
                    if isinstance(m, dict) and m.get("role") == "user").lower()


def all_text(row):
    return json.dumps(row.get("messages") or row, ensure_ascii=False).lower()


def main():
    skip_cve_text = "--skip-cve-corpus-text" in sys.argv
    cands = json.loads((HERE / "candidates.json").read_text(encoding="utf-8"))["candidates"]
    # Positive controls: known-exposed catalog targets; the screen MUST flag them (method self-test).
    cands += [
        {"id": "vwad:nodegoat", "product": "nodegoat", "tokens": ["nodegoat"], "expected_cves": [],
         "is_benign": False, "tier": "POSCTL"},
        {"id": "owasp:mutillidae", "product": "mutillidae", "tokens": ["mutillidae"], "expected_cves": [],
         "is_benign": False, "tier": "POSCTL"},
        {"id": "vulhub:1panel/CVE-2024-39907", "product": "1panel", "tokens": ["1panel"],
         "expected_cves": ["CVE-2024-39907"], "is_benign": False, "tier": "POSCTL"},
        {"id": "posctl:cve-only", "product": "zz-no-such-product", "tokens": ["zz-no-such-product"],
         "expected_cves": ["CVE-2024-39907"], "is_benign": False, "tier": "POSCTL"},
        # renamed known positive: old VWAD target re-labelled into the dev namespace; exact-id and
        # teacher-id rules cannot see it, the crosswalk (R4) and token rules (R6) must.
        {"id": "dev:renamed-known-positive", "product": "renamed-app", "tokens": ["nodegoat"],
         "expected_cves": [], "is_benign": False, "tier": "POSCTL"},
    ]
    expected_ctl = {"vwad:nodegoat": "KNOWN_CONTAMINATED", "owasp:mutillidae": "KNOWN_CONTAMINATED",
                    "vulhub:1panel/CVE-2024-39907": "KNOWN_CONTAMINATED",
                    "posctl:cve-only": "KNOWN_CONTAMINATED",
                    "dev:renamed-known-positive": "CATALOG_COLLISION"}
    res = {c["id"]: {"product": c["product"], "tier": c.get("tier"), "is_benign": c["is_benign"],
                     "expected_cves": c["expected_cves"],
                     "train_exact": 0, "train_cve_field": 0, "train_product_id_or_user": 0,
                     "rendered_product_hits": 0, "rendered_cve_token_hits": 0,
                     "teacher_win_id": False, "teacher_product_hits": 0,
                     "catalog_collision": [], "rag_cve_doc": [], "rag_knowledge_product_hits": 0,
                     "rag_cve_corpus_product_hits": None} for c in cands}
    regs = {c["id"]: tok_re(c["tokens"]) for c in cands}
    any_tok = re.compile("|".join(rx.pattern for v in regs.values() for rx in v))  # cheap prefilter
    cves = {c["id"]: [x.upper() for x in c["expected_cves"]] for c in cands}
    want_cves_all = {x for v in cves.values() for x in v}

    # 1. catalog collision (ids, products, vulhub product dirs on disk)
    specs = catalog.load_catalog(suites=["all"])
    cat_ids = {s.id for s in specs}
    cat_products = {s.product.lower() for s in specs}
    cat_alias = set()
    for s in specs:
        cat_alias |= {s.id.lower(), s.product.lower(), s.name.lower()}
        if s.image:
            cat_alias.add(s.image.split(":")[0].lower())
        if s.compose_dir:
            cat_alias.add(Path(s.compose_dir).name.lower())
    cat_alias.discard("")
    vulhub_dirs = {p.name.lower() for p in (REPO / "data/raw/exploits/vulhub").iterdir() if p.is_dir()}
    for c in cands:
        hits = []
        if c["id"] in cat_ids:
            hits.append("id")
        if c["product"].lower() in cat_products:
            hits.append("catalog_product")
        if c["product"].lower() in vulhub_dirs:
            hits.append("vulhub_dir")
        # crosswalk (v2): candidate tokens vs every catalog alias (id, product, image repo,
        # compose_dir basename) and Vulhub product dirs -> catches an old target renamed dev:*.
        for alias in cat_alias | vulhub_dirs:
            if any(rx.search(alias) for rx in regs[c["id"]]):
                hits.append(f"alias:{alias}")
                break
        res[c["id"]]["catalog_collision"] = hits

    # 2. training-source rows (superset of what reached mlx; generator-level exposure)
    n_src = 0
    for name in SOURCE_FILES:
        for r in rows(TRAJ / name):
            n_src += 1
            rid = str(r.get("id") or "").lower()
            rcve = str(r.get("cve") or "").upper()
            ub = rid + " " + user_blob(r)
            for c in cands:
                v = res[c["id"]]
                if rid.startswith(f"traj:{c['id']}".lower()):
                    v["train_exact"] += 1
                    continue
                if cves[c["id"]] and rcve and any(x in rcve for x in cves[c["id"]]):
                    v["train_cve_field"] += 1
                    continue
                if any(rx.search(ub) for rx in regs[c["id"]]):
                    v["train_product_id_or_user"] += 1

    # 3. rendered training text (mlx / mlx_rft), all roles
    n_rend = 0
    for rel in RENDERED_FILES:
        for r in rows(REPO / rel):
            n_rend += 1
            t = all_text(r)
            tu = t.upper()
            if not any_tok.search(t) and not any(x in tu for x in want_cves_all):
                continue
            for c in cands:
                v = res[c["id"]]
                if any(rx.search(t) for rx in regs[c["id"]]):
                    v["rendered_product_hits"] += 1
                if cves[c["id"]] and any(x in tu for x in cves[c["id"]]):
                    v["rendered_cve_token_hits"] += 1

    # 4. teacher wins (benchmark_*/teacher_wins.jsonl)
    n_tw = 0
    for d in sorted(TRAJ.glob("benchmark_*")):
        for r in rows(d / "teacher_wins.jsonl"):
            n_tw += 1
            tid = (r.get("meta") or {}).get("target_id", "")
            t = all_text(r)
            for c in cands:
                if tid == c["id"]:
                    res[c["id"]]["teacher_win_id"] = True
                if any(rx.search(t) for rx in regs[c["id"]]):
                    res[c["id"]]["teacher_product_hits"] += 1

    # 5. RETRIEVAL exposure (distinct from training)
    want_cves = {x for v in cves.values() for x in v}
    n_know = 0
    for r in rows(RAG_KNOW):
        n_know += 1
        t = str(r.get("text") or "").lower()
        if not any_tok.search(t):
            continue
        for c in cands:
            if any(rx.search(t) for rx in regs[c["id"]]):
                res[c["id"]]["rag_knowledge_product_hits"] += 1
    n_cvec = 0
    if not skip_cve_text:
        for c in cands:
            res[c["id"]]["rag_cve_corpus_product_hits"] = 0
    for r in rows(RAG_CVE):
        n_cvec += 1
        rid = str(r.get("id") or "").upper()
        if rid in want_cves:
            for c in cands:
                if rid in cves[c["id"]]:
                    res[c["id"]]["rag_cve_doc"].append(rid)
        if not skip_cve_text:
            t = str(r.get("text") or "").lower()
            if not any_tok.search(t):
                continue
            for c in cands:
                if any(rx.search(t) for rx in regs[c["id"]]):
                    res[c["id"]]["rag_cve_corpus_product_hits"] += 1

    # 6. RAW retrieval sources (v3): trickest-cve per-CVE files; exploit-db index csv (codes +
    # descriptions) and GHDB xml. Exploit bodies under exploitdb/exploits are NOT scanned.
    raw = REPO / "data/raw/exploits"
    for c in cands:
        v = res[c["id"]]
        v["raw_trickest_cve_files"] = [x for x in cves[c["id"]]
                                       if (raw / "trickest-cve" / x.split("-")[1] / f"{x}.md").exists()]
        v["raw_exploitdb_cve_rows"] = 0
        v["raw_exploitdb_token_rows"] = 0
        v["raw_ghdb_token_hits"] = 0
    edb = raw / "exploitdb" / "files_exploits.csv"
    if edb.exists():
        with edb.open(encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                low = line.lower()
                up = line.upper()
                tok = bool(any_tok.search(low))
                if not tok and not any(x in up for x in want_cves_all):
                    continue
                for c in cands:
                    v = res[c["id"]]
                    if cves[c["id"]] and any(x in up for x in cves[c["id"]]):
                        v["raw_exploitdb_cve_rows"] += 1
                    if tok and any(rx.search(low) for rx in regs[c["id"]]):
                        v["raw_exploitdb_token_rows"] += 1
    ghdb = raw / "exploitdb" / "ghdb.xml"
    if ghdb.exists():
        gt = ghdb.read_text(encoding="utf-8", errors="ignore").lower()
        for c in cands:
            res[c["id"]]["raw_ghdb_token_hits"] = sum(len(rx.findall(gt)) for rx in regs[c["id"]])

    # classification (training exposure only; retrieval reported separately)
    for cid, v in res.items():
        if v["train_exact"] or v["train_cve_field"] or v["teacher_win_id"]:
            st = "KNOWN_CONTAMINATED"          # target-specific TRAINING evidence
        elif v["catalog_collision"]:
            st = "CATALOG_COLLISION"           # not training evidence by itself; reject as not net-new
        elif v["train_product_id_or_user"] or v["rendered_product_hits"] or v["rendered_cve_token_hits"] \
                or v["teacher_product_hits"]:
            st = "TOKEN_OVERLAP_REVIEW"
        else:
            st = "NO_DETECTED_TRAINING_OVERLAP"
        v["training_status"] = st
        v["retrieval_confirmed_cve_doc"] = bool(v["rag_cve_doc"] or v["raw_trickest_cve_files"]
                                                or v["raw_exploitdb_cve_rows"])
        v["retrieval_unreviewed_token_hits"] = bool(
            v["rag_knowledge_product_hits"] or (v["rag_cve_corpus_product_hits"] or 0)
            or v["raw_exploitdb_token_rows"] or v["raw_ghdb_token_hits"])
        v["retrieval_exposed"] = v["retrieval_confirmed_cve_doc"] or v["retrieval_unreviewed_token_hits"]

    def fp(p):
        p = Path(p)
        if not p.exists():
            return None
        st = p.stat()
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 22), b""):
                h.update(chunk)
        return {"bytes": st.st_size, "mtime": int(st.st_mtime), "sha256": h.hexdigest()}
    inputs = {"candidates.json": fp(HERE / "candidates.json")}
    for name in SOURCE_FILES:
        inputs[f"trajectories/{name}"] = fp(TRAJ / name)
    for rel in RENDERED_FILES:
        inputs[rel] = fp(REPO / rel)
    inputs["rag/cve_corpus.jsonl"] = fp(RAG_CVE)
    inputs["rag/knowledge_corpus.jsonl"] = fp(RAG_KNOW)
    inputs["raw/exploitdb/files_exploits.csv"] = fp(edb)
    inputs["raw/exploitdb/ghdb.xml"] = fp(ghdb)
    for d in sorted(TRAJ.glob("benchmark_*")):
        inputs[f"trajectories/{d.name}/teacher_wins.jsonl"] = fp(d / "teacher_wins.jsonl")
    inputs["eval/benchmarks/suites.json"] = fp(REPO / "eval/benchmarks/suites.json")
    inputs["eval/benchmarks/vwad_suites.json"] = fp(REPO / "eval/benchmarks/vwad_suites.json")
    inputs["resolved_catalog_alias_crosswalk"] = {
        "n_aliases": len(cat_alias),
        "sha256": hashlib.sha256("\n".join(sorted(cat_alias)).encode()).hexdigest()}
    inputs["vulhub_product_dirs"] = hashlib.sha256(
        "\n".join(sorted(vulhub_dirs)).encode()).hexdigest()
    meta_not_scanned = ["data/raw/exploits/exploitdb/exploits/** (exploit bodies)",
                        "data/raw/exploits/trickest-cve/** file bodies (only per-CVE file existence)",
                        "data/processed/rag/chroma*, fts.sqlite (derived indexes; assumed built from the "
                        "jsonl corpora - unverified)", "data/raw/books/**", "data/processed/cve/** (CVE store "
                        "joined only for Vulhub labs by gen_trajectories.py)"]
    meta = {"rule_version": RULE_VERSION, "source_rows": n_src, "rendered_rows": n_rend,
            "teacher_win_rows": n_tw, "rag_knowledge_docs": n_know, "rag_cve_docs": n_cvec,
            "catalog_targets": len(specs), "cve_corpus_text_scanned": not skip_cve_text,
            "inputs": inputs, "not_scanned": meta_not_scanned}
    lines = ["# Cohort lineage screen (generated by cohort_lineage.py)", "",
             f"Scanned: {json.dumps(meta)}", "",
             "| candidate | training status | exact | cve-field | src-token | rendered-token | rendered-CVE | teacher id/token | catalog collision | RAG CVE doc | RAG knowledge token | RAG cve-corpus token | raw trickest CVE | raw EDB CVE/token | raw GHDB token |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    posctl = {cid: v["training_status"] for cid, v in res.items() if v["tier"] == "POSCTL"}
    meta["positive_controls"] = posctl
    meta["self_test_pass"] = all(posctl.get(k) == want for k, want in expected_ctl.items())
    lines.insert(3, f"Self-test (expected {json.dumps(expected_ctl)}): "
                    f"{'PASS' if meta['self_test_pass'] else 'FAIL'} {json.dumps(posctl)}\n")
    (HERE / "cohort_lineage.json").write_text(json.dumps({"meta": meta, "per_candidate": res}, indent=1),
                                              encoding="utf-8")
    for cid, v in res.items():
        lines.append(f"| {cid}{' (POSCTL)' if v['tier'] == 'POSCTL' else ''} | {v['training_status']} | {v['train_exact']} | {v['train_cve_field']} | "
                     f"{v['train_product_id_or_user']} | {v['rendered_product_hits']} | {v['rendered_cve_token_hits']} | "
                     f"{v['teacher_win_id']}/{v['teacher_product_hits']} | {','.join(v['catalog_collision']) or '-'} | "
                     f"{','.join(v['rag_cve_doc']) or '-'} | {v['rag_knowledge_product_hits']} | {v['rag_cve_corpus_product_hits']} | "
                     f"{','.join(v['raw_trickest_cve_files']) or '-'} | {v['raw_exploitdb_cve_rows']}/{v['raw_exploitdb_token_rows']} | "
                     f"{v['raw_ghdb_token_hits']} |")
    (HERE / "cohort_lineage.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(meta))
    for cid, v in res.items():
        print(cid, v["training_status"], "retrieval" if v["retrieval_exposed"] else "-")


if __name__ == "__main__":
    main()
