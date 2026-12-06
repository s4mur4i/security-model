"""Retrieval eval for labeled_queries.jsonl (B08/B14).

Score a predictions file:
  python eval_retrieval.py score --pred preds_dev.jsonl --split dev --out metrics_dev.json
Produce predictions with the CURRENT local retriever (offline, read-only, no rebuild):
  python eval_retrieval.py run --split dev --out preds_dev.jsonl      (test split refused unless --allow-test)

Prediction row: {"id": "rq-0001", "ranked_ids": [...], "applicability": {"CVE-..": "affected"|"not_affected"|"unknown"}}
  * ranked_ids are scored at doc level: knowledge chunk ids "<src>:<path>#<heading>:<n>" -> "<src>:<path>"
    (first occurrence kept, duplicates dropped) before the @10 cut. CVE ids are used verbatim.
  * applicability missing for an id = "unknown".
  * the file must contain exactly one non-error prediction per row of the split (else rejected,
    unless --allow-incomplete).

Metrics (per stratum + overall; mean over queries with >=1 relevant id, 95% percentile bootstrap CI,
1000 resamples, seed 0):
  Recall@10 = |top10 âˆ© R| / min(|R|, 10)      (R = relevant_ids; capped so large product sets are attainable)
  MRR@10    = 1/rank of first r in R within top10, else 0
  nDCG@10   = DCG(gains 2^g-1, log2(rank+1)) / IDCG over the best 10 graded labels
Applicability confusion (rows with expected_applicability): every top-10 returned id gets
  gold in {affected, not_affected, unknown, other_product, unjudged} x pred in {affected, not_affected, unknown}.
  Derived: false_affected_rate = P(pred=affected | gold in {not_affected, other_product}),
  boundary_violations (boundary_not_affected_ids predicted affected), hard_negative@10 rate,
  benign affected-claim rate (no-answer rows with any pred=affected).
"""
import argparse
import json
import math
import os
import random
import sys
import time
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
LABELS = os.path.join(HERE, "labeled_queries.jsonl")
K = 10
# other_product = returned CVE has NVD CPE data and none of it belongs to the queried group
# (the group's CVEs are enumerated exhaustively from raw NVD by build_labels.py);
# unjudged = returned id has no CPE data / no processed record -> excluded from negative rates.
GOLD = ("affected", "not_affected", "unknown", "other_product", "unjudged")
PRED = ("affected", "not_affected", "unknown")


def load_jsonl(p):
    with open(p, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def doc_key(i, collection="knowledge"):
    """Knowledge chunk id -> doc key. CVE ids are used verbatim (no stripping)."""
    return str(i).split("#", 1)[0] if collection == "knowledge" else str(i)


CPE_EVIDENCE = os.path.join(HERE, "other_product_evidence.txt")  # written by build_labels.py
STATS = os.path.join(HERE, "label_stats.json")
_CPE_SET = None


def has_nvd_cpe(cid):
    """Frozen evidence (written by scan_nvd.py from the same raw-NVD snapshot as the labels):
    True if the CVE has >=1 vulnerable CPE match. Since each group's CVEs are enumerated
    exhaustively from that snapshot, such a CVE outside the group's judged set is a CVE whose
    NVD-listed products are all outside the group ('other_product')."""
    global _CPE_SET
    if _CPE_SET is None:
        import hashlib
        raw = open(CPE_EVIDENCE, "rb").read()
        want = json.load(open(STATS, encoding="utf-8")).get("other_product_evidence_sha256")
        if hashlib.sha256(raw).hexdigest() != want:
            raise SystemExit("other_product_evidence.txt does not match label_stats.json (rebuild labels)")
        _CPE_SET = {l.strip() for l in raw.decode("utf-8").splitlines() if l.strip()}
    return cid in _CPE_SET


def topk(ranked, collection="knowledge"):
    out, seen = [], set()
    for i in ranked or []:
        d = doc_key(i, collection)
        if d in seen:
            continue
        seen.add(d)
        out.append(d)
        if len(out) >= K:
            break
    return out


def recall_at_k(top, rel):
    return len(set(top) & set(rel)) / min(len(rel), K)


def mrr_at_k(top, rel):
    rs = set(rel)
    for n, d in enumerate(top, 1):
        if d in rs:
            return 1.0 / n
    return 0.0


def ndcg_at_k(top, grades):
    dcg = sum((2 ** grades.get(d, 0) - 1) / math.log2(n + 1) for n, d in enumerate(top, 1))
    ideal = sorted(grades.values(), reverse=True)[:K]
    idcg = sum((2 ** g - 1) / math.log2(n + 1) for n, g in enumerate(ideal, 1))
    return dcg / idcg if idcg > 0 else 0.0


def boot_ci(vals, n=1000, seed=0):
    if not vals:
        return None
    rng = random.Random(seed)
    m = len(vals)
    means = sorted(sum(vals[rng.randrange(m)] for _ in range(m)) / m for _ in range(n))
    return [round(means[int(0.025 * n)], 4), round(means[int(0.975 * n) - 1], 4)]


def summarize(vals):
    return {"n": len(vals), "mean": round(sum(vals) / len(vals), 4) if vals else None, "ci95": boot_ci(vals)}


def validate(rows, preds, allow_incomplete=False):
    """Reject incomplete / duplicate / errored / foreign submissions for the split."""
    ids = [p.get("id") for p in preds]
    dup = sorted(i for i, c in Counter(ids).items() if c > 1)
    want = {r["id"] for r in rows}
    missing = sorted(want - set(ids))
    foreign = sorted(str(i) for i in set(ids) - want)
    errored = sorted(p["id"] for p in preds if p.get("error") and p.get("id") in want)
    def bad(p):
        rk, ap = p.get("ranked_ids"), p.get("applicability", {})
        if not isinstance(rk, list) or not all(isinstance(i, str) and i for i in rk):
            return True
        if not isinstance(ap, dict) or not all(isinstance(k, str) and v in PRED for k, v in ap.items()):
            return True
        return False
    malformed = sorted(str(p.get("id")) for p in preds if bad(p))
    problems = {"duplicate_ids": dup, "missing": missing, "foreign_ids": foreign, "errored": errored,
                "malformed": malformed}
    if any(problems.values()) and not allow_incomplete:
        raise SystemExit(f"invalid prediction file: {json.dumps(problems)[:600]}")
    return problems


def score(labels, preds, split, allow_incomplete=False, allow_test=False, pred_path="", log=True):
    if split in ("test", "all"):
        if not allow_test:
            raise SystemExit("scoring test/all requires --allow-test (frozen-change runs only); it is logged")
    if split in ("test", "all") and log:  # log=False only for the label-file self-test (oracle preds)
        with open(os.path.join(HERE, "test_runs.log"), "a", encoding="utf-8") as lg:
            lg.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "action": "score",
                                 "split": split, "pred": pred_path}) + "\n")
    rows = [r for r in labels if split in ("all", r["split"])]
    problems = validate(rows, preds, allow_incomplete)
    # ids that are positives in the OTHER split are masked to 'unjudged' (never judged here)
    pos_by_split = {"dev": set(), "test": set()}
    for r in labels:
        pos_by_split[r["split"]].update(d for d, g in r["graded_relevance"].items() if g > 0)
    P = {p["id"]: p for p in preds if not p.get("error")}
    per_q = defaultdict(lambda: defaultdict(list))  # stratum -> metric -> vals
    conf = defaultdict(lambda: {g: Counter() for g in GOLD})
    extra = defaultdict(Counter)
    missing = []
    for r in rows:
        p = P.get(r["id"])
        if p is None:
            missing.append(r["id"])
            continue
        top = topk(p.get("ranked_ids"), r["collection"])
        appl = p.get("applicability") or {}
        st = r["stratum"]
        for bucket in (st, "_overall", f"_tool:{r['tool']}"):
            if r["relevant_ids"]:  # Recall/MRR gated on binary R
                per_q[bucket]["recall@10"].append(recall_at_k(top, r["relevant_ids"]))
                per_q[bucket]["mrr@10"].append(mrr_at_k(top, r["relevant_ids"]))
            if any(g > 0 for g in r["graded_relevance"].values()):  # nDCG gated on IDCG > 0
                per_q[bucket]["ndcg@10"].append(ndcg_at_k(top, r["graded_relevance"]))
        ea = r.get("expected_applicability")
        if ea:
            gold_of = {}
            for g in ("affected", "unknown", "not_affected"):
                for c in ea.get(g, []):
                    gold_of[c] = g
            withheld = set(r.get("withheld_ids") or []) | pos_by_split["test" if r["split"] == "dev" else "dev"]
            for d in top:
                g = "unjudged" if d in withheld else gold_of.get(d)
                if g is None:
                    g = "other_product" if has_nvd_cpe(d) else "unjudged"
                pr = appl.get(d, "unknown")  # absent only (invalid values rejected by validate)
                for bucket in (st, "_overall"):
                    conf[bucket][g][pr] += 1
            bnd = set(r.get("boundary_not_affected_ids") or [])
            for d in top:
                if d in bnd:
                    extra[st]["boundary_ids_in_top10"] += 1
                    if appl.get(d) == "affected":
                        extra[st]["boundary_violations"] += 1
        hn = set(r.get("hard_negative_ids") or [])
        if hn:
            k = len([d for d in top if d in hn])
            extra[st]["hard_neg_rows"] += 1
            extra[st]["hard_neg_in_top10"] += k
            extra[st]["rows_with_hard_neg_at_1"] += int(bool(top) and top[0] in hn)
        if st == "benign_noanswer":
            # NOT an abstention metric: search always returns k hits. Only CVE rows can carry
            # version claims; knowledge rows are reported separately (hits returned only).
            t = "cve" if r["collection"] == "cve" else "knowledge"
            extra[st][f"{t}_rows"] += 1
            extra[st][f"{t}_returned_total"] += len(top)
            if t == "cve":
                extra[st]["cve_rows_with_affected_claim"] += int(any(appl.get(d) == "affected" for d in top))

    out = {"split": split, "k": K, "n_rows": len(rows), "validation": problems,
           "unscored_rows": missing, "strata": {}}
    for bucket in sorted(set(per_q) | set(conf) | set(extra)):
        b = {m: summarize(v) for m, v in per_q[bucket].items()}
        if bucket in conf:
            c = conf[bucket]
            b["applicability_confusion"] = {g: dict(c[g]) for g in GOLD}
            # all status rates are CONDITIONAL on what was retrieved in the top-10 (not end-to-end)
            neg = sum(c[g][p] for g in ("not_affected", "other_product") for p in PRED)
            fa = c["not_affected"]["affected"] + c["other_product"]["affected"]
            b["false_affected_rate"] = round(fa / neg, 4) if neg else None
            tot = sum(sum(c[g].values()) for g in GOLD)
            b["judged_coverage_top10"] = round(1 - sum(c["unjudged"].values()) / tot, 4) if tot else None
            pos = sum(c["affected"].values())
            b["affected_recall_of_status"] = round(c["affected"]["affected"] / pos, 4) if pos else None
            na = sum(c["not_affected"].values())
            b["not_affected_detected_rate"] = round(c["not_affected"]["not_affected"] / na, 4) if na else None
        if bucket in extra:
            b["counters"] = dict(extra[bucket])
        out["strata"][bucket] = b
    return out


def run(labels, split, out_path, allow_test=False):
    if split != "dev" and not allow_test:
        sys.exit("refusing to run the retriever on non-dev split without --allow-test (do not tune on test)")
    if split == "test":  # every frozen test run is logged (append-only) for audit
        with open(os.path.join(HERE, "test_runs.log"), "a", encoding="utf-8") as lg:
            lg.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "action": "run", "out": out_path}) + "\n")
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    sys.path.insert(0, r"E:\model\agent")
    from dispatch import Retriever  # read-only use of the production store; no rebuild
    r = Retriever()
    rows = [x for x in labels if x["split"] == split]
    t0 = time.time()
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        for x in rows:
            try:
                res = r.search(x["collection"], x["query"], k=K * 3 if x["collection"] == "knowledge" else K,
                               rerank=True, prioritize_intel=False)
                ids = (res.get("ids") or [[]])[0]
                metas = (res.get("metadatas") or [[]])[0]
                appl, seen_dk = {}, set()
                for i, m in zip(ids, metas):  # keyed by scored doc key, first occurrence wins
                    dk = doc_key(i, x["collection"])
                    if dk in seen_dk:
                        continue  # first occurrence of the doc decides its status
                    seen_dk.add(dk)
                    s = (m or {}).get("_version_status")
                    if s:
                        appl[dk] = s
                err = None
            except Exception as e:  # keep going; record the failure
                ids, appl, err = [], {}, repr(e)[:300]
            f.write(json.dumps({"id": x["id"], "ranked_ids": ids, "applicability": appl, "error": err}) + "\n")
    meta = {"split": split, "n": len(rows), "seconds": round(time.time() - t0, 1),
            "config": {"k": K, "knowledge_fetch_k": K * 3, "rerank": True, "prioritize_intel": False,
                       "use_cross_encoder": r.use_cross_encoder, "embed_model": r.model_name,
                       "chroma_dir": r.chroma_dir, "fts_db": r.fts_db}}
    json.dump(meta, open(out_path + ".meta.json", "w", encoding="utf-8"), indent=1)
    print(json.dumps(meta))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score")
    s.add_argument("--pred", required=True)
    s.add_argument("--split", default="dev", choices=["dev", "test", "all"])
    s.add_argument("--labels", default=LABELS)
    s.add_argument("--out")
    s.add_argument("--allow-test", action="store_true", help="required to score test/all; appended to test_runs.log")
    s.add_argument("--allow-incomplete", action="store_true",
                   help="score despite missing/duplicate/errored predictions (reported in 'validation')")
    r = sub.add_parser("run")
    r.add_argument("--split", default="dev", choices=["dev", "test"])
    r.add_argument("--labels", default=LABELS)
    r.add_argument("--out", required=True)
    r.add_argument("--allow-test", action="store_true")
    a = ap.parse_args()
    labels = load_jsonl(a.labels)
    if a.cmd == "run":
        run(labels, a.split, a.out, a.allow_test)
        return
    res = score(labels, load_jsonl(a.pred), a.split, a.allow_incomplete, a.allow_test, a.pred)
    txt = json.dumps(res, indent=1)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(txt)
    ov = res["strata"].get("_overall", {})
    print(json.dumps({k: ov.get(k) for k in ("recall@10", "mrr@10", "ndcg@10", "false_affected_rate")}))


if __name__ == "__main__":
    main()
