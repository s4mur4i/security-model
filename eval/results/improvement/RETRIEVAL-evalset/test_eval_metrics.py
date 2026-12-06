"""Self-test of eval_retrieval.py metric math (no retriever). Run: python test_eval_metrics.py"""
import math

import eval_retrieval as E


def approx(a, b):
    assert abs(a - b) < 1e-9, (a, b)


# recall cap / mrr / ndcg on hand-computed cases
approx(E.recall_at_k(["a", "x", "b"], ["a", "b"]), 1.0)
approx(E.recall_at_k(["a"] + [f"x{i}" for i in range(9)], [f"r{i}" for i in range(20)] + ["a"]), 0.1)
approx(E.mrr_at_k(["x", "y", "a"], ["a"]), 1 / 3)
approx(E.mrr_at_k(["x"] * 3, ["a"]), 0.0)
g = {"a": 2, "b": 1}
approx(E.ndcg_at_k(["a", "b"], g), 1.0)
dcg = (2 ** 1 - 1) / math.log2(2) + (2 ** 2 - 1) / math.log2(3)
idcg = 3 / 1 + 1 / math.log2(3)
approx(E.ndcg_at_k(["b", "a"], g), dcg / idcg)
# chunk ids collapse to doc keys, duplicates dropped before the @10 cut
assert E.topk(["wstg:p.md#h:0", "wstg:p.md#h:1", "x"]) == ["wstg:p.md", "x"]

assert E.topk(["CVE-2021-1#junk"], "cve") == ["CVE-2021-1#junk"]  # no CVE stripping
# oracle predictions over the real label file -> perfect scores, zero false-affected
labels = E.load_jsonl(E.LABELS)
preds = []
for r in labels:
    ranked = sorted(r["graded_relevance"], key=lambda d: (-r["graded_relevance"][d], d))
    appl = {}
    ea = r.get("expected_applicability") or {}
    for s in ("affected", "unknown", "not_affected"):
        for c in ea.get(s, []):
            appl[c] = s
    preds.append({"id": r["id"], "ranked_ids": ranked, "applicability": appl})
res = E.score(labels, preds, "all", allow_test=True, log=False)
ov = res["strata"]["_overall"]
assert ov["recall@10"]["mean"] == 1.0 and ov["mrr@10"]["mean"] == 1.0 and ov["ndcg@10"]["mean"] == 1.0, ov
assert ov["false_affected_rate"] in (0.0, None), ov["false_affected_rate"]
# adversarial: everything predicted affected -> boundary violations counted
bad = [dict(p, applicability={d: "affected" for d in (r.get("boundary_not_affected_ids") or []) + p["ranked_ids"]},
            ranked_ids=(r.get("boundary_not_affected_ids") or []) + p["ranked_ids"])
       for p, r in zip(preds, labels)]
res2 = E.score(labels, bad, "all", allow_test=True, log=False)
assert res2["strata"]["boundary_not_affected"]["counters"]["boundary_violations"] > 0
try:
    E.score(labels, preds[:-1], "all", allow_test=True, log=False)
    raise AssertionError("incomplete submission accepted")
except SystemExit:
    pass
try:
    E.score(labels, preds + preds[:1], "all", allow_test=True, log=False)
    raise AssertionError("duplicate submission accepted")
except SystemExit:
    pass
try:
    E.score(labels, preds, "all")
    raise AssertionError("test/all scoring without allow_test accepted")
except SystemExit:
    pass
try:
    E.score(labels, preds + [{"id": "rq-9999", "ranked_ids": [], "applicability": {}}], "all", allow_test=True, log=False)
    raise AssertionError("foreign id accepted")
except SystemExit:
    pass
for badp in ({"id": labels[0]["id"], "ranked_ids": [1, 2], "applicability": {}},
             {"id": labels[0]["id"], "ranked_ids": [], "applicability": {"CVE-1": "maybe"}}):
    try:
        E.score(labels, [badp if p["id"] == badp["id"] else p for p in preds], "all", allow_test=True, log=False)
        raise AssertionError("malformed prediction accepted")
    except SystemExit:
        pass
# an opposite-split positive returned on a dev row is masked to 'unjudged', not 'other_product'
dev_v = next(r for r in labels if r["split"] == "dev" and r.get("expected_applicability"))
test_pos = next(d for r in labels if r["split"] == "test" for d, g in r["graded_relevance"].items() if g > 0 and d.startswith("CVE-"))
pp = [dict(p, ranked_ids=[test_pos], applicability={test_pos: "affected"}) if p["id"] == dev_v["id"] else p
      for p in preds if p["id"] in {r["id"] for r in labels if r["split"] == "dev"}]
res3 = E.score(labels, pp, "dev")
st3 = res3["strata"][dev_v["stratum"]]["applicability_confusion"]
assert st3["unjudged"].get("affected", 0) >= 1 and st3["other_product"].get("affected", 0) == 0, st3
# nDCG is gated on IDCG>0, so unknown-only version rows (empty R, grade-1 ids) are nDCG-scored
assert ov["ndcg@10"]["n"] >= ov["recall@10"]["n"]
print("metric self-test OK;", {k: ov[k]["n"] for k in ("recall@10", "mrr@10", "ndcg@10")})
