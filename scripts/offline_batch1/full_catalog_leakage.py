#!/usr/bin/env python3
"""Identify clean-cohort candidates across the FULL benchmark catalog (B04 foundation).

Reads only; writes eval/results/improvement/F00-offline/leakage/full-catalog.json.
Reuses the same exposure rules as build_leakage_manifest.py (exact traj:ID, expected
CVE, product token) but over all 328 catalog targets instead of the 20-target suite.
"""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "training" / "scripts"))
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
import trajectories_to_mlx as t2m  # noqa: E402
import catalog  # noqa: E402

OUT = REPO / "eval" / "results" / "improvement" / "F00-offline" / "leakage"


def h(msgs):
    return hashlib.sha256(json.dumps(msgs, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def load_rows(path):
    rows = []
    p = Path(path)
    if not p.exists():
        return rows
    for line in p.open(encoding="utf-8"):
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    specs = catalog.load_catalog(suites=["owasp", "control", "vulhub"])

    mlx_train = load_rows(REPO / "data/processed/mlx/train.jsonl")
    mlx_valid = load_rows(REPO / "data/processed/mlx/valid.jsonl")
    rft_train = load_rows(REPO / "data/processed/mlx_rft/train.jsonl")

    source = []
    for name in ("synthetic.jsonl", "webapp_synthetic.jsonl", "vwad_synthetic.jsonl"):
        source.extend(load_rows(REPO / "data/processed/trajectories" / name))
    rendered = {}
    for row in source:
        try:
            rendered[h(t2m.render_messages(row))] = row
        except Exception:
            continue
    mlx_train_src = [rendered[mh] for r in mlx_train if (mh := h(r["messages"])) in rendered]
    mlx_valid_src = [rendered[mh] for r in mlx_valid if (mh := h(r["messages"])) in rendered]
    rft_train_src = [rendered[mh] for r in rft_train if (mh := h(r["messages"])) in rendered]

    # All source ids/CVEs/products present in the training sets, for cheap screening.
    def id_cve_product(row):
        rid = str(row.get("id") or "").lower()
        cve = str(row.get("cve") or "").upper()
        return rid, cve

    train_src = mlx_train_src + mlx_valid_src + rft_train_src
    train_ids = {id_cve_product(r)[0] for r in train_src}
    train_cves = {id_cve_product(r)[1] for r in train_src if id_cve_product(r)[1]}
    # products = a token must appear as a whole word in the user content of some source row
    train_user_blobs = [
        " ".join(str(m.get("content") or "")[:2000] for m in (r.get("messages") or [])
                 if isinstance(m, dict) and m.get("role") == "user").lower()
        for r in train_src
    ]

    # Teacher-win rows (from benchmark_*/teacher_wins.jsonl) contaminate their target's checkpoint.
    teacher_wins = set()
    for d in sorted((REPO / "data/processed/trajectories").glob("benchmark_*")):
        for row in load_rows(d / "teacher_wins.jsonl"):
            tid = (row.get("meta") or {}).get("target_id", "")
            if tid:
                teacher_wins.add(tid)

    per_target = {}
    for spec in specs:
        tid = spec.id
        product = spec.product.lower()
        if tid.startswith("control:"):
            product = ""
        cves = [c.upper() for c in spec.expected_cves]

        tr_exact = 0   # traj:<target-id> prefix (target-specific)
        tr_cve = 0     # expected CVE token in the source row's cve field (target-specific)
        tr_product = 0  # product token in source id or user content (BROAD: may be another lab)
        for row in train_src:
            rid, cve = id_cve_product(row)
            if rid.startswith(f"traj:{tid}".lower()):
                tr_exact += 1
                continue
            if cves and cve and any(c in cve for c in cves):
                tr_cve += 1
                continue
            if product and product in rid:
                tr_product += 1
                continue
            if product:
                low = rid + " " + " ".join(
                    str(m.get("content") or "")[:2000] for m in (row.get("messages") or [])
                    if isinstance(m, dict) and m.get("role") == "user").lower()
                if product in low:
                    tr_product += 1

        strict_hit = tr_exact + tr_cve
        if strict_hit:
            status = "KNOWN_CONTAMINATED"
        elif tid in teacher_wins:
            status = "KNOWN_CONTAMINATED_VIA_TEACHER"
        elif tr_product:
            status = "PRODUCT_OVERLAP_ONLY"
        else:
            status = "NO_OVERLAP"
        per_target[tid] = {
            "suite": spec.suite,
            "runner_kind": spec.runner_kind,
            "product": spec.product,
            "expected_cves": spec.expected_cves,
            "train_rows_exact": tr_exact,
            "train_rows_cve": tr_cve,
            "train_rows_product_only": tr_product,
            "teacher_win": tid in teacher_wins,
            "exposure_status": status,
        }

    # STRICT clean = no target-specific (exact/CVE) hit and no teacher win (product overlap is not
    # target-specific evidence). BROAD clean = additionally no product overlap.
    clean_strict = [t for t, v in per_target.items()
                    if v["exposure_status"] in ("NO_OVERLAP", "PRODUCT_OVERLAP_ONLY")]
    clean = [t for t, v in per_target.items() if v["exposure_status"] == "NO_OVERLAP"]
    clean_vulhub = [t for t in clean if t.startswith("vulhub:")]
    clean_owasp = [t for t in clean if t.startswith("owasp:")]
    clean_control = [t for t in clean if t.startswith("control:")]
    clean_strict_vulhub = [t for t in clean_strict if t.startswith("vulhub:")]

    summary = {
        "catalog_targets": len(specs),
        "contaminated_strict": sum(
            1 for v in per_target.values() if v["exposure_status"] == "KNOWN_CONTAMINATED"),
        "contaminated_via_teacher": sum(
            1 for v in per_target.values() if v["exposure_status"] == "KNOWN_CONTAMINATED_VIA_TEACHER"),
        "product_overlap_only": sum(
            1 for v in per_target.values() if v["exposure_status"] == "PRODUCT_OVERLAP_ONLY"),
        "flagged_total": sum(
            1 for v in per_target.values() if v["exposure_status"] != "NO_OVERLAP"),
        "clean_broad": len(clean),
        "clean_broad_vulhub": len(clean_vulhub),
        "clean_strict": len(clean_strict),
        "clean_strict_vulhub": len(clean_strict_vulhub),
        "clean_owasp": len(clean_owasp),
        "clean_control": len(clean_control),
        "clean_target_ids_broad": sorted(clean),
        "clean_target_ids_strict": sorted(clean_strict),
        "rules": {
            "exact": "traj:<target-id> prefix (target-specific)",
            "cve": "expected CVE token in source row cve (target-specific)",
            "product": "product token in source id/user content (BROAD; not target-specific evidence)",
            "teacher": "benchmark teacher-win metadata (target-specific)",
        },
        "limitations": [
            "Strict = exact/CVE/teacher only (target-specific). Broad adds product-token overlap, which",
            "  can flag a different lab for the same product and is NOT target-specific evidence.",
            "Neither rule proves checkpoint membership; a hit is exposure, not memorization.",
            "No sealed-final inventory exists; this is a dataset-assignment proxy over synthetic/teacher",
            "  sources only.",
        ],
    }

    (OUT / "full-catalog.json").write_text(
        json.dumps({"summary": summary, "per_target": per_target}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
