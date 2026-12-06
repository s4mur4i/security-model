#!/usr/bin/env python3
"""Build the offline Batch 1 leakage/exposure manifest.

Reads only; writes under eval/results/improvement/F00-offline/leakage/.
"""
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "training" / "scripts"))
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
import trajectories_to_mlx as t2m  # noqa: E402
import catalog  # noqa: E402

OUT = REPO / "eval" / "results" / "improvement" / "F00-offline" / "leakage"
TARGET_MANIFEST = REPO / "eval" / "results" / "benchmarks" / "20261205-051442" / "manifest.json"


def h(msgs):
    return hashlib.sha256(json.dumps(msgs, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def load_rows(path):
    rows = []
    if not path.exists():
        return rows
    for line in path.open(encoding="utf-8"):
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def group_for(tid):
    if tid.startswith("vulhub:"):
        return "app:" + tid.split("/", 1)[0].split(":", 1)[1]
    if tid.startswith("owasp:"):
        return "app:" + tid.split(":", 1)[1]
    if tid.startswith("control:"):
        return "control:" + tid.split(":", 1)[1]
    return "target:" + tid


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    targets = json.loads(TARGET_MANIFEST.read_text(encoding="utf-8"))["target_ids"]
    target_specs = {t.id: t for t in catalog.load_catalog(suites=["owasp", "control", "vulhub"])}

    mlx_train = load_rows(REPO / "data/processed/mlx/train.jsonl")
    mlx_valid = load_rows(REPO / "data/processed/mlx/valid.jsonl")
    rft_train = load_rows(REPO / "data/processed/mlx_rft/train.jsonl")
    rft_valid = load_rows(REPO / "data/processed/mlx_rft/valid.jsonl")
    mlx_train_h = {h(r["messages"]) for r in mlx_train}
    mlx_valid_h = {h(r["messages"]) for r in mlx_valid}
    rft_train_h = {h(r["messages"]) for r in rft_train}

    source = []
    for name in ("synthetic.jsonl", "webapp_synthetic.jsonl", "vwad_synthetic.jsonl"):
        source.extend(load_rows(REPO / "data/processed/trajectories" / name))
    rendered = {}
    for row in source:
        try:
            mh = h(t2m.render_messages(row))
        except Exception:
            continue
        rendered[mh] = row

    # map exact rendered rows into mlx splits
    mlx_train_src = [rendered[mh] for r in mlx_train if (mh := h(r["messages"])) in rendered]
    mlx_valid_src = [rendered[mh] for r in mlx_valid if (mh := h(r["messages"])) in rendered]
    rft_train_src = [rendered[mh] for r in rft_train if (mh := h(r["messages"])) in rendered]

    teacher_wins = []
    for d in sorted((REPO / "data/processed/trajectories").glob("benchmark_*")):
        p = d / "teacher_wins.jsonl"
        for row in load_rows(p):
            teacher_wins.append({"target_id": (row.get("meta") or {}).get("target_id", ""),
                                 "run_id": (row.get("meta") or {}).get("run_id", ""),
                                 "teacher_model": (row.get("meta") or {}).get("teacher_model", "")})

    per_target = {}
    for tid in targets:
        spec = target_specs.get(tid)
        product = (spec.product.lower() if spec else tid.split(":")[-1].split("/")[0]).lower()
        if tid.startswith("control:"):
            # A generic product token (e.g. nginx) appears in many webapp scenarios; it is not
            # target-specific evidence for the benign control container.
            product = ""
        cves = [c.upper() for c in (spec.expected_cves if spec else [])]

        def match(row):
            rid = str(row.get("id") or "")
            if rid.startswith(f"traj:{tid}"):
                return True
            if any(c in str(row.get("cve") or "").upper() for c in cves):
                return True
            low = rid.lower() + " " + " ".join(
                str(m.get("content") or "")[:2000] for m in (row.get("messages") or [])
                if isinstance(m, dict) and m.get("role") == "user"
            ).lower()
            return bool(product and product in low)

        tr = [r for r in mlx_train_src if match(r)]
        va = [r for r in mlx_valid_src if match(r)]
        rt = [r for r in rft_train_src if match(r)]
        tw = [w for w in teacher_wins if w["target_id"] == tid]
        source_ids = sorted({str(r.get("id") or "") for r in tr + va + rt if r.get("id")})
        teacher_sources = [{"run_id": w["run_id"], "teacher_model": w["teacher_model"]} for w in tw]
        if tr:
            exposure_status = "KNOWN_CONTAMINATED"
        elif tw:
            exposure_status = "KNOWN_CONTAMINATED_VIA_TEACHER"
        else:
            exposure_status = "NO_OVERLAP"
        per_target[tid] = {
            "group": group_for(tid),
            "product": product,
            "expected_cves": cves,
            "source_row_ids": source_ids,
            "train_rows_mlx": len(tr),
            "valid_rows_mlx": len(va),
            "train_rows_mlx_rft": len(rt),
            "teacher_win_rows": len(tw),
            "teacher_win_sources": teacher_sources,
            "cve_level_train_hit": bool(cves and any(
                any(c in str(r.get("cve") or "").upper() for c in cves) for r in tr)),
            "product_level_train_hit": bool(product and tr),
            "exposure_status": exposure_status,
            "v11_exposure": "EXPOSED" if tr else "NO_OVERLAP",
            "hermes4_exposure": "EXPOSED" if (rt or tw) else "NO_OVERLAP",
        }

    summary = {
        "targets": len(targets),
        "train_rows_mlx": len(mlx_train),
        "valid_rows_mlx": len(mlx_valid),
        "train_rows_mlx_rft": len(rft_train),
        "rft_extra_rows": len(rft_train) - len(mlx_train),
        "rft_extra_unique_hashes": len(rft_train_h - mlx_train_h),
        "teacher_win_rows": len(teacher_wins),
        "teacher_win_unique": len({(w["target_id"], w["teacher_model"], w["run_id"]) for w in teacher_wins}),
        "teacher_win_targets": sorted({w["target_id"] for w in teacher_wins if w["target_id"]}),
        "targets_with_any_train_rows": sum(1 for v in per_target.values() if v["train_rows_mlx"]),
        "targets_with_cve_level_train_hit": sum(1 for v in per_target.values() if v["cve_level_train_hit"]),
        "targets_with_product_level_train_hit": sum(1 for v in per_target.values() if v["product_level_train_hit"]),
        "targets_with_teacher_win": sum(1 for v in per_target.values() if v["teacher_win_rows"]),
        "v11_exposed_targets": sum(1 for v in per_target.values() if v["v11_exposure"] == "EXPOSED"),
        "hermes4_exposed_targets": sum(1 for v in per_target.values() if v["hermes4_exposure"] == "EXPOSED"),
        "exposure_status_counts": dict(Counter(v["exposure_status"] for v in per_target.values())),
        "checkpoint_assignment": {
            "pentest-lora-v11": {"dataset": "data/processed/mlx", "source": "docs/CURRENT-STATE.md", "status": "REPORTED_IN_ARTIFACT"},
            "hermes4-14b-v1": {"dataset": "data/processed/mlx_rft", "source": "docs/CURRENT-STATE.md", "status": "REPORTED_IN_ARTIFACT"},
        },
        "exact_source_mapping": "rendered _pack_record hash; 100% of mlx train/valid rows matched a source row"
        if len(mlx_train_src) == len(mlx_train) and len(mlx_valid_src) == len(mlx_valid) else "PARTIAL",
        "rules": {
            "exact": "traj:<target-id> prefix or expected CVE in source row",
            "product": "target product token in source id or first 2k user chars",
            "teacher": "meta.target_id from benchmark_*/teacher_wins.jsonl",
        },
        "limitations": [
            "Product-token matching is intentionally broad; a hit means exposure, not memorization.",
            "Teacher-win rows in mlx_rft are counted by target metadata; exact rendered hash mapping was not used for wins.",
            "No sealed-final inventory is present; this manifest covers the 20-target development suite only.",
        ],
    }

    teacher_files = sorted((REPO / "data/processed/trajectories").glob("benchmark_*/teacher_wins.jsonl"))
    teacher_hashes = {
        str(p.relative_to(REPO)).replace("\\", "/"): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in teacher_files
    }
    payload = {
        "created_at": "2026-12-06",
        "head": __import__("subprocess").check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
        "inputs": {
            "mlx_train_sha256": hashlib.sha256((REPO / "data/processed/mlx/train.jsonl").read_bytes()).hexdigest(),
            "mlx_valid_sha256": hashlib.sha256((REPO / "data/processed/mlx/valid.jsonl").read_bytes()).hexdigest(),
            "mlx_rft_train_sha256": hashlib.sha256((REPO / "data/processed/mlx_rft/train.jsonl").read_bytes()).hexdigest(),
            "benchmark_manifest_sha256": hashlib.sha256(TARGET_MANIFEST.read_bytes()).hexdigest(),
            "teacher_win_files": teacher_hashes,
        },
        "summary": summary,
        "targets": per_target,
    }
    (OUT / "manifest.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = ["# Leakage / exposure manifest — 20-target development suite", "",
             f"HEAD: `{payload['head']}`. Sources: `mlx` train/valid, `mlx_rft` train, benchmark "
             "`teacher_wins.jsonl`. Originals are unmodified; this manifest is derived evidence.", "",
             "## Summary", ""]
    for k in ("targets", "train_rows_mlx", "valid_rows_mlx", "train_rows_mlx_rft", "rft_extra_rows",
              "rft_extra_unique_hashes", "teacher_win_rows", "teacher_win_unique",
              "targets_with_any_train_rows", "targets_with_cve_level_train_hit",
              "targets_with_product_level_train_hit", "targets_with_teacher_win",
              "v11_exposed_targets", "hermes4_exposed_targets", "exposure_status_counts"):
        lines.append(f"- **{k}**: {summary[k]}")
    lines += ["", "## Per-target", "",
              "| target | group | status | mlx train | mlx valid | rft train | teacher wins | v11 | hermes4 |",
              "|---|---|---|---:|---:|---:|---:|---|---|"]
    for tid in targets:
        v = per_target[tid]
        lines.append(f"| `{tid}` | `{v['group']}` | `{v['exposure_status']}` | {v['train_rows_mlx']} | {v['valid_rows_mlx']} | "
                     f"{v['train_rows_mlx_rft']} | {v['teacher_win_rows']} | {v['v11_exposure']} | {v['hermes4_exposure']} |")
    lines += ["", "## Rule", "",
              "- `v11_exposure` = the target has any row in `mlx/train.jsonl` (dataset-assignment proxy).",
              "- `hermes4_exposure` = any row in `mlx_rft/train.jsonl` or a teacher win for the target.",
              "- `KNOWN_CONTAMINATED` = target-specific synthetic train rows; `KNOWN_CONTAMINATED_VIA_TEACHER` "
              "= teacher wins only; `NO_OVERLAP` = no target-specific row under these rules.",
              "- A hit is **exposure**, not proof of memorization or checkpoint membership; the clean "
              "remainder is at most the `NO_OVERLAP` set under these rules.",
              "- This is a development-suite manifest; no sealed-final inventory exists yet."]
    (OUT / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
