#!/usr/bin/env python3
"""Merge per-source JSONL, dedup across sources, cap, shuffle, split 95/5.

Usage: python -I merge_split.py <processed_dir>
Reads  <processed_dir>/*.jsonl  (excluding train/val outputs)
Writes <processed_dir>/train.jsonl, val.jsonl, STATS.txt

Env: VAL_FRAC (default 0.05), SEED (default 42),
     SOURCE_CAP (default 0 = no cap) — max examples kept per source so one big
     source (NVD) can't dominate; applied after per-source shuffle.
"""
import glob
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jsonl_lib import text_hash  # noqa: E402

OUTPUTS = {"train.jsonl", "val.jsonl"}


def main():
    pdir = sys.argv[1]
    val_frac = float(os.environ.get("VAL_FRAC", "0.05"))
    seed = int(os.environ.get("SEED", "42"))
    cap = int(os.environ.get("SOURCE_CAP", "0"))
    rng = random.Random(seed)

    files = [f for f in sorted(glob.glob(os.path.join(pdir, "*.jsonl")))
             if os.path.basename(f) not in OUTPUTS]
    seen = set()
    merged = []
    per_source = {}
    dup_cross = 0

    for f in files:
        source = os.path.splitext(os.path.basename(f))[0]
        rows = []
        for line in open(f):
            line = line.strip()
            if not line:
                continue
            ex = json.loads(line)
            rows.append(ex)
        rng.shuffle(rows)
        if cap:
            rows = rows[:cap]
        kept = 0
        for ex in rows:
            hh = text_hash(ex["instruction"], ex["output"])
            if hh in seen:
                dup_cross += 1
                continue
            seen.add(hh)
            merged.append(ex)
            kept += 1
        per_source[source] = kept

    rng.shuffle(merged)
    n_val = int(len(merged) * val_frac)
    val, train = merged[:n_val], merged[n_val:]

    def dump(path, rows):
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            for ex in rows:
                json.dump(ex, fh, ensure_ascii=False)
                fh.write("\n")
        os.replace(tmp, path)

    dump(os.path.join(pdir, "train.jsonl"), train)
    dump(os.path.join(pdir, "val.jsonl"), val)

    stats = [
        "# Phase 2 dataset stats",
        f"total examples : {len(merged)}",
        f"train / val    : {len(train)} / {len(val)}  (val_frac={val_frac})",
        f"cross-source dups dropped : {dup_cross}",
        f"source cap     : {cap or 'none'}",
        "",
        "per source (kept after cap + cross-dedup):",
    ]
    for s, n in sorted(per_source.items(), key=lambda x: -x[1]):
        stats.append(f"  {s:12} {n}")
    report = "\n".join(stats)
    open(os.path.join(pdir, "STATS.txt"), "w").write(report + "\n")
    print(report, flush=True)


if __name__ == "__main__":
    main()
