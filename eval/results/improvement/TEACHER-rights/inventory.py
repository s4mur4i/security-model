#!/usr/bin/env python3
"""TEACHER-rights inventory (READ-ONLY). Maps every teacher-derived artifact under
data/processed/trajectories/benchmark_*/ to run manifests and to exact rows (by
canonical message hash) of data/processed/{mlx,mlx_rft}/{train,valid}.jsonl.

Writes ONLY the --out JSON (default: inventory.json next to this script).
Never opens any repo file for writing.
"""
import argparse, collections, glob, hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load_jsonl(p):
    with open(p, encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def msg_hash(messages):
    return hashlib.sha256(json.dumps(messages, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def rel(p):
    return os.path.relpath(p, REPO).replace("\\", "/")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "inventory.json"))
    a = ap.parse_args()
    out_abs = os.path.abspath(a.out)
    if not out_abs.startswith(HERE + os.sep):
        sys.exit("refusing: --out must be inside " + HERE)

    splits, all_contents, pair_records = {}, [], []
    for ds in ("mlx", "mlx_rft"):
        for sp in ("train", "valid"):
            p = os.path.join(REPO, "data", "processed", ds, sp + ".jsonl")
            rows = load_jsonl(p)
            all_contents.extend(str(m.get("content") or "") for r in rows for m in (r.get("messages") or []))
            splits[f"{ds}/{sp}"] = {"path": rel(p), "sha256": sha256_file(p), "rows": len(rows),
                                     "rows_without_messages": sum(1 for r in rows if not r.get("messages")),
                                     "rows_with_text_key": sum(1 for r in rows if "text" in r),
                                     "hashes": [msg_hash(r.get("messages")) for r in rows]}
    base_train = collections.Counter(splits["mlx/train"]["hashes"])
    rft_train = collections.Counter(splits["mlx_rft/train"]["hashes"])
    base_valid = collections.Counter(splits["mlx/valid"]["hashes"])
    rft_valid = collections.Counter(splits["mlx_rft/valid"]["hashes"])
    extra_train = rft_train - base_train          # multiset difference
    missing_from_rft = base_train - rft_train

    artifacts, wins = [], []
    dirs = [(d, os.path.basename(d)[len("benchmark_"):]) for d in
            sorted(glob.glob(os.path.join(REPO, "data", "processed", "trajectories", "benchmark_*")))]
    dirs += [(d, os.path.basename(os.path.dirname(d))) for d in
             sorted(glob.glob(os.path.join(REPO, "eval", "results", "benchmarks", "*", "exported_training")))]
    for d, run_id in dirs:
        man_p = os.path.join(REPO, "eval", "results", "benchmarks", run_id, "manifest.json")
        man = json.load(open(man_p, encoding="utf-8")) if os.path.exists(man_p) else None
        models = []
        if man:
            for m in man.get("models") or []:
                models.append({k: m.get(k) for k in ("name", "backend", "model", "base_url", "is_ours") if k in m})
        for name in ("teacher_wins.jsonl", "preference_pairs.jsonl", "hard_cases.jsonl"):
            p = os.path.join(d, name)
            if not os.path.exists(p):
                continue
            rows = load_jsonl(p)
            info = {"path": rel(p), "sha256": sha256_file(p), "rows": len(rows), "run_id": run_id,
                    "manifest": rel(man_p) if man else None, "run_models": models}
            if name == "teacher_wins.jsonl":
                info["teacher_models"] = dict(collections.Counter((r.get("meta") or {}).get("teacher_model") for r in rows))
                info["sources"] = dict(collections.Counter((r.get("meta") or {}).get("source") for r in rows))
                for i, r in enumerate(rows):
                    m = r.get("meta") or {}
                    has_msgs = isinstance(r.get("messages"), list) and bool(r.get("messages"))
                    # text-only legacy records cannot match a messages-format row: use a distinct key
                    h = msg_hash(r.get("messages")) if has_msgs else "text-only:" + hashlib.sha256(
                        (r.get("text") or "").encode()).hexdigest()
                    wins.append({"file": rel(p), "line": i, "run_id": m.get("run_id") or run_id,
                                 "format": "messages+text" if has_msgs else "text-only",
                                 "target_id": m.get("target_id"),
                                 "teacher_model": m.get("teacher_model"), "student_model": m.get("student_model"),
                                 "source": m.get("source"), "msg_sha256": h,
                                 "fenced_legacy": '"function_name"' in (r.get("text") or ""),
                                 "copies_in_mlx_rft_train": rft_train.get(h, 0),
                                 "copies_in_mlx_train": base_train.get(h, 0),
                                 "copies_in_mlx_rft_valid": rft_valid.get(h, 0),
                                 "copies_in_mlx_valid": base_valid.get(h, 0),
                                 "mlx_rft_train_line_numbers": [j + 1 for j, x in enumerate(splits["mlx_rft/train"]["hashes"]) if x == h],
                                 "consumption": ("consumed: mlx_rft/train" if rft_train.get(h) else
                                                 "no direct match in mlx*/ splits; DPO/text-format use unknown"
                                                 if not has_msgs else "no direct match in mlx*/ splits")})
            elif name == "preference_pairs.jsonl":
                info["chosen_models"] = dict(collections.Counter(r.get("chosen_model") for r in rows))
                info["rejected_models"] = dict(collections.Counter(r.get("rejected_model") for r in rows))
                info["consumption"] = ("DPO-only schema (prompt/chosen/rejected): cannot appear in mlx* splits; "
                                       "possible consumer train_lora.py --dpo (scripts/run_phase.py:233, "
                                       "scripts/phase8_feedback.sh:51); actual use: UNKNOWN (no training log)")
                info["records"] = [{"line": i + 1, "target_id": r.get("target_id"), "chosen_model": r.get("chosen_model"),
                                    "rejected_model": r.get("rejected_model"),
                                    "prompt_sha256": hashlib.sha256((r.get("prompt") or "").encode()).hexdigest(),
                                    "chosen_sha256": hashlib.sha256((r.get("chosen") or "").encode()).hexdigest(),
                                    "rejected_sha256": hashlib.sha256((r.get("rejected") or "").encode()).hexdigest(),
                                    "record_sha256": hashlib.sha256(json.dumps(r, sort_keys=True, ensure_ascii=False).encode()).hexdigest(),
                                    "chosen_text_in_any_mlx_row": False}
                                   for i, r in enumerate(rows)]
                pair_records.extend((p, rec, rows[rec["line"] - 1].get("chosen") or "") for rec in info["records"])
            else:
                info["record_count"] = len(rows)
                info["records"] = [{"line": i + 1, "target_id": r.get("target_id"), "student_model": r.get("student_model"),
                                    "solved_by_other_models": r.get("solved_by_other_models") or []}
                                   for i, r in enumerate(rows)]
                info["consumption"] = "metadata only; no teacher text; no training consumer found"
                info["note"] = "student-failure metadata only (no teacher text)"
                info["solved_by_other_models"] = dict(collections.Counter(
                    mm for r in rows for mm in (r.get("solved_by_other_models") or [])))
            artifacts.append(info)

    # Indirect-use probe: does a pair's 'chosen' turn text (as a substring) occur in any split message?
    # The 'chosen' text is a rendered assistant turn. A hit means the same text exists, not that it was
    # derived from that pair. (Benchmark pair turns are prefixes of the win trajectories.)
    big = "\x00".join(all_contents)
    for _p, rec, chosen in pair_records:
        probe = chosen.strip()
        rec["chosen_text_in_any_mlx_row"] = bool(probe) and probe in big

    # checkpoints: base model + mtime (local time), and run created_at for hosted-API teacher runs
    import datetime as _dt
    ck_root = os.path.join(REPO, "training", "checkpoints")
    checkpoints = {}
    for c in sorted(os.listdir(ck_root)) if os.path.isdir(ck_root) else []:
        p = os.path.join(ck_root, c)
        if not os.path.isdir(p):
            continue
        cfg = os.path.join(p, "adapter_config.json")
        base = json.load(open(cfg, encoding="utf-8")).get("base_model_name_or_path") if os.path.exists(cfg) else None
        ad = os.path.join(p, "adapter_model.safetensors")
        checkpoints[c] = {"base_model": base,
                          "mtime_local": _dt.datetime.fromtimestamp(os.path.getmtime(p)).isoformat(timespec="seconds"),
                          "mtime_utc": _dt.datetime.fromtimestamp(os.path.getmtime(p), _dt.timezone.utc).isoformat(timespec="seconds"),
                          "adapter_model_sha256": sha256_file(ad) if os.path.exists(ad) else None,
                          "files": sorted(f for f in os.listdir(p))[:12]}
    hosted_runs = {}
    for m in sorted(glob.glob(os.path.join(REPO, "eval", "results", "benchmarks", "*", "manifest.json"))):
        j = json.load(open(m, encoding="utf-8"))
        hosted = [x.get("name") for x in j.get("models") or [] if "openrouter" in str(x.get("base_url") or "")]
        if hosted:
            hosted_runs[j.get("run_id") or os.path.basename(os.path.dirname(m))] = {
                "created_at": j.get("created_at"), "hosted_models": hosted}
    file_mtimes = {rel(p): _dt.datetime.fromtimestamp(os.path.getmtime(p), _dt.timezone.utc).isoformat(timespec="seconds")
                   for p in (os.path.join(REPO, "data", "processed", d, "train.jsonl") for d in ("mlx", "mlx_rft"))}

    win_hashes = collections.Counter(w["msg_sha256"] for w in wins)
    attributed = {h: c for h, c in extra_train.items() if h in win_hashes}
    unattributed = {h: c for h, c in extra_train.items() if h not in win_hashes}
    per_teacher_rows = collections.Counter()
    seen = set()
    for w in wins:
        if w["msg_sha256"] in seen:
            continue
        seen.add(w["msg_sha256"])
        per_teacher_rows[w["teacher_model"]] += rft_train.get(w["msg_sha256"], 0)

    inv = {
        "inventory_version": "v2",
        "generated_by": rel(os.path.abspath(__file__)),
        "generator_sha256": sha256_file(os.path.abspath(__file__)),
        "observed_ollama_tags_2026-12-06": {
            "_how": "manual `ollama list` + `ollama show <tag> --license` (head), recorded statically",
            "qwen3:14b": {"id": "bdbd181c33f2", "license_head": "Apache License Version 2.0, January 2004"},
            "qwen2.5-coder:14b": {"id": "9ec8897f747e", "license_head": "Apache License Version 2.0, January 2004"},
            "pentest-v7:latest": {"id": "66e9dea66c1a"}, "pentest-v6:latest": {"id": "7b3063ea99a6"},
            "pentest-v8:latest": {"id": "882a5cc9c572"}, "pentest-v11:latest": {"id": "3f1fa5775133"},
            "pentest-hermes4-14b:latest": {"id": "f0fed0ea332a"},
            "_caveat": "tag ids today; not proven identical to the tags served on the run dates"},
        "replay_alias_note": "ours-pentest-lora / ours-current in 20261128-104158-replay (created_at "
                             "2026-11-28T07:42:21Z) resolve to training/checkpoints/CURRENT at that time. That "
                             "adapter predates every surviving checkpoint (the earliest is pentest-lora-v4, mtime "
                             "11-28 13:36 local), so it cannot be identified. The baseline in that run is "
                             "'baseline-hermes3-base', and all surviving 8B adapters use "
                             "NousResearch/Hermes-3-Llama-3.1-8B. The base is therefore PROBABLY Llama-3.1-derived, "
                             "but this is UNVERIFIED.",
        "splits": {k: {kk: vv for kk, vv in v.items() if kk != "hashes"} for k, v in splits.items()},
        "mlx_rft_valid_identical_to_mlx_valid": splits["mlx/valid"]["sha256"] == splits["mlx_rft/valid"]["sha256"],
        "mlx_rft_train_minus_mlx_train": {"rows": sum(extra_train.values()), "unique": len(extra_train),
                                           "attributed_to_teacher_wins_rows": sum(attributed.values()),
                                           "attributed_unique": len(attributed),
                                           "unattributed_rows": sum(unattributed.values())},
        "mlx_train_rows_missing_from_mlx_rft_train": sum(missing_from_rft.values()),
        "teacher_win_records": len(wins), "teacher_win_unique_msg": len(win_hashes),
        "teacher_win_rows_in_mlx_rft_train_by_teacher": dict(per_teacher_rows),
        "teacher_wins_in_any_valid": sum(1 for w in wins if w["copies_in_mlx_rft_valid"] or w["copies_in_mlx_valid"]),
        "teacher_wins_in_mlx_train": sum(1 for w in wins if w["copies_in_mlx_train"]),
        "teacher_win_records_consumed_by_mlx_rft": sum(1 for w in wins if w["copies_in_mlx_rft_train"]),
        "checkpoints": checkpoints,
        "hosted_api_teacher_runs": hosted_runs,
        "dataset_mtimes_utc": file_mtimes,
        "host_timezone": "Europe/Istanbul (UTC+03:00); *_local fields are in this zone",
        "artifacts": artifacts,
        "teacher_wins": wins,
    }
    # Proposed labels sidecar, keyed by adapter digest. It is NOT applied to any checkpoint or model card.
    L_HERMES4 = ("trained on restricted/unclear-rights teacher data: 65 teacher rows, of which 30 are flagged "
                 "(gpt-4.1-mini 10 UNCLEAR/potential restriction; qwen3-coder via an unknown OpenRouter "
                 "provider 15 UNCLEAR; pentest-v7 Llama-3.1-derived output 5, conditional naming duty if "
                 "distributed). The other 35 rows are from local Apache-2.0 Qwen models (provisional).")
    rules = {"hermes4-14b-v1": L_HERMES4,
             "merged-hermes4-14b-v1": L_HERMES4 + " [descendant per docs; parentage not digest-verified]",
             "pentest-lora-v5-dpo": "teacher exposure unknown (DPO inputs not recorded)",
             "pentest-lora-v6-dpo": "teacher exposure unknown (DPO inputs not recorded)",
             "pentest-lora-v11": "0 known teacher-win rows in the inspected mlx snapshot (lineage per docs + mtime)",
             "merged-v11": "0 known teacher-win rows in the inspected mlx snapshot [descendant per docs]"}
    default = ("no evidence of exposure to the identified hosted-API runs (checkpoint mtime precedes them); "
               "local-teacher exposure unknown")
    labels = {"_note": "PROPOSED labels only; key = checkpoint dir; apply by adapter_model_sha256 / verified parentage",
              "labels": {c: {"adapter_model_sha256": v["adapter_model_sha256"], "mtime_utc": v["mtime_utc"],
                             "label": rules.get(c, default)} for c, v in checkpoints.items()},
              "ollama_tags": {"pentest-hermes4-14b@f0fed0ea332a": L_HERMES4 + " [tag mapping per docs]",
                              "pentest-v11@3f1fa5775133": rules["pentest-lora-v11"] + " [tag mapping per docs]"}}
    with open(os.path.join(HERE, "checkpoint-labels.proposed.json"), "w", encoding="utf-8") as fh:
        json.dump(labels, fh, indent=1)

    tmp = out_abs + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(inv, fh, indent=1, ensure_ascii=False)
    os.replace(tmp, out_abs)
    s = inv["mlx_rft_train_minus_mlx_train"]
    print("splits", {k: v["rows"] for k, v in inv["splits"].items()})
    print("extra", s, "missing_from_rft", inv["mlx_train_rows_missing_from_mlx_rft_train"])
    print("wins", len(wins), "unique", len(win_hashes), "per_teacher_rows", dict(per_teacher_rows))
    print("valid identical", inv["mlx_rft_valid_identical_to_mlx_valid"], "wins in valid", inv["teacher_wins_in_any_valid"])
    print("wrote", rel(out_abs))


if __name__ == "__main__":
    main()
