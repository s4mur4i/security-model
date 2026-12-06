#!/usr/bin/env python3
"""TEACHER-rights: inventory teacher-derived training rows and build a VERSIONED
exclusion re-split of `data/processed/mlx_rft` WITHOUT touching any original file.

Read-only by default. Two sub-commands:

  inventory   Map every teacher-derived artifact (benchmark_*/teacher_wins.jsonl,
              benchmark_*/preference_pairs.jsonl, benchmark_*/hard_cases.jsonl) to
              run manifests, teacher backends, targets, and exact rows (by message
              hash) in data/processed/{mlx,mlx_rft}/{train,valid}.jsonl.
              Writes ONLY --out (JSON).

  resplit     Apply one exclusion policy to data/processed/mlx_rft and compute the
              resulting train/valid files IN MEMORY: counts, sha256, row-level,
              source(entity)-level and group-level disjointness, and a manifest.
              Default is DRY RUN: prints/writes only the manifest (--manifest-out).
              With --write --out-root DIR it writes DIR/{train,valid}.jsonl and
              DIR/MANIFEST.json using exclusive-create (never overwrites), and
              refuses any DIR that is (or is inside) an input directory.

Policies (exact exclusion rules; see PROPOSAL.md):
  no-teacher                 drop every mlx_rft/train row whose message hash equals
                             the message hash of ANY record in ANY
                             benchmark_*/teacher_wins.jsonl (all teachers, incl.
                             our own earlier checkpoints). Proposed output:
                             data/processed/mlx_rft_v2_no_teacher/
  apache-local-teachers      same, but KEEP rows whose teacher is in the
                             allow-list {ollama-qwen3_14b, ollama-qwen2.5-coder_14b}
                             (locally served Apache-2.0 open weights). Proposed
                             output: data/processed/mlx_rft_v2_apache_local_teachers/
  exclude-teachers:<a,b,...> drop only rows from the named meta.teacher_model values.

Fail-closed invariants (abort with exit 2 if violated):
  * every input file's sha256 is identical at start and end of the run;
  * every KEPT train row is either a row of data/processed/mlx/train.jsonl or an
    allow-listed teacher row (no unattributed rows survive);
  * every mlx_rft/train row not in mlx/train is attributed to a teacher_wins record;
  * kept teacher rows reproduce exactly what training/scripts/trajectories_to_mlx.py
    blend_live_and_synthetic() would emit for the same kept wins (order + multiplicity);
  * output train/valid are row-disjoint and entity(source)-disjoint.

Usage (run from repo root; -B keeps imports from writing __pycache__):
  .venv\\Scripts\\python.exe -B eval\\results\\improvement\\TEACHER-rights\\teacher_resplit.py inventory \\
      --out eval\\results\\improvement\\TEACHER-rights\\teacher-inventory.json
  .venv\\Scripts\\python.exe -B eval\\results\\improvement\\TEACHER-rights\\teacher_resplit.py resplit \\
      --policy no-teacher --manifest-out eval\\results\\improvement\\TEACHER-rights\\dryrun-no-teacher.json
"""
import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True  # never drop __pycache__ into training/scripts

SCRIPT_VERSION = "teacher-resplit/1.1"
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
TRAIN_SCRIPTS = os.path.join(REPO, "training", "scripts")
sys.path.insert(0, TRAIN_SCRIPTS)
import trajectories_to_mlx as t2m  # noqa: E402  (read-only import of the canonical renderer/splitter)

P = lambda *a: os.path.join(REPO, *a)  # noqa: E731
TRAJ = P("data", "processed", "trajectories")
MLX = P("data", "processed", "mlx")
RFT = P("data", "processed", "mlx_rft")
BENCH = P("eval", "results", "benchmarks")
SOURCES = ("synthetic.jsonl", "webapp_synthetic.jsonl", "vwad_synthetic.jsonl")
APACHE_LOCAL = ("ollama-qwen3_14b", "ollama-qwen2.5-coder_14b")
PROPOSED_OUT = {
    "no-teacher": "data/processed/mlx_rft_v2_no_teacher",
    "apache-local-teachers": "data/processed/mlx_rft_v2_apache_local_teachers",
}
# Pinned sha256 of data/processed/mlx_rft/train.jsonl recorded by the F00 leakage manifest
# (eval/results/improvement/F00-offline/leakage/manifest.json); reported, not enforced.
F00_PINNED_RFT_TRAIN = "2a2e0be25be83225478d905e4e99e69876b0906d174fd3a6fe2e9d973130c3e8"

# Rights classification (evidence in PROPOSAL.md). Not a legal conclusion.
RIGHTS = {
    "ollama-qwen3_14b": {"research": "PERMITTED", "distributed": "PERMITTED",
                         "basis": "Qwen/Qwen3-14B Apache-2.0 weights, served locally via Ollama; no output-use clause found"},
    "ollama-qwen2.5-coder_14b": {"research": "PERMITTED", "distributed": "PERMITTED",
                                 "basis": "Qwen/Qwen2.5-Coder-14B-Instruct Apache-2.0 weights, served locally; no output-use clause found"},
    "ollama-pentest-v7": {"research": "PERMITTED", "distributed": "RESTRICTED",
                          "basis": "own LoRA over NousResearch/Hermes-3-Llama-3.1-8B (Llama 3.1 Community License s.1.b.i: "
                                   "outputs used to train a distributed model -> name must begin with 'Llama', "
                                   "'Built with Llama', license copy, AUP); conditions currently unmet; transitive data lineage of v7 not reconstructed"},
    "openrouter-qwen_qwen3-coder": {"research": "UNCLEAR", "distributed": "UNCLEAR",
                                    "basis": "Apache-2.0 weights, but hosted via OpenRouter whose ToS s.5.1 flows down per-provider "
                                             "Model Terms; serving provider was not logged; some providers' terms restrict competing use"},
    "openrouter-openai_gpt-4.1-mini": {"research": "RESTRICTED", "distributed": "RESTRICTED",
                                       "basis": "OpenAI Usage Policies (eff. 2026-11-20) 'Training and developing models' + Services "
                                                "Agreement s.3.3(e); flowed down by OpenRouter ToS s.5.1; outputs generated 2026-12-04Z"},
}


# ---------------------------------------------------------------- helpers
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def msg_hash(messages):
    """Same canonical row hash as scripts/offline_batch1/build_leakage_manifest.py."""
    return hashlib.sha256(json.dumps(messages, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def row_hash(obj):
    if isinstance(obj.get("messages"), list):
        return msg_hash(obj["messages"])
    return "text:" + hashlib.sha256((obj.get("text") or "").encode()).hexdigest()


def read_raw_lines(path):
    """Return list of (raw_line_bytes_with_newline, parsed_obj) for non-empty lines."""
    out = []
    if not os.path.exists(path):
        return out
    with open(path, "rb") as fh:
        for raw in fh:
            if raw.strip():
                if not raw.endswith(b"\n"):
                    raw += b"\n"
                out.append((raw, json.loads(raw.decode("utf-8"))))
    return out


def rel(path):
    return os.path.relpath(path, REPO).replace("\\", "/")


def bucket_of(ekey):
    return int(hashlib.sha1(ekey.encode()).hexdigest(), 16) % 1000


def scenario_group(ekey):
    """Namespace-normalized scenario: `webapp-explore:X` and `webapp:X` are the same lab
    scenario even though t2m._entity_key keeps them as different entities."""
    return re.sub(r"^webapp-explore:", "webapp:", ekey)


def app_group(ekey):
    """Coarse application/product group (same rule as build_leakage_manifest.group_for,
    extended to webapp/vwad namespaces)."""
    s = scenario_group(ekey)
    if s.startswith("vulhub:"):
        return "app:" + s.split(":", 1)[1].split("/", 1)[0].lower()
    if s.startswith("owasp:"):
        return "app:" + s.split(":", 1)[1].lower()
    if s.startswith("vwad:"):
        return "app:" + s.split(":")[1].lower()
    if s.startswith("webapp:"):
        return "webapp-stack:" + s.split(":", 1)[1].split("/", 1)[0].lower()
    if s.startswith("control:"):
        return s
    return "other:" + s


def git_head():
    try:
        return subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()
    except Exception:
        return ""


def now():
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------- loading
def benchmark_dirs():
    return sorted(d for d in os.listdir(TRAJ) if d.startswith("benchmark_") and os.path.isdir(os.path.join(TRAJ, d)))


def input_files():
    files = [P("data", "processed", "mlx", "train.jsonl"), P("data", "processed", "mlx", "valid.jsonl"),
             P("data", "processed", "mlx_rft", "train.jsonl"), P("data", "processed", "mlx_rft", "valid.jsonl")]
    files += [os.path.join(TRAJ, s) for s in SOURCES]
    for d in benchmark_dirs():
        for n in ("teacher_wins.jsonl", "preference_pairs.jsonl", "hard_cases.jsonl"):
            p = os.path.join(TRAJ, d, n)
            if os.path.exists(p):
                files.append(p)
    return files


def snapshot_hashes():
    return {rel(p): sha256_file(p) for p in input_files() if os.path.exists(p)}


def load_manifest(run_id):
    p = os.path.join(BENCH, run_id, "manifest.json")
    if not os.path.exists(p):
        return None, None
    with open(p, encoding="utf-8") as fh:
        return json.load(fh), rel(p)


def load_sources():
    """rendered-message-hash -> source trajectory id (for source-level checks)."""
    out = {}
    for name in SOURCES:
        for _, row in read_raw_lines(os.path.join(TRAJ, name)):
            try:
                out[msg_hash(t2m.render_messages(row))] = row["id"]
            except Exception:
                continue
    return out


def load_teacher_wins():
    wins = []
    for d in benchmark_dirs():
        p = os.path.join(TRAJ, d, "teacher_wins.jsonl")
        for i, (raw, obj) in enumerate(read_raw_lines(p)):
            meta = obj.get("meta") or {}
            msgs = obj.get("messages") if isinstance(obj.get("messages"), list) else None
            wins.append({
                "file": rel(p), "line": i + 1,
                "run_id": meta.get("run_id", ""), "target_id": meta.get("target_id", ""),
                "teacher_model": meta.get("teacher_model", ""), "student_model": meta.get("student_model", ""),
                "source": meta.get("source", ""),
                "messages_sha256": msg_hash(msgs) if msgs else None,
                "text_sha256": hashlib.sha256((obj.get("text") or "").encode()).hexdigest() if obj.get("text") else None,
                "first_user_sha256": next((hashlib.sha256(m["content"].encode()).hexdigest()
                                           for m in (msgs or []) if m.get("role") == "user"), None),
                "legacy_fenced": '"function_name"' in (obj.get("text") or ""),
                "n_messages": len(msgs or []),
            })
    return wins


class Data:
    def __init__(self):
        self.mlx_train = read_raw_lines(os.path.join(MLX, "train.jsonl"))
        self.mlx_valid = read_raw_lines(os.path.join(MLX, "valid.jsonl"))
        self.rft_train = read_raw_lines(os.path.join(RFT, "train.jsonl"))
        self.rft_valid = read_raw_lines(os.path.join(RFT, "valid.jsonl"))
        self.wins = load_teacher_wins()
        self.src = load_sources()
        self.win_by_hash = {}
        for w in self.wins:
            for k in (w["messages_sha256"], ("text:" + w["text_sha256"]) if w["text_sha256"] else None):
                if k:
                    self.win_by_hash.setdefault(k, []).append(w)

    def entity_of(self, obj):
        """Return (entity_key, provenance) for a row; provenance in {source, teacher, unknown}."""
        h = row_hash(obj)
        if h in self.src:
            return t2m._entity_key(self.src[h]), "source"
        if h in self.win_by_hash:
            return t2m._entity_key(self.win_by_hash[h][0]["target_id"]), "teacher"
        return None, "unknown"


# ---------------------------------------------------------------- inventory
def cmd_inventory(args):
    before = snapshot_hashes()
    D = Data()
    split_counts = {}
    for name, rows in (("mlx/train", D.mlx_train), ("mlx/valid", D.mlx_valid),
                       ("mlx_rft/train", D.rft_train), ("mlx_rft/valid", D.rft_valid)):
        c = {}
        pos = {}
        for i, (_, obj) in enumerate(rows):
            h = row_hash(obj)
            c[h] = c.get(h, 0) + 1
            pos.setdefault(h, []).append(i + 1)
        split_counts[name] = (c, pos)

    manifests = {}
    wins_out = []
    for w in D.wins:
        if w["run_id"] not in manifests:
            manifests[w["run_id"]] = load_manifest(w["run_id"])
        man, man_path = manifests[w["run_id"]]
        spec = next((m for m in (man or {}).get("models", []) if m.get("name") == w["teacher_model"]), {})
        ekey = t2m._entity_key(w["target_id"])
        h = w["messages_sha256"]
        occ = {k: split_counts[k][0].get(h, 0) for k in split_counts}
        lines = {k: split_counts[k][1].get(h, []) for k in split_counts}
        user_dupes = {}
        if w["first_user_sha256"]:
            for k, rows in (("mlx/train", D.mlx_train), ("mlx/valid", D.mlx_valid)):
                user_dupes[k] = sum(1 for _, o in rows for m in (o.get("messages") or [])[:3]
                                    if m.get("role") == "user"
                                    and hashlib.sha256(m["content"].encode()).hexdigest() == w["first_user_sha256"])
        wins_out.append(dict(w, **{
            "run_manifest": man_path, "run_created_at": (man or {}).get("created_at"),
            "run_mode": f"{(man or {}).get('run_mode')}/{(man or {}).get('engagement_mode')}",
            "teacher_backend": spec.get("backend"), "teacher_model_id": spec.get("model"),
            "teacher_base_url": spec.get("base_url", "local-ollama" if spec.get("backend") == "ollama" else None),
            "teacher_is_own_checkpoint": bool(re.match(r"^(ollama-)?pentest-v\d+$", w["teacher_model"])),
            "entity_key": ekey, "split_bucket": bucket_of(ekey),
            "assigned_split_by_t2m": "valid" if bucket_of(ekey) < 100 else "train",
            "occurrences": occ, "line_numbers": lines,
            "identical_first_user_prompt_rows": user_dupes,
            "rights": RIGHTS.get(w["teacher_model"], {"research": "UNCLEAR", "distributed": "UNCLEAR",
                                                       "basis": "teacher not classified"}),
        }))

    prefs, hards = [], []
    for d in benchmark_dirs():
        pp = os.path.join(TRAJ, d, "preference_pairs.jsonl")
        for i, (raw, o) in enumerate(read_raw_lines(pp)):
            prefs.append({"file": rel(pp), "line": i + 1, "target_id": o.get("target_id"),
                          "chosen_model": o.get("chosen_model"), "rejected_model": o.get("rejected_model"),
                          "pair_sha256": sha256_bytes(json.dumps([o.get("prompt"), o.get("chosen"), o.get("rejected")],
                                                                 ensure_ascii=False).encode()),
                          "rights_of_chosen": RIGHTS.get(o.get("chosen_model"), {}).get("research", "UNCLEAR")})
        hp = os.path.join(TRAJ, d, "hard_cases.jsonl")
        rows = read_raw_lines(hp)
        if rows:
            hards.append({"file": rel(hp), "rows": len(rows),
                          "solved_by_other_models": sorted({m for _, o in rows for m in o.get("solved_by_other_models") or []}),
                          "contains_model_text": False})

    # Reconciliation: rows of mlx_rft/train that are not rows of mlx/train must all be teacher rows.
    mlx_set = set(split_counts["mlx/train"][0])
    extra = [(i + 1, row_hash(o)) for i, (_, o) in enumerate(D.rft_train) if row_hash(o) not in mlx_set]
    extra_unattributed = [x for x in extra if x[1] not in D.win_by_hash]
    rft_prefix_equal = [r for r, _ in D.rft_train[:len(D.mlx_train)]] == [r for r, _ in D.mlx_train]
    teacher_models = sorted({w["teacher_model"] for w in D.wins})
    by_teacher = {t: {"unique_wins": sum(1 for w in wins_out if w["teacher_model"] == t),
                      "rows_in_mlx_rft_train": sum(w["occurrences"]["mlx_rft/train"] for w in wins_out if w["teacher_model"] == t),
                      "targets": sorted({w["target_id"] for w in wins_out if w["teacher_model"] == t}),
                      "runs": sorted({w["run_id"] for w in wins_out if w["teacher_model"] == t}),
                      "rights": RIGHTS.get(t)} for t in teacher_models}

    after = snapshot_hashes()
    if before != after:
        print("ABORT: an input changed during the run", file=sys.stderr)
        sys.exit(2)
    rft_sha = before.get("data/processed/mlx_rft/train.jsonl")
    inv = {
        "schema": "teacher-inventory/1", "script": rel(os.path.abspath(__file__)), "script_version": SCRIPT_VERSION,
        "script_sha256": sha256_file(os.path.abspath(__file__)), "generated_at": now(), "git_head": git_head(),
        "row_hash": "sha256(json.dumps(messages, sort_keys=True, ensure_ascii=False)) — same as F00 leakage manifest",
        "inputs_sha256": before,
        "mlx_rft_train_matches_F00_pinned_sha256": rft_sha == F00_PINNED_RFT_TRAIN,
        "totals": {
            "teacher_win_records": len(D.wins),
            "teacher_win_unique_message_hashes": len({w["messages_sha256"] for w in D.wins}),
            "teacher_win_targets": sorted({w["target_id"] for w in D.wins}),
            "teacher_models": teacher_models,
            "preference_pairs": len(prefs),
            "mlx_train_rows": len(D.mlx_train), "mlx_valid_rows": len(D.mlx_valid),
            "mlx_rft_train_rows": len(D.rft_train), "mlx_rft_valid_rows": len(D.rft_valid),
            "mlx_rft_train_unique_rows": len(split_counts["mlx_rft/train"][0]),
            "mlx_rft_train_rows_not_in_mlx_train": len(extra),
            "mlx_rft_train_extra_rows_unattributed": len(extra_unattributed),
            "mlx_rft_train_first_N_rows_bytewise_equal_mlx_train": rft_prefix_equal,
            "mlx_rft_valid_equals_mlx_valid_sha256": before.get("data/processed/mlx_rft/valid.jsonl") == before.get("data/processed/mlx/valid.jsonl"),
            "teacher_rows_in_mlx_train": sum(w["occurrences"]["mlx/train"] for w in wins_out),
            "teacher_rows_in_mlx_valid": sum(w["occurrences"]["mlx/valid"] for w in wins_out),
            "teacher_rows_in_mlx_rft_train": sum(w["occurrences"]["mlx_rft/train"] for w in wins_out),
            "teacher_rows_in_mlx_rft_valid": sum(w["occurrences"]["mlx_rft/valid"] for w in wins_out),
        },
        "by_teacher": by_teacher,
        "teacher_wins": wins_out,
        "preference_pairs": prefs,
        "hard_cases": hards,
        "checkpoints": checkpoint_map(),
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "x" if not args.replace_own else "w", encoding="utf-8") as fh:
        json.dump(inv, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    t = inv["totals"]
    print(f"wins={t['teacher_win_records']} unique={t['teacher_win_unique_message_hashes']} "
          f"rft_train={t['mlx_rft_train_rows']} extra={t['mlx_rft_train_rows_not_in_mlx_train']} "
          f"unattributed={t['mlx_rft_train_extra_rows_unattributed']} teacher_rows_rft_train={t['teacher_rows_in_mlx_rft_train']} "
          f"teacher_rows_valid={t['teacher_rows_in_mlx_rft_valid'] + t['teacher_rows_in_mlx_valid']} -> {args.out}")


def checkpoint_map():
    """Documented checkpoint -> dataset assignment (proxy, not reconstructed consumption)."""
    ck = P("training", "checkpoints")

    def info(name):
        p = os.path.join(ck, name)
        cfg = os.path.join(p, "adapter_config.json")
        base = None
        if os.path.exists(cfg):
            with open(cfg, encoding="utf-8") as fh:
                base = json.load(fh).get("base_model_name_or_path")
        mt = None
        if os.path.isdir(p):
            mt = _dt.datetime.fromtimestamp(os.path.getmtime(p)).isoformat(timespec="seconds")
        return {"exists": os.path.isdir(p), "base_model": base, "dir_mtime_local": mt}

    return {
        "hermes4-14b-v1": dict(info("hermes4-14b-v1"), dataset="data/processed/mlx_rft",
                               teacher_exposure="ALL 13 teacher wins x5 (65 rows) incl. gpt-4.1-mini and qwen3-coder (OpenRouter)",
                               evidence="docs/archive/CURRENT-STATE-2026-12-05.md L126-L131; mlx_rft mtime 2026-12-05T02:14:37 < ckpt 04:55:50",
                               proposed_label="trained-on-restricted-teacher-data"),
        "merged-hermes4-14b-v1": dict(info("merged-hermes4-14b-v1"), dataset="merge of hermes4-14b-v1",
                                      teacher_exposure="inherits hermes4-14b-v1", proposed_label="trained-on-restricted-teacher-data"),
        "ollama:pentest-hermes4-14b": {"exists": None, "dataset": "GGUF of merged-hermes4-14b-v1 registered in Ollama",
                                       "teacher_exposure": "inherits hermes4-14b-v1", "proposed_label": "trained-on-restricted-teacher-data"},
        "pentest-lora-v11 (CURRENT)": dict(info("pentest-lora-v11"), dataset="data/processed/mlx",
                                           teacher_exposure="none by row hash (0 teacher rows in mlx/train and mlx/valid)",
                                           proposed_label="no-teacher-rows (assignment proxy)"),
        "merged-v11 / ollama:pentest-v11": dict(info("merged-v11"), dataset="merge of pentest-lora-v11",
                                                teacher_exposure="inherits v11 (none by row hash)",
                                                proposed_label="no-teacher-rows (assignment proxy)"),
        "pentest-lora-v5-dpo": dict(info("pentest-lora-v5-dpo"), dataset="DPO on benchmark preference_pairs (historical version, not materialized)",
                                    teacher_exposure="UNRECONSTRUCTABLE; teachers present in run manifests before 2026-11-29 11:29 local: ollama qwen3:14b, qwen2.5-coder:14b, plus non-student own/base models",
                                    proposed_label="teacher-exposed-unverified (local Apache-2.0/own-model teachers only per manifests)"),
        "pentest-lora-v6-dpo": dict(info("pentest-lora-v6-dpo"), dataset="DPO on benchmark preference_pairs (historical; '7 pairs' per archive L140)",
                                    teacher_exposure="UNRECONSTRUCTABLE; same teacher set as v5-dpo (no OpenRouter run before 2026-12-04)",
                                    proposed_label="teacher-exposed-unverified (local Apache-2.0/own-model teachers only per manifests)"),
        "pentest-lora-v4..v10, merged-v6..v9": {"exists": True, "dataset": "pre-SRFT/historical; not re-derived",
                                                "teacher_exposure": "UNKNOWN; all predate the first OpenRouter teacher run (2026-12-04T20:59Z) by mtime",
                                                "proposed_label": "no-hosted-api-teacher-exposure-by-date; local-teacher exposure unknown"},
    }


# ---------------------------------------------------------------- resplit
def parse_policy(policy):
    if policy == "no-teacher":
        return lambda w: True  # exclude every teacher row
    if policy == "apache-local-teachers":
        return lambda w: w["teacher_model"] not in APACHE_LOCAL
    if policy.startswith("exclude-teachers:"):
        names = {x.strip() for x in policy.split(":", 1)[1].split(",") if x.strip()}
        if not names:
            raise SystemExit("exclude-teachers: needs at least one teacher_model")
        return lambda w: w["teacher_model"] in names
    raise SystemExit(f"unknown policy {policy!r}")


def fail(msg):
    print("ABORT: " + msg, file=sys.stderr)
    sys.exit(2)


def check_split(D, train_rows, valid_rows):
    th = [row_hash(o) for _, o in train_rows]
    vh = [row_hash(o) for _, o in valid_rows]
    row_overlap = sorted(set(th) & set(vh))
    tr_ent, va_ent, unknown = {}, {}, {"train": 0, "valid": 0}
    for side, rows, acc in (("train", train_rows, tr_ent), ("valid", valid_rows, va_ent)):
        for _, o in rows:
            ek, prov = D.entity_of(o)
            if ek is None:
                unknown[side] += 1
                continue
            acc[ek] = acc.get(ek, 0) + 1
    ent_overlap = sorted(set(tr_ent) & set(va_ent))
    sc_tr = {scenario_group(e) for e in tr_ent}
    sc_va = {scenario_group(e) for e in va_ent}
    ag_tr = {app_group(e) for e in tr_ent}
    ag_va = {app_group(e) for e in va_ent}
    return {
        "train_rows": len(train_rows), "valid_rows": len(valid_rows),
        "train_unique_rows": len(set(th)), "valid_unique_rows": len(set(vh)),
        "row_overlap": len(row_overlap),
        "rows_without_source_attribution": unknown,
        "train_entities": len(tr_ent), "valid_entities": len(va_ent),
        "entity_overlap": len(ent_overlap), "entity_overlap_examples": ent_overlap[:10],
        "group_level_note": {
            "scenario_groups_in_both_splits (webapp-explore:X == webapp:X)": sorted(sc_tr & sc_va),
            "app_groups_in_both_splits_count": len(ag_tr & ag_va),
            "app_groups_in_both_splits_examples": sorted(ag_tr & ag_va)[:25],
            "meaning": "t2m splits by entity key, not by app/product group; same-app different-CVE labs and "
                       "webapp vs webapp-explore variants of one scenario can sit on opposite sides. This is "
                       "pre-existing in mlx/mlx_rft and unchanged by teacher exclusion.",
        },
    }


def cmd_resplit(args):
    before = snapshot_hashes()
    D = Data()
    exclude = parse_policy(args.policy)
    mlx_hashes = {}
    for _, o in D.mlx_train:
        h = row_hash(o)
        mlx_hashes[h] = mlx_hashes.get(h, 0) + 1

    # attribute every mlx_rft/train row
    kept, dropped, kept_teacher = [], [], []
    for i, (raw, o) in enumerate(D.rft_train):
        h = row_hash(o)
        ws = D.win_by_hash.get(h, [])
        if ws:
            teachers = {w["teacher_model"] for w in ws}
            if len(teachers) != 1:
                fail(f"row {i+1} matches wins from several teachers {sorted(teachers)}")
            w = ws[0]
            if exclude(w):
                dropped.append({"line": i + 1, "messages_sha256": h, "teacher_model": w["teacher_model"],
                                "run_id": w["run_id"], "target_id": w["target_id"]})
                continue
            kept.append((raw, o))
            kept_teacher.append(h)
        elif h in mlx_hashes:
            kept.append((raw, o))
        else:
            fail(f"mlx_rft/train line {i+1} is neither an mlx/train row nor a teacher-win row (unattributed)")

    # every kept non-teacher row must be in mlx/train with matching multiplicity
    kept_counts = {}
    for _, o in kept:
        h = row_hash(o)
        kept_counts[h] = kept_counts.get(h, 0) + 1
    for h, c in kept_counts.items():
        if h in D.win_by_hash:
            continue
        if c > mlx_hashes.get(h, 0):
            fail("kept row multiplicity exceeds mlx/train")

    # equivalence with a rebuild through the canonical blend (order + multiplicity of kept wins)
    kept_wins_unique = list(dict.fromkeys(kept_teacher))
    syn_part = [r for r, o in kept if row_hash(o) not in D.win_by_hash]
    if kept_wins_unique:
        ratio = float(args.blend_live_ratio)
        sim = t2m.blend_live_and_synthetic(list(range(len(syn_part))), kept_wins_unique, target_live_ratio=ratio)
        sim_wins = [x for x in sim if isinstance(x, str)]
        if sim_wins != kept_teacher:
            fail(f"kept teacher rows do not match blend_live_and_synthetic rebuild (ratio={ratio}): "
                 f"{len(sim_wins)} vs {len(kept_teacher)}")
        rebuild_note = f"kept teacher rows == blend_live_and_synthetic(syn={len(syn_part)}, wins={len(kept_wins_unique)}, ratio={ratio})"
    else:
        rebuild_note = "no teacher rows kept; train == mlx_rft/train minus all teacher rows"

    valid = list(D.rft_valid)  # valid is never altered by teacher exclusion (no teacher row is in valid)
    for _, o in valid:
        if row_hash(o) in D.win_by_hash:
            fail("teacher row found in mlx_rft/valid; policy would need a valid-side rule")

    train_bytes = b"".join(r for r, _ in kept)
    valid_bytes = b"".join(r for r, _ in valid)
    mlx_train_bytes_equal = train_bytes == b"".join(r for r, _ in D.mlx_train)
    split = check_split(D, kept, valid)
    if split["row_overlap"] or split["entity_overlap"]:
        fail(f"output not disjoint: rows={split['row_overlap']} entities={split['entity_overlap']}")

    after = snapshot_hashes()
    if before != after:
        fail("an input file changed during the run (concurrent writer?)")

    proposed = PROPOSED_OUT.get(args.policy, "data/processed/mlx_rft_v2_" + re.sub(r"[^a-z0-9]+", "_", args.policy.lower()).strip("_"))
    manifest = {
        "schema": "teacher-resplit-manifest/1", "script": rel(os.path.abspath(__file__)),
        "script_version": SCRIPT_VERSION, "script_sha256": sha256_file(os.path.abspath(__file__)),
        "generated_at": now(), "git_head": git_head(), "mode": "WRITE" if args.write else "DRY-RUN",
        "policy": args.policy,
        "exclusion_rule": {
            "no-teacher": "drop mlx_rft/train rows whose messages sha256 equals any benchmark_*/teacher_wins.jsonl record",
            "apache-local-teachers": f"as no-teacher, but keep rows whose meta.teacher_model in {list(APACHE_LOCAL)}",
        }.get(args.policy, f"drop rows whose meta.teacher_model is in {args.policy.split(':', 1)[-1]}"),
        "proposed_output_dir": proposed,
        "inputs_sha256": before,
        "derived_from": {"train": "data/processed/mlx_rft/train.jsonl", "valid": "data/processed/mlx_rft/valid.jsonl"},
        "outputs": {
            "train.jsonl": {"rows": len(kept), "sha256": sha256_bytes(train_bytes), "bytes": len(train_bytes),
                            "bytewise_equal_to_data/processed/mlx/train.jsonl": mlx_train_bytes_equal},
            "valid.jsonl": {"rows": len(valid), "sha256": sha256_bytes(valid_bytes), "bytes": len(valid_bytes),
                            "bytewise_equal_to_data/processed/mlx_rft/valid.jsonl": valid_bytes == open(os.path.join(RFT, "valid.jsonl"), "rb").read()},
        },
        "counts": {"input_train_rows": len(D.rft_train), "dropped_rows": len(dropped),
                   "dropped_unique": len({d['messages_sha256'] for d in dropped}),
                   "kept_teacher_rows": len(kept_teacher), "kept_teacher_unique": len(kept_wins_unique),
                   "dropped_by_teacher": {t: sum(1 for d in dropped if d["teacher_model"] == t)
                                          for t in sorted({d["teacher_model"] for d in dropped})}},
        "dropped_rows": dropped,
        "rebuild_equivalence": rebuild_note,
        "disjointness": split,
        "rollback": "originals are never opened for writing; delete the versioned output dir and point training "
                    "configs back at data/processed/mlx_rft (sha256 above) to roll back",
    }
    print(f"policy={args.policy} train {len(D.rft_train)} -> {len(kept)} (dropped {len(dropped)}, kept teacher "
          f"{len(kept_teacher)}) valid={len(valid)} row_overlap={split['row_overlap']} "
          f"entity_overlap={split['entity_overlap']} train_sha256={manifest['outputs']['train.jsonl']['sha256']} "
          f"equal_mlx_train={mlx_train_bytes_equal}")

    if args.write:
        out_root = os.path.abspath(args.out_root or P(*proposed.split("/")))
        protected = [os.path.abspath(x) for x in (MLX, RFT, TRAJ)]
        for prot in protected:
            if os.path.normcase(out_root) == os.path.normcase(prot) or \
                    os.path.normcase(out_root).startswith(os.path.normcase(prot) + os.sep):
                fail(f"refusing to write into input directory {prot}")
        os.makedirs(out_root, exist_ok=True)
        targets = {"train.jsonl": train_bytes, "valid.jsonl": valid_bytes}
        for name in list(targets) + ["MANIFEST.json"]:
            if os.path.exists(os.path.join(out_root, name)):
                fail(f"{os.path.join(out_root, name)} exists; this script never overwrites")
        manifest["written_to"] = out_root
        targets["MANIFEST.json"] = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        for name, data in targets.items():
            final = os.path.join(out_root, name)
            tmp = final + ".partial"
            with open(tmp, "xb") as fh:  # exclusive create
                fh.write(data)
            if os.path.exists(final):
                os.remove(tmp)
                fail(f"{final} appeared concurrently")
            os.rename(tmp, final)
        for name in ("train.jsonl", "valid.jsonl"):
            if sha256_file(os.path.join(out_root, name)) != manifest["outputs"][name]["sha256"]:
                fail(f"post-write hash mismatch for {name}")
        print(f"WROTE {out_root}")
    if args.manifest_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.manifest_out)), exist_ok=True)
        with open(args.manifest_out, "x" if not args.replace_own else "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        print(f"manifest -> {args.manifest_out}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("inventory")
    a.add_argument("--out", required=True)
    a.add_argument("--replace-own", action="store_true", help="allow replacing an existing --out file (own report only)")
    b = sub.add_parser("resplit")
    b.add_argument("--policy", required=True)
    b.add_argument("--blend-live-ratio", default=os.environ.get("BLEND_LIVE_RATIO", "0.25"))
    b.add_argument("--manifest-out", default="")
    b.add_argument("--write", action="store_true", help="materialize outputs (default: dry run)")
    b.add_argument("--out-root", default="", help="output dir (default: proposed versioned dir)")
    b.add_argument("--replace-own", action="store_true", help="allow replacing an existing --manifest-out file")
    args = ap.parse_args()
    {"inventory": cmd_inventory, "resplit": cmd_resplit}[args.cmd](args)


if __name__ == "__main__":
    main()
