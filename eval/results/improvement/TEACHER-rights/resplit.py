#!/usr/bin/env python3
"""TEACHER-rights resplit (v4): VERSIONED, NON-DESTRUCTIVE teacher-exclusion re-split of
data/processed/mlx_rft.

Default mode is a DRY RUN. The script reads the originals into one frozen snapshot,
computes the re-split in memory, prints counts and sha256, and writes NOTHING.

With --write:
  1. It reserves eval/results/improvement/TEACHER-rights/out/<version>/ with an exclusive
     os.mkdir; the call fails if the directory exists.
  2. It writes train.jsonl and valid.jsonl inside it with O_EXCL ('x') and fsync.
  3. It writes MANIFEST.json.partial, fsyncs it, and renames it to MANIFEST.json LAST. That file is the
     commit marker.
A version directory without MANIFEST.json is INCOMPLETE and must be ignored. On failure the
script removes only the files it created and the directory it reserved.

Policies. The exclusion rule matches the exact message hash, NOT the target id.
  no-teacher        (default) Drop every mlx_rft/train row whose canonical message sha256
                    equals that of ANY record in ANY
                    data/processed/trajectories/benchmark_*/teacher_wins.jsonl.
                    This covers all teachers, including our own pentest-v7.
                    Version: mlx_rft_v2_no_teacher
  apache-local      Keep only rows from {ollama-qwen3_14b, ollama-qwen2.5-coder_14b}.
                    Version: mlx_rft_v2_apache_local
  exclude:<a,b,..>  Drop only the listed teacher_model values. Unknown ids are rejected.

Pinned release gates (exit 2 if violated):
  * The exact input path set and all 17 sha256 equal the reviewed snapshot (PINNED_INPUTS). This is
    checked BEFORE any helper code is executed.
  * mlx_rft/train is exactly mlx/train (lines 1..1549), followed by 65 teacher rows: 13 wins x5 in
    the cycle predicted from teacher_wins file order by blend_live_and_synthetic().
  * The output counts and output sha256 of each named policy equal PINNED_OUTPUTS.
  * valid is byte-identical to BOTH mlx_rft/valid and mlx/valid.
General fail-closed checks:
  * Inputs are read once and parsed from the frozen bytes. The project helper code is EXECUTED FROM
    THAT SNAPSHOT, not re-imported from disk.
  * Before finishing, the inputs are re-hashed and the globs are re-listed.
  * Blank lines and a missing final LF are rejected.
  * A win without messages, teacher_model or target_id is rejected. So is a message hash that maps
    to two teachers or two entities.
  * Every row must be attributed by an EXACT re-render to a non-empty source entity.
  * Train and valid must share no row, no message hash and no source entity.
  * Any unexpected exception exits 2.
"""
import sys

sys.dont_write_bytecode = True  # before any project code: no __pycache__ anywhere

import argparse, collections, glob, hashlib, json, os, re, types  # noqa: E401,E402

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.realpath(os.path.join(HERE, "..", "..", "..", ".."))
OUT_ROOT = os.path.join(HERE, "out")
P = lambda *a: os.path.join(REPO, *a)  # noqa: E731
MLX, RFT, TRAJ = P("data", "processed", "mlx"), P("data", "processed", "mlx_rft"), P("data", "processed", "trajectories")
SOURCE_FILES = ("synthetic.jsonl", "webapp_synthetic.jsonl", "vwad_synthetic.jsonl", "live.jsonl")
APACHE_LOCAL = {"ollama-qwen3_14b", "ollama-qwen2.5-coder_14b"}
SCRIPT_VERSION = "resplit.py v4"
SCRIPT_SHA256 = hashlib.sha256(open(os.path.realpath(__file__), "rb").read()).hexdigest()  # hashed at start

# Reviewed snapshot (2026-12-06). If an input legitimately changes, re-review and update these pins.
PINNED_INPUTS = {
    "data/processed/mlx/train.jsonl": "cf0ba0075df9dd34616f06e78628f3dc6055e2cd841dba080fad51c8397a22a7",
    "data/processed/mlx/valid.jsonl": "49e814ca70cba2001f92d15ba6b65d0b04dff7142b256c334cd8f9d233960168",
    "data/processed/mlx_rft/train.jsonl": "2a2e0be25be83225478d905e4e99e69876b0906d174fd3a6fe2e9d973130c3e8",
    "data/processed/mlx_rft/valid.jsonl": "49e814ca70cba2001f92d15ba6b65d0b04dff7142b256c334cd8f9d233960168",
    "data/processed/trajectories/benchmark_20261129-094030/teacher_wins.jsonl": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "data/processed/trajectories/benchmark_20261129-095333/teacher_wins.jsonl": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "data/processed/trajectories/benchmark_20261129-110312/teacher_wins.jsonl": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "data/processed/trajectories/benchmark_20261129-153221/teacher_wins.jsonl": "ae8c3fb09b794a7aeaf79f5650679508617b06e4103b4f1578600a36154d22ae",
    "data/processed/trajectories/benchmark_20261201-213805/teacher_wins.jsonl": "e88ea6227132bd5126c4d33d366048a97578ce57821cc225b56caeffadd5821f",
    "data/processed/trajectories/benchmark_20261202-213106/teacher_wins.jsonl": "9e2d46b6f4d03c6baffaaa7e222284691366035b56cae5ccd8feeaced012aa75",
    "data/processed/trajectories/benchmark_20261204-235941/teacher_wins.jsonl": "c3f9448f50cbdd5171d10bf450eb63283413856e0e6e111058f9a16bf82292c2",
    "data/processed/trajectories/benchmark_20261205-004055/teacher_wins.jsonl": "1fcd261603482d93def224a153888a7284b2cce73012771694e27a0ea0293a31",
    "data/processed/trajectories/synthetic.jsonl": "7108c12cb4d787ba2b9c587a19938c8887f2b7c69d66ab3e56ea9e65923baea1",
    "data/processed/trajectories/webapp_synthetic.jsonl": "06dc6b370ee44c9e8c28e39cd102837d01300a9c83f1b15cf8de8ec07c805cad",
    "data/processed/trajectories/vwad_synthetic.jsonl": "590f06018e269e30c47f37db8bf258df95e3bbe15ffb2b8e5b22b6503f004916",
    "training/scripts/trajectory_schema.py": "36d533c1b72d24c453060fcd7bbcc38b028ead9576916ed95352796b3bafbaa2",
    "training/scripts/trajectories_to_mlx.py": "d6f78961a829f16bf6f2ab8f9efc10edf0d86b87f9266bad835d38f8d4b92021",
}
PINNED_SHAPE = {"mlx_train_rows": 1549, "rft_train_rows": 1614, "valid_rows": 244, "wins": 13, "copies": 5,
                "win_files": 8}
PINNED_OUTPUTS = {
    "no-teacher": (1549, 244, "cf0ba0075df9dd34616f06e78628f3dc6055e2cd841dba080fad51c8397a22a7"),
    "apache-local": (1584, 244, "caeffdcce27016388944c5d04640633c5be498397124f0a7222d6a21c2283994"),
}


def die(msg):
    print("ABORT: " + msg, file=sys.stderr)
    sys.exit(2)


def rel(p):
    return os.path.relpath(p, REPO).replace("\\", "/")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(x):
    return json.dumps(x, sort_keys=True, ensure_ascii=False).encode()


def msg_hash(messages):
    return sha(canon(messages))


def list_inputs():
    splits = [os.path.join(d, s + ".jsonl") for d in (MLX, RFT) for s in ("train", "valid")]
    wins = sorted(glob.glob(os.path.join(TRAJ, "benchmark_*", "teacher_wins.jsonl")))
    srcs = [os.path.join(TRAJ, n) for n in SOURCE_FILES if os.path.exists(os.path.join(TRAJ, n))]
    code = [P("training", "scripts", "trajectory_schema.py"), P("training", "scripts", "trajectories_to_mlx.py")]
    return splits, wins, srcs, code


class Snapshot:
    def __init__(self, groups):
        self.groups = groups
        self.bytes = {}
        for p in sum(groups, []):
            with open(p, "rb") as fh:
                self.bytes[p] = fh.read()
        self.sha = {rel(p): sha(b) for p, b in self.bytes.items()}

    def rows(self, p):
        b = self.bytes[p]
        if not b:
            return []
        if not b.endswith(b"\n"):
            die(f"{rel(p)}: missing final LF (unsupported formatting)")
        out = []
        for i, line in enumerate(b.split(b"\n")[:-1]):
            if not line.strip():
                die(f"{rel(p)}:{i + 1}: blank line (unsupported formatting)")
            out.append((line + b"\n", json.loads(line)))
        return out

    def verify_unchanged(self, when):
        if [sorted(g) for g in list_inputs()] != [sorted(g) for g in self.groups]:
            die(f"input file set changed {when}")
        for p in self.bytes:
            with open(p, "rb") as fh:
                if sha(fh.read()) != self.sha[rel(p)]:
                    die(f"input changed {when}: {rel(p)}")


def exec_from_snapshot(snap, schema_p, t2m_p):
    """Run the hashed helper source (not a fresh disk import). trajectories_to_mlx does
    `from trajectory_schema import ...`, so the schema module is registered in sys.modules first."""
    schema = types.ModuleType("trajectory_schema")
    schema.__file__ = schema_p
    exec(compile(snap.bytes[schema_p], schema_p, "exec"), schema.__dict__)
    sys.modules["trajectory_schema"] = schema
    t2m = types.ModuleType("trajectories_to_mlx_snapshot")
    t2m.__file__ = t2m_p  # its sys.path.insert(dirname(__file__)) is harmless; schema is already loaded
    exec(compile(snap.bytes[t2m_p], t2m_p, "exec"), t2m.__dict__)
    return t2m


def policy(name, known):
    if name == "no-teacher":
        return "mlx_rft_v2_no_teacher", (lambda t: True), "drop rows of ALL teacher_wins records"
    if name == "apache-local":
        return "mlx_rft_v2_apache_local", (lambda t: t not in APACHE_LOCAL), \
            "drop rows of teachers not in " + ",".join(sorted(APACHE_LOCAL))
    if name.startswith("exclude:"):
        names = {x.strip() for x in name.split(":", 1)[1].split(",") if x.strip()}
        unknown = names - known
        if not names or unknown:
            die(f"exclude: needs >=1 known teacher_model; unknown={sorted(unknown)} known={sorted(known)}")
        return "mlx_rft_v2_excl_" + re.sub(r"[^a-z0-9]+", "_", "_".join(sorted(names)).lower()).strip("_"), \
            (lambda t: t in names), "drop rows of teachers " + ",".join(sorted(names))
    die(f"unknown policy {name!r}")


def is_plain_dir_chain(path, root):
    """path resolves inside root and no component from root down is a symlink or junction."""
    rp, rr = os.path.realpath(path), os.path.realpath(root)
    if os.path.commonpath([rp, rr]) != rr or os.path.normcase(rp) != os.path.normcase(os.path.abspath(path)):
        return False
    cur = os.path.abspath(path)
    while True:
        if os.path.islink(cur) or (hasattr(os.path, "isjunction") and os.path.isjunction(cur)):
            return False
        if os.path.normcase(cur) == os.path.normcase(rr):
            return True
        nxt = os.path.dirname(cur)
        if nxt == cur:
            return False
        cur = nxt


def run(a):
    groups = [list(g) for g in list_inputs()]
    splits, win_files, src_files, code_files = groups
    snap = Snapshot(groups)
    # The EXACT reviewed path set and digests are gated BEFORE any helper code is executed.
    if set(snap.sha) != set(PINNED_INPUTS):
        die(f"input set differs from the reviewed set: +{sorted(set(snap.sha) - set(PINNED_INPUTS))} "
            f"-{sorted(set(PINNED_INPUTS) - set(snap.sha))}")
    for k, v in PINNED_INPUTS.items():
        if snap.sha[k] != v:
            die(f"input {k} sha256 {snap.sha[k]} != reviewed pin {v} (re-review and re-pin if intended)")
    if len(win_files) != PINNED_SHAPE["win_files"]:
        die(f"{len(win_files)} teacher_wins files != pinned {PINNED_SHAPE['win_files']}")
    mlx_tr, mlx_va = snap.rows(splits[0]), snap.rows(splits[1])
    rft_tr, rft_va = snap.rows(splits[2]), snap.rows(splits[3])
    if (len(mlx_tr), len(rft_tr), len(rft_va)) != (PINNED_SHAPE["mlx_train_rows"], PINNED_SHAPE["rft_train_rows"],
                                                   PINNED_SHAPE["valid_rows"]):
        die("input row counts differ from the reviewed shape")

    t2m = exec_from_snapshot(snap, code_files[0], code_files[1])

    # Teacher wins in glob+line order (the order _split_wins reads them).
    wins, win_order = {}, []
    for wp in win_files:
        for i, (_, o) in enumerate(snap.rows(wp)):
            m = o.get("meta") or {}
            if not (isinstance(o.get("messages"), list) and o["messages"]):
                die(f"{rel(wp)}:{i + 1}: win without messages (unsupported schema)")
            if not m.get("teacher_model") or not m.get("target_id"):
                die(f"{rel(wp)}:{i + 1}: win without meta.teacher_model/target_id")
            h = msg_hash(o["messages"])
            ek = t2m._entity_key(m["target_id"])
            if not ek:
                die(f"{rel(wp)}:{i + 1}: empty entity key")
            if h in wins:
                w = wins[h]
                if (w["teacher_model"], w["entity"]) != (m["teacher_model"], ek):
                    die(f"message hash {h[:12]} has conflicting provenance (teacher/entity)")
                w["duplicates"] += 1
                continue
            wins[h] = {"teacher_model": m["teacher_model"], "target_id": m["target_id"], "entity": ek,
                       "run_id": m.get("run_id"), "file": rel(wp), "line": i + 1, "duplicates": 0}
            win_order.append(h)
    if len(win_order) != PINNED_SHAPE["wins"]:
        die(f"{len(win_order)} unique wins != pinned {PINNED_SHAPE['wins']}")
    version, excluded, rule = policy(a.policy, {w["teacher_model"] for w in wins.values()})
    out_dir = os.path.join(OUT_ROOT, version)

    # Positional structure gate: mlx_rft/train == mlx/train bytes + predicted teacher cycle.
    n_syn = len(mlx_tr)
    if [r for r, _ in rft_tr[:n_syn]] != [r for r, _ in mlx_tr]:
        die("mlx_rft/train lines 1..N are not byte-identical to mlx/train")
    tail = [msg_hash(o.get("messages")) for _, o in rft_tr[n_syn:]]
    predicted_all = t2m.blend_live_and_synthetic(list(range(n_syn)), list(win_order), target_live_ratio=0.25)[n_syn:]
    if tail != predicted_all or len(tail) != PINNED_SHAPE["wins"] * PINNED_SHAPE["copies"]:
        die("mlx_rft/train teacher tail does not equal the predicted 13x5 cycle from teacher_wins file order")
    if any(msg_hash(o.get("messages")) in wins for _, o in mlx_tr + mlx_va + rft_va):
        die("a teacher-win row occurs in mlx/train, mlx/valid or mlx_rft/valid")

    if any(n != PINNED_SHAPE["copies"] for n in collections.Counter(tail).values()):
        die("a win does not occur exactly 5 times in the mlx_rft/train tail")
    # Filter the ORIGINAL tail occurrences in order (no re-blending, no dedup of raw rows) ...
    kept_tail_rows = [(r, o) for r, o in rft_tr[n_syn:] if not excluded(wins[msg_hash(o.get("messages"))]["teacher_model"])]
    kept_tail = [msg_hash(o.get("messages")) for _, o in kept_tail_rows]
    kept_live = [h for h in win_order if not excluded(wins[h]["teacher_model"])]
    # ... and require that this equals what blend_live_and_synthetic() would emit for the kept wins.
    expect = t2m.blend_live_and_synthetic(list(range(n_syn)), kept_live, target_live_ratio=0.25)[n_syn:] if kept_live else []
    if kept_tail != expect:
        die("filtered teacher tail differs from blend_live_and_synthetic() over the kept wins")
    kept = list(mlx_tr) + kept_tail_rows  # original bytes, original order
    dropped = collections.Counter(wins[h]["teacher_model"] for h in tail if excluded(wins[h]["teacher_model"]))
    if len(kept_tail) + sum(dropped.values()) != len(tail):
        die("kept + dropped teacher rows do not reconcile with the tail")
    out_valid = list(rft_va)

    # Disjointness and exact attribution.
    src_full = {}
    for p in src_files:
        for _, t in snap.rows(p):
            if not t.get("id"):
                die(f"{rel(p)}: trajectory without id")
            ek = t2m._entity_key(t["id"])
            if not ek:
                die(f"{rel(p)}: empty entity key for {t['id']!r}")
            h = msg_hash(t2m._pack_record(t, "messages")["messages"])
            if h in wins:
                die(f"{rel(p)}: source trajectory {t['id']!r} renders identically to a teacher win (ambiguous provenance)")
            src_full.setdefault(h, set()).add(ek)
    attr, tr_ent, va_ent = collections.Counter(), set(), set()
    for side, rows, acc in (("train", kept, tr_ent), ("valid", out_valid, va_ent)):
        for _, o in rows:
            h = msg_hash(o.get("messages"))
            if h in wins:
                ents, how = {wins[h]["entity"]}, "teacher_win"
            elif h in src_full:
                ents, how = src_full[h], "source_exact"
            else:
                die(f"{side} row not attributable by exact re-render")
            attr[f"{side}:{how}"] += 1
            acc |= ents
    row_overlap = len({sha(canon(o)) for _, o in kept} & {sha(canon(o)) for _, o in out_valid})
    msg_overlap = len({msg_hash(o.get("messages")) for _, o in kept} & {msg_hash(o.get("messages")) for _, o in out_valid})
    ent_overlap = sorted(tr_ent & va_ent)
    if row_overlap or msg_overlap or ent_overlap:
        die(f"train/valid overlap: rows={row_overlap} messages={msg_overlap} entities={ent_overlap[:5]}")

    train_bytes = b"".join(r for r, _ in kept)
    valid_bytes = b"".join(r for r, _ in out_valid)
    eq = {"output_train_bytes_equal_mlx_train": train_bytes == snap.bytes[splits[0]],
          "output_valid_bytes_equal_mlx_rft_valid": valid_bytes == snap.bytes[splits[3]],
          "output_valid_bytes_equal_mlx_valid": valid_bytes == snap.bytes[splits[1]]}
    if not (eq["output_valid_bytes_equal_mlx_rft_valid"] and eq["output_valid_bytes_equal_mlx_valid"]):
        die("valid output is not byte-identical to mlx_rft/valid and mlx/valid")
    if a.policy == "no-teacher" and not eq["output_train_bytes_equal_mlx_train"]:
        die("no-teacher train output is not byte-identical to mlx/train")
    if a.policy in PINNED_OUTPUTS and (len(kept), len(out_valid), sha(train_bytes)) != PINNED_OUTPUTS[a.policy]:
        die(f"output {(len(kept), len(out_valid), sha(train_bytes))} != pinned {PINNED_OUTPUTS[a.policy]}")
    snap.verify_unchanged("during run")

    manifest = {
        "script": rel(os.path.realpath(__file__)), "script_version": SCRIPT_VERSION, "script_sha256": SCRIPT_SHA256,
        "helper_code_executed_from_snapshot": {rel(p): snap.sha[rel(p)] for p in code_files},
        "policy": a.policy, "version": version,
        "exclusion_rule": rule + " (match = sha256 of json.dumps(messages, sort_keys=True, ensure_ascii=False))",
        "output_dir": rel(out_dir), "derived_from": {"train": rel(splits[2]), "valid": rel(splits[3])},
        "inputs_sha256": snap.sha, "pinned_inputs_verified": True,
        "counts": {"input_train": len(rft_tr), "input_valid": len(rft_va), "output_train": len(kept),
                   "output_valid": len(out_valid), "dropped_train_rows_by_teacher": dict(dropped),
                   "dropped_train_rows": sum(dropped.values()), "kept_teacher_rows": len(kept_tail),
                   "kept_teacher_unique": len(kept_live), "pinned_output": PINNED_OUTPUTS.get(a.policy)},
        "outputs_sha256": {"train.jsonl": sha(train_bytes), "valid.jsonl": sha(valid_bytes)},
        "equivalences": dict(eq, teacher_tail_equals_predicted_cycle=True),
        "disjointness": {"row_overlap": row_overlap, "message_overlap": msg_overlap, "source_entity_overlap": 0,
                         "train_entities": len(tr_ent), "valid_entities": len(va_ent), "row_attribution": dict(attr),
                         "note": "entity = trajectories_to_mlx._entity_key(id or target_id); exact re-render "
                                 "attribution is required for every row. App/product-group overlap (another "
                                 "CVE of the same app) is NOT checked; it is pre-existing."},
        "commit_protocol": "MANIFEST.json is renamed into place last (from MANIFEST.json.partial); a version dir without it is incomplete; readers must re-hash train/valid against outputs_sha256",
        "rollback": "originals are never opened for writing; delete " + rel(out_dir) +
                    " (or never point a training config at it) to roll back",
        "mode": "write" if a.write else "dry-run",
    }
    c, d = manifest["counts"], manifest["disjointness"]
    print(f"[{manifest['mode']}] policy={a.policy} version={version}")
    print(f"  train {c['input_train']} -> {c['output_train']} (dropped {c['dropped_train_rows']} {c['dropped_train_rows_by_teacher']}; "
          f"kept teacher {c['kept_teacher_rows']}/{c['kept_teacher_unique']} uniq); valid {c['input_valid']} -> {c['output_valid']}")
    print(f"  sha256 train={manifest['outputs_sha256']['train.jsonl']} valid={manifest['outputs_sha256']['valid.jsonl']}")
    print(f"  equivalences {manifest['equivalences']}")
    print(f"  disjoint rows={d['row_overlap']} msgs={d['message_overlap']} entities=0 "
          f"train/valid entities={d['train_entities']}/{d['valid_entities']} attribution={d['row_attribution']}")
    if not a.write:
        print("  dry run: nothing written (use --write to materialize under " + rel(out_dir) + ")")
        return

    os.makedirs(OUT_ROOT, exist_ok=True)
    if not is_plain_dir_chain(OUT_ROOT, HERE):
        die("out/ is a link/junction or escapes " + HERE)
    try:
        os.mkdir(out_dir)  # exclusive reservation of the version
    except FileExistsError:
        die(f"version {version} already exists; versions are immutable")
    created = []
    try:
        if not is_plain_dir_chain(out_dir, HERE):
            die("version dir is a link/junction or escapes " + HERE)
        st = os.stat(out_dir)
        for name, b in (("train.jsonl", train_bytes), ("valid.jsonl", valid_bytes)):
            fp = os.path.join(out_dir, name)
            with open(fp, "xb") as fh:
                created.append(fp)
                fh.write(b)
                fh.flush()
                os.fsync(fh.fileno())
            with open(fp, "rb") as fh:
                if sha(fh.read()) != manifest["outputs_sha256"][name]:
                    die("written file sha256 mismatch: " + name)
        snap.verify_unchanged("before commit")
        if os.stat(out_dir).st_ino != st.st_ino:
            die("version dir identity changed during write")
        tmp = os.path.join(out_dir, "MANIFEST.json.partial")
        with open(tmp, "x", encoding="utf-8") as fh:
            created.append(tmp)
            json.dump(manifest, fh, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        fp = os.path.join(out_dir, "MANIFEST.json")
        os.rename(tmp, fp)  # commit marker appears only when complete; no-replace on Windows
        created[-1] = fp
    except BaseException:
        for fp in reversed(created):  # only what this run created
            if os.path.isfile(fp):
                os.remove(fp)
        if os.path.isdir(out_dir) and not os.listdir(out_dir):
            os.rmdir(out_dir)
        raise
    print("  wrote " + rel(out_dir) + " (committed: MANIFEST.json)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy", default="no-teacher")
    ap.add_argument("--write", action="store_true", help="materialize under out/<version>/ (MANIFEST.json = commit)")
    a = ap.parse_args()
    try:
        run(a)
    except SystemExit:
        raise
    except Exception as e:  # unexpected errors are failures too
        die(f"unexpected {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
