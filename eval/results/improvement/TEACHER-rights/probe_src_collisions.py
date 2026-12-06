#!/usr/bin/env python3
"""READ-ONLY probe (writes nothing). For the pinned synthetic sources, count message hashes
(sha256 of json.dumps(_pack_record(t)['messages'], sort_keys=True, ensure_ascii=False)) that
map to more than one trajectory or more than one _entity_key. This measures whether the
set-valued src_full map in resplit.py ever holds >1 entity for the reviewed snapshot.
Fails (exit 2) unless the sources and helper code equal resplit.py's PINNED_INPUTS digests."""
import sys

sys.dont_write_bytecode = True
import collections, hashlib, json, os, re  # noqa: E401,E402

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.realpath(os.path.join(HERE, "..", "..", "..", ".."))
# Read the pins as text (do not import/execute resplit.py).
src_text = open(os.path.join(HERE, "resplit.py"), encoding="utf-8").read()
PINS = dict(re.findall(r'"((?:data|training)/[^"]+)": "([0-9a-f]{64})"', src_text))
NEEDED = ["data/processed/trajectories/synthetic.jsonl", "data/processed/trajectories/webapp_synthetic.jsonl",
          "data/processed/trajectories/vwad_synthetic.jsonl", "training/scripts/trajectory_schema.py",
          "training/scripts/trajectories_to_mlx.py", "data/processed/mlx/train.jsonl", "data/processed/mlx/valid.jsonl"]
data = {}
for r in NEEDED:
    b = open(os.path.join(REPO, *r.split("/")), "rb").read()
    if hashlib.sha256(b).hexdigest() != PINS.get(r):
        print("ABORT: not the pinned snapshot: " + r, file=sys.stderr)
        sys.exit(2)
    data[r] = b
sys.path.insert(0, os.path.join(REPO, "training", "scripts"))
import trajectories_to_mlx as t2m  # noqa: E402  (digest-checked above)


def mh(m):
    return hashlib.sha256(json.dumps(m, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


ents, ntraj = collections.defaultdict(set), collections.Counter()
for r in NEEDED[:3]:
    for line in data[r].decode("utf-8").splitlines():
        if line.strip():
            t = json.loads(line)
            h = mh(t2m._pack_record(t, "messages")["messages"])
            ents[h].add(t2m._entity_key(t["id"]))
            ntraj[h] += 1
used = {mh(json.loads(l)["messages"]) for r in NEEDED[5:] for l in data[r].decode("utf-8").splitlines() if l.strip()}
multi = [h for h, s in ents.items() if len(s) > 1]
print(f"trajectories={sum(ntraj.values())} unique_hashes={len(ents)} "
      f"hashes_with_gt1_trajectory={sum(1 for c in ntraj.values() if c > 1)} "
      f"hashes_with_gt1_entity={len(multi)} of_which_used_in_mlx_train_or_valid={sum(1 for h in multi if h in used)}")
