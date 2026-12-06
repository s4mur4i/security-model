# DIGESTS: decision-set digest index (sha256)

Computed after the final PROPOSAL.md edit of this revision. The files listed as preserved are read-only evidence; any regeneration goes to a fresh versioned directory (evidence-vN/) with its own index. This file cannot contain its own digest.

| sha256 | file | note |
|---|---|---|
| `423ec0fa7e45477023e80398b727bc315f1cda46f4b84f9115a1f151fad22ebe` | `PROPOSAL.md` |  |
| `8f606d24d30adaaf7475be2134d56fd897637446406ad03dc2f9c69d5df893a7` | `inventory.json` | preserved read-only (inventory v2); generator_sha256 = superseded/inventory.py.v2-generator.txt |
| `3f1e22f13a50da96174bd341a07931a3eb0938120878c28450a023372c804b2b` | `checkpoint-labels.proposed.json` | preserved read-only (sidecar v1, superseded by labels-v2/) |
| `0c42e569fd0b233b158ccbcf4c67d630821c344604668271f76b5b11c6d3e62a` | `labels-v2/checkpoint-labels.proposed.json` | sidecar v2 (proposed only); built from sidecar v1 digests + inventory.py build_labels() |
| `b11ba6b8335a3776f9197e67a8c2faaaab7d160beae833224d319684d6e5ce74` | `resplit.py` | v4; equals out/mlx_rft_v2_no_teacher/MANIFEST.json script_sha256 |
| `a32fa5e3fe06fa5d6198756c060cbfb20e902e83e69d66bbd5dc5e180e4aa77e` | `inventory.py` | inventory v3 generator; writes only to a fresh --out-dir (default evidence-v2/); NOT run |
| `38dbd11a602c1add7e029040878fea5ccc34a199e9043add89c7471c9edec8b4` | `superseded/inventory.py.v2-generator.txt` | exact bytes of the generator that produced inventory.json and sidecar v1 |
| `e30632407a83fab6b4f6ca46aaee47cb7f72fc673f95d644de992ed39d842571` | `probe_src_collisions.py` |  |
| `d3a8dd2b46f1b076ae68a291541abcf721cc6921a27c2108b590e15feb0db313` | `out/mlx_rft_v2_no_teacher/MANIFEST.json` | commit marker of the materialized version |

MANIFEST outputs_sha256: train.jsonl `cf0ba0075df9dd34616f06e78628f3dc6055e2cd841dba080fad51c8397a22a7`, valid.jsonl `49e814ca70cba2001f92d15ba6b65d0b04dff7142b256c334cd8f9d233960168`.
inventory.json generator_sha256: `38dbd11a602c1add7e029040878fea5ccc34a199e9043add89c7471c9edec8b4`.
