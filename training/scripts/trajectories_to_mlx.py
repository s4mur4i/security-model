#!/usr/bin/env python3
"""Phase 3 — render agent trajectories into MLX-LM training text.

Usage: python -I trajectories_to_mlx.py <traj_dir> <out_dir> [--valid-frac 0.1]
  traj_dir : data/processed/trajectories (reads synthetic.jsonl +
             webapp_synthetic.jsonl + vwad_synthetic.jsonl + live.jsonl)
  out_dir  : data/processed/mlx  ->  train.jsonl, valid.jsonl  ({"text": ...})

Each trajectory becomes one training string in Hermes-3 / ChatML
function-calling format (the base model's native format):

  <|im_start|>system
  <system prompt>
  <tools>…one JSON tool per line…</tools><|im_end|>
  <|im_start|>user … <|im_end|>
  <|im_start|>assistant <thought>
  <tool_call>{"name":…,"arguments":{…}}</tool_call><|im_end|>
  <|im_start|>tool
  <tool_response>…</tool_response><|im_end|>
  …
  <|im_start|>assistant <final><|im_end|>

MLX-LM's `text` dataset format trains on the whole string. Rendering here
(rather than leaning on a tokenizer chat template that may not handle the tool
role) keeps the pipeline dependency-light and inspectable.

Deterministic split by id hash. Idempotent: skips when outputs exist unless FORCE=1.
"""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from trajectory_schema import AGENT_TOOLS, SYSTEM_PROMPT  # noqa: E402

TOOLS_BLURB = (
    "You are a function calling AI model. You are provided with function "
    "signatures within <tools></tools> XML tags. For each function call, return "
    "a JSON object with the function name and arguments within <tool_call>"
    "</tool_call> tags.")


def render_system():
    lines = ["<|im_start|>system", SYSTEM_PROMPT, "", TOOLS_BLURB, "<tools>"]
    for t in AGENT_TOOLS:
        lines.append(json.dumps(t["function"], ensure_ascii=False))
    lines.append("</tools><|im_end|>")
    return "\n".join(lines)


def render(traj):
    parts = [render_system()]
    for m in traj["messages"]:
        role = m["role"]
        if role == "system":
            continue  # replaced by render_system()
        if role == "user":
            parts.append(f"<|im_start|>user\n{m['content']}<|im_end|>")
        elif role == "assistant" and m.get("tool_calls"):
            tc = m["tool_calls"][0]["function"]
            call = json.dumps({"name": tc["name"],
                               "arguments": json.loads(tc["arguments"])}, ensure_ascii=False)
            thought = (m.get("content") or "").strip()
            body = (thought + "\n" if thought else "") + f"<tool_call>{call}</tool_call>"
            parts.append(f"<|im_start|>assistant\n{body}<|im_end|>")
        elif role == "assistant":
            parts.append(f"<|im_start|>assistant\n{m['content']}<|im_end|>")
        elif role == "tool":
            parts.append(f"<|im_start|>tool\n<tool_response>{m['content']}</tool_response><|im_end|>")
    return "\n".join(parts)


def render_messages(traj):
    """Render trajectory as a ChatML-compatible messages list for trainers
    supporting assistant-only loss masking (e.g. mlx_lm --mask-prompt)."""
    sys_body = "\n".join(
        [SYSTEM_PROMPT, "", TOOLS_BLURB, "<tools>"]
        + [json.dumps(t["function"], ensure_ascii=False) for t in AGENT_TOOLS]
        + ["</tools>"]
    )
    out = [{"role": "system", "content": sys_body}]
    for m in traj["messages"]:
        role = m["role"]
        if role == "system":
            continue
        if role == "user":
            out.append({"role": "user", "content": m["content"]})
        elif role == "assistant" and m.get("tool_calls"):
            tc = m["tool_calls"][0]["function"]
            call = json.dumps({"name": tc["name"],
                               "arguments": json.loads(tc["arguments"])}, ensure_ascii=False)
            thought = (m.get("content") or "").strip()
            body = (thought + "\n" if thought else "") + f"<tool_call>{call}</tool_call>"
            out.append({"role": "assistant", "content": body})
        elif role == "assistant":
            out.append({"role": "assistant", "content": m["content"]})
        elif role == "tool":
            out.append({"role": "tool", "content": f"<tool_response>{m['content']}</tool_response>"})
    return out


def blend_live_and_synthetic(synthetic_rows: list, live_rows: list, target_live_ratio: float = 0.25) -> list:
    """Blend synthetic and live/teacher rows so live/teacher examples reach
    approximately `target_live_ratio` (default 25%) via deterministic repeat
    oversampling when live examples are scarce, without discarding synthetic data."""
    if not live_rows or target_live_ratio <= 0.0:
        return list(synthetic_rows)
    if not synthetic_rows or target_live_ratio >= 1.0:
        return list(live_rows)
    want_live = int(round(len(synthetic_rows) * (target_live_ratio / (1.0 - target_live_ratio))))
    if want_live <= len(live_rows):
        return list(synthetic_rows) + list(live_rows)
    # Cap oversampling factor at 5x to prevent overfitting on tiny live sets
    max_live = len(live_rows) * 5
    n_live = min(want_live, max_live)
    upsampled = [live_rows[i % len(live_rows)] for i in range(n_live)]
    return list(synthetic_rows) + upsampled


def _entity_key(traj_id: str) -> str:
    """Strip source namespace + variant/mode/oversample suffixes so all variants of the
    same lab/scenario — and both synthetic ids (`traj:vulhub:X`) and benchmark target ids
    (`vulhub:X`) — land in the same train OR valid split (eliminating entity leakage).

    `traj:` is RESERVED for trajectory-source wrapping: no benchmark target id begins with
    it (verified: vulhub slugs are repo-relative paths; suites.json/vwad_suites.json ids
    are `owasp:*`/`control:*`). Striping one-or-more leading `traj:` makes the key
    idempotent even under double-wrapping."""
    s = (traj_id or "").strip()
    s = re.sub(r"^(?:traj:)+", "", s)
    s = re.sub(r":(?:safe|active|recover|benign|golden|explore-safe|explore-active|v\d+)$", "", s)
    s = re.sub(r":(?:safe|active|recover|benign|golden|explore-safe|explore-active|v\d+)$", "", s)
    return s


def _masked_assistant_turns(traj: dict) -> list[int]:
    """Return 0-based indices of assistant turns marked `loss_mask=False`
    (SRFT step-rejection masking: kept in context for recovery, excluded from SFT loss)."""
    masked = []
    asst_idx = 0
    for m in traj.get("messages") or []:
        if m.get("role") == "assistant":
            if m.get("loss_mask") is False:
                masked.append(asst_idx)
            asst_idx += 1
    return masked


def _pack_record(traj: dict, fmt: str) -> dict:
    rec = {"messages": render_messages(traj)} if fmt == "messages" else {"text": render(traj)}
    masked = _masked_assistant_turns(traj)
    if masked:
        rec["masked_assistant_turns"] = masked
    return rec


def _split_wins(win_files: list[str], fmt: str, vfrac: float) -> tuple[list[dict], list[dict], dict]:
    """Load sanitized benchmark `teacher_wins.jsonl` files, dedup, and split each win by
    the SAME canonical entity-key hash as synthetic/live trajectories, so a win for a
    target that hashed into the valid split cannot leak into train.

    Returns (train_rows, valid_rows, stats) where stats counts `legacy_fenced`,
    `no_content`, `missing_provenance`, and `duplicates` rejections."""
    train_rows: list[dict] = []
    valid_rows: list[dict] = []
    stats = {"legacy_fenced": 0, "no_content": 0, "missing_provenance": 0, "duplicates": 0}
    # Dedup by (canonical entity, content hash): repeated runs re-exporting the same win
    # collapse, while two different entities with identical content are both retained.
    seen: set[tuple[str, str]] = set()
    for wp in win_files:
        with open(wp, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                raw_txt = obj.get("text") or ""
                # Skip legacy un-sanitized teacher wins containing raw Qwen JSON fences
                if '"function_name"' in raw_txt:
                    stats["legacy_fenced"] += 1
                    continue
                rec = None
                if fmt == "messages" and isinstance(obj.get("messages"), list) and obj["messages"]:
                    rec = {"messages": obj["messages"]}
                elif raw_txt:
                    rec = {"text": raw_txt}
                if rec is None:
                    stats["no_content"] += 1
                    continue
                # Provenance is required: a win without meta.target_id cannot be assigned
                # a split and must not be imported (F10: reject, don't bypass the split).
                tid = ((obj.get("meta") or {}).get("target_id")) or ""
                ekey = _entity_key(tid)
                if not ekey:
                    stats["missing_provenance"] += 1
                    continue
                chash = hashlib.sha1(
                    json.dumps(rec, sort_keys=True, ensure_ascii=False).encode()
                ).hexdigest()
                if (ekey, chash) in seen:
                    stats["duplicates"] += 1
                    continue
                seen.add((ekey, chash))
                bucket = int(hashlib.sha1(ekey.encode()).hexdigest(), 16) % 1000
                (valid_rows if bucket < vfrac * 1000 else train_rows).append(rec)
    return train_rows, valid_rows, stats


def main():
    default_repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    # Collect positional args that are not flag values
    flag_with_val = {"--valid-frac", "--format", "--blend-live-ratio"}
    pos = []
    i = 1
    while i < len(sys.argv):
        a = sys.argv[i]
        if a in flag_with_val:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        pos.append(a)
        i += 1
    traj_dir = pos[0] if len(pos) >= 1 else os.path.join(default_repo, "data", "processed", "trajectories")
    out_dir = pos[1] if len(pos) >= 2 else os.path.join(default_repo, "data", "processed", "mlx")
    vfrac = 0.1
    if "--valid-frac" in sys.argv:
        vfrac = float(sys.argv[sys.argv.index("--valid-frac") + 1])
    fmt = "messages"
    if "--format" in sys.argv:
        fmt = sys.argv[sys.argv.index("--format") + 1]
    live_ratio = float(os.environ.get("BLEND_LIVE_RATIO", "0.25"))
    if "--blend-live-ratio" in sys.argv:
        live_ratio = float(sys.argv[sys.argv.index("--blend-live-ratio") + 1])
    force = os.environ.get("FORCE") == "1" or "--force" in sys.argv
    train_p = os.path.join(out_dir, "train.jsonl")
    valid_p = os.path.join(out_dir, "valid.jsonl")
    if not force and os.path.exists(train_p) and os.path.getsize(train_p) > 0:
        print(f"  MLX dataset exists ({train_p}) — skip (FORCE=1 to rebuild)", flush=True)
        return
    os.makedirs(out_dir, exist_ok=True)

    syn_trajs, live_trajs = [], []
    for name, bucket in (("synthetic.jsonl", syn_trajs),
                         ("webapp_synthetic.jsonl", syn_trajs),
                         ("vwad_synthetic.jsonl", syn_trajs),
                         ("live.jsonl", live_trajs)):
        p = os.path.join(traj_dir, name)
        if os.path.exists(p):
            for line in open(p, encoding="utf-8"):
                line = line.strip()
                if line:
                    bucket.append(json.loads(line))

    # Optionally fold in pre-sanitized benchmark teacher_wins.jsonl files, split by the
    # same entity-key hash as synthetic/live (so wins cannot bypass the train/valid split).
    extra_train, extra_valid = [], []
    win_stats = {}
    if "--include-benchmark-wins" in sys.argv or os.environ.get("INCLUDE_BENCHMARK_WINS") == "1":
        import glob as _glob
        win_files = sorted(_glob.glob(os.path.join(traj_dir, "benchmark_*", "teacher_wins.jsonl")))
        extra_train, extra_valid, win_stats = _split_wins(win_files, fmt, vfrac)
        if win_stats and any(win_stats.values()):
            print(f"  benchmark wins: imported {len(extra_train) + len(extra_valid)} "
                  f"(train={len(extra_train)}, valid={len(extra_valid)}); "
                  f"rejected {win_stats}", flush=True)

    if not syn_trajs and not live_trajs and not extra_train and not extra_valid:
        print(f"  no trajectories in {traj_dir}", file=sys.stderr)
        sys.exit(1)

    train_syn, train_live, valid_rows = [], [], []
    for t in syn_trajs:
        ekey = _entity_key(t["id"])
        bucket = int(hashlib.sha1(ekey.encode()).hexdigest(), 16) % 1000
        rec = _pack_record(t, fmt)
        (valid_rows if bucket < vfrac * 1000 else train_syn).append(rec)
    for t in live_trajs:
        ekey = _entity_key(t["id"])
        bucket = int(hashlib.sha1(ekey.encode()).hexdigest(), 16) % 1000
        rec = _pack_record(t, fmt)
        (valid_rows if bucket < vfrac * 1000 else train_live).append(rec)

    train_live_all = train_live + extra_train
    valid_rows.extend(extra_valid)
    blended_train = blend_live_and_synthetic(train_syn, train_live_all, target_live_ratio=live_ratio)

    with open(train_p, "w", encoding="utf-8") as ftr, open(valid_p, "w", encoding="utf-8") as fva:
        for rec in blended_train:
            ftr.write(json.dumps(rec, ensure_ascii=False) + "\n")
        for rec in valid_rows:
            fva.write(json.dumps(rec, ensure_ascii=False) + "\n")
    ntr, nva = len(blended_train), len(valid_rows)
    print(f"  wrote {ntr} train (syn={len(train_syn)}, live/wins={len(train_live_all)}, target_live_ratio={live_ratio:.2f}) + {nva} valid ({fmt}) -> {out_dir}", flush=True)
    # show one sample length for sanity
    first_traj = syn_trajs[0] if syn_trajs else (live_trajs[0] if live_trajs else None)
    if first_traj is not None:
        sample = render(first_traj)
        print(f"  sample chars={len(sample)} (~{len(sample)//4} tokens)", flush=True)


if __name__ == "__main__":
    main()
