#!/usr/bin/env python3
"""Phase 3 — render agent trajectories into MLX-LM training text.

Usage: python -I trajectories_to_mlx.py <traj_dir> <out_dir> [--valid-frac 0.1]
  traj_dir : data/processed/trajectories (reads synthetic.jsonl + live.jsonl)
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


def main():
    traj_dir, out_dir = sys.argv[1], sys.argv[2]
    vfrac = 0.1
    if "--valid-frac" in sys.argv:
        vfrac = float(sys.argv[sys.argv.index("--valid-frac") + 1])
    fmt = "text"
    if "--format" in sys.argv:
        fmt = sys.argv[sys.argv.index("--format") + 1]
    force = os.environ.get("FORCE") == "1"
    train_p = os.path.join(out_dir, "train.jsonl")
    valid_p = os.path.join(out_dir, "valid.jsonl")
    if not force and os.path.exists(train_p) and os.path.getsize(train_p) > 0:
        print(f"  MLX dataset exists ({train_p}) — skip (FORCE=1 to rebuild)", flush=True)
        return
    os.makedirs(out_dir, exist_ok=True)

    trajs = []
    for name in ("synthetic.jsonl", "live.jsonl"):
        p = os.path.join(traj_dir, name)
        if os.path.exists(p):
            for line in open(p, encoding="utf-8"):
                line = line.strip()
                if line:
                    trajs.append(json.loads(line))

    # Optionally fold in pre-sanitized benchmark teacher_wins.jsonl files
    extra_text_rows = []
    if "--include-benchmark-wins" in sys.argv or os.environ.get("INCLUDE_BENCHMARK_WINS") == "1":
        import glob as _glob
        for wp in sorted(_glob.glob(os.path.join(traj_dir, "benchmark_*", "teacher_wins.jsonl"))):
            with open(wp, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    obj = json.loads(line)
                    if obj.get("text"):
                        extra_text_rows.append({"text": obj["text"]})

    if not trajs and not extra_text_rows:
        print(f"  no trajectories in {traj_dir}", file=sys.stderr)
        sys.exit(1)

    ntr = nva = 0
    with open(train_p, "w", encoding="utf-8") as ftr, open(valid_p, "w", encoding="utf-8") as fva:
        for t in trajs:
            bucket = int(hashlib.sha1(t["id"].encode()).hexdigest(), 16) % 1000
            rec = {"messages": render_messages(t)} if fmt == "messages" else {"text": render(t)}
            if bucket < vfrac * 1000:
                fva.write(json.dumps(rec, ensure_ascii=False) + "\n")
                nva += 1
            else:
                ftr.write(json.dumps(rec, ensure_ascii=False) + "\n")
                ntr += 1
        for rec in extra_text_rows:
            ftr.write(json.dumps(rec, ensure_ascii=False) + "\n")
            ntr += 1
    print(f"  wrote {ntr} train (+{len(extra_text_rows)} benchmark wins) + {nva} valid ({fmt}) → {out_dir}", flush=True)
    # show one sample length for sanity
    sample = render(trajs[0])
    print(f"  sample chars={len(sample)} (~{len(sample)//4} tokens)", flush=True)


if __name__ == "__main__":
    main()
