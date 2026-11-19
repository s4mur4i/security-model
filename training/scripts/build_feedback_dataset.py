#!/usr/bin/env python3
"""Phase 8 — build a retraining dataset from VERIFIED engagement outcomes.

Usage: python -I build_feedback_dataset.py [--min-new N]
  Reads human/OOB decisions (feedback/decisions.jsonl) + saved engagements
  (feedback/runs/*.json), renders each APPROVED engagement's trajectory to the
  MLX ChatML format, and writes a combined dataset:
    data/processed/mlx_feedback/{train,valid}.jsonl
      train = base synthetic train  +  approved trajectories (up-weighted)
      valid = base valid (feedback is never put in validation)

Trust + anti-collapse:
  * Only trajectories whose finding a human/OOB APPROVED become positive signal —
    never model-claimed findings (that would train the model on its own output).
  * The full base synthetic set is always included so self-generated data can't
    dominate and collapse the model.
  * Exits non-zero with a message if fewer than --min-new approved trajectories
    are available, so a retrain isn't triggered on too little new signal.
"""
import glob
import hashlib
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from trajectories_to_mlx import render_system  # noqa: E402
from trajectory_schema import TOOL_NAMES  # noqa: E402

ARG_CAP = 200           # clamp each string tool-call argument

FEEDBACK = os.path.join(REPO, "feedback")
DECISIONS = os.path.join(FEEDBACK, "decisions.jsonl")
RUNS = os.path.join(FEEDBACK, "runs")
BASE = os.path.join(REPO, "data/processed/mlx")
OUT = os.path.join(REPO, "data/processed/mlx_feedback")
UPWEIGHT = 3          # repeat each verified trajectory this many times
MAX_FEEDBACK_FRAC = 0.5   # feedback must not exceed this fraction of the base


def finding_id(f):
    key = f"{f.get('target','')}|{f.get('title','')}|{f.get('evidence','')}"
    return hashlib.sha1(key.encode()).hexdigest()[:12]


# ChatML turn/tool delimiters. Assistant turns keep <tool_call> (the legitimate
# action, clamped below); untrusted turns (tool/user/system) have it stripped too
# so target bytes can't forge an action — parity with agent/loop.py.
_CTRL = ("<|im_start|>", "<|im_end|>", "<tool_response>", "</tool_response>")
_CTRL_UNTRUSTED = _CTRL + ("<tool_call>", "</tool_call>")
TOOL_CAP = 600          # clamp target-controlled tool output
MSG_CAP = 4000
ARGS_CAP = 800          # cap total serialized tool-call arguments


def _strip(s, tokens):
    s = s or ""
    prev = None
    while prev != s:
        prev = s
        for t in tokens:
            s = s.replace(t, "")
    return s


def _clean_leaf(s):
    """Strip ALL control tokens (incl <tool_call>) from a decoded string leaf/key,
    then cap. Without this a control token embedded INSIDE a tool-call argument
    value would survive JSON decode and re-serialize into the training text."""
    return _strip(str(s), _CTRL_UNTRUSTED)[:ARG_CAP]


def _clamp_args(v, depth=0):
    """Recursively clamp + strip control tokens from every string leaf AND dict
    key; bound width/depth of tool-call args."""
    if depth > 4:
        return "…"
    if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        return _clean_leaf(v)
    if isinstance(v, dict):
        return {_clean_leaf(k): _clamp_args(x, depth + 1) for k, x in list(v.items())[:30]}
    if isinstance(v, list):
        return [_clamp_args(x, depth + 1) for x in v[:30]]
    return _clean_leaf(v)


def _clean(s, cap):
    """Untrusted free text (model thought, tool output, user brief): strip EVERY
    control token (incl <tool_call>) and cap. These never carry structure."""
    return _strip(s, _CTRL_UNTRUSTED)[:cap]


def render_typed(typed):
    """Render a TYPED trajectory to MLX ChatML — or None if any tool call names a
    tool outside the registry. The key property: the ONLY <tool_call> in the
    output is one WE construct from a validated tool name + a recursively
    control-token-stripped arguments dict. Attacker-controlled text only ever
    lands in content positions (thought/tool/user), each stripped of all
    delimiters. There is no step that parses attacker text back into structure,
    so the whole parser-differential class is gone."""
    parts = [render_system()]
    for r in typed:
        role = r.get("role", "")
        if role == "user":
            parts.append(f"<|im_start|>user\n{_clean(r.get('text',''), MSG_CAP)}<|im_end|>")
        elif role == "tool":
            parts.append(f"<|im_start|>tool\n<tool_response>{_clean(r.get('content',''), TOOL_CAP)}"
                         f"</tool_response><|im_end|>")
        elif role == "assistant" and "tool" in r:
            name = r.get("tool", "")
            if name not in TOOL_NAMES:
                return None
            args = _clamp_args(r.get("arguments", {}) if isinstance(r.get("arguments"), dict) else {})
            call = json.dumps({"name": name, "arguments": args}, ensure_ascii=False)
            thought = _clean(r.get("thought", ""), MSG_CAP)
            body = (thought + "\n" if thought else "") + f"<tool_call>{call}</tool_call>"
            parts.append(f"<|im_start|>assistant\n{body}<|im_end|>")
        elif role == "assistant":
            parts.append(f"<|im_start|>assistant\n{_clean(r.get('text',''), MSG_CAP)}<|im_end|>")
    return "\n".join(parts)


def approved_ids():
    ids = set()
    if os.path.exists(DECISIONS):
        for line in open(DECISIONS):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            if d.get("verdict") == "approve":
                ids.add(d["id"])
    return ids


def main():
    min_new = int(sys.argv[sys.argv.index("--min-new") + 1]) if "--min-new" in sys.argv else 1
    approved = approved_ids()
    if not approved:
        print("no approved findings (run approve_findings.py set <id> approve) — nothing to build")
        sys.exit(2)

    # collect APPROVED engagements and render their trajectories
    positives, seen = [], set()
    for path in sorted(glob.glob(os.path.join(RUNS, "*.json"))):
        try:
            run = json.load(open(path))
        except Exception:
            continue
        rep_findings = (run.get("report") or {}).get("findings") or []
        if not any(finding_id(f) in approved for f in rep_findings):
            continue
        typed = run.get("typed")
        if not typed:                      # pre-typed-format run → skip (no re-parsing legacy text)
            print(f"  skip {os.path.basename(path)}: no typed trajectory")
            continue
        key = hashlib.sha1(json.dumps(typed, sort_keys=True).encode()).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        text = render_typed(typed)
        if text is None:
            print(f"  skip {os.path.basename(path)}: unknown tool in trajectory")
            continue
        positives.append({"text": text})

    if len(positives) < min_new:
        print(f"only {len(positives)} approved trajectories (< --min-new {min_new}) — skip retrain")
        sys.exit(3)

    base_train = [json.loads(l) for l in open(os.path.join(BASE, "train.jsonl")) if l.strip()]
    base_valid_path = os.path.join(BASE, "valid.jsonl")
    base_valid = [json.loads(l) for l in open(base_valid_path) if l.strip()] if os.path.exists(base_valid_path) else []

    # up-weight but cap feedback vs base to avoid model collapse
    cap = int(len(base_train) * MAX_FEEDBACK_FRAC)
    fb = (positives * UPWEIGHT)[:cap]
    train = base_train + fb

    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "train.jsonl"), "w") as f:
        for r in train:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(os.path.join(OUT, "valid.jsonl"), "w") as f:
        for r in base_valid:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"  base_train={len(base_train)} approved_trajectories={len(positives)} "
          f"(x{UPWEIGHT}, capped {len(fb)}) -> train={len(train)}")
    print(f"  wrote {OUT}/train.jsonl + valid.jsonl")


if __name__ == "__main__":
    main()
