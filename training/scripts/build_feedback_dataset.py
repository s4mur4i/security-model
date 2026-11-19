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
from trajectories_to_mlx import render  # noqa: E402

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


# ChatML turn/tool delimiters — stripped from ALL message bodies before training
# so target bytes can't inject structure. <tool_call> is kept on assistant turns
# (the legitimate action the model must learn to emit).
_CTRL = ("<|im_start|>", "<|im_end|>", "<tool_response>", "</tool_response>")
TOOL_CAP = 600          # clamp target-controlled tool output
MSG_CAP = 4000


def _strip(s):
    s = s or ""
    prev = None
    while prev != s:
        prev = s
        for t in _CTRL:
            s = s.replace(t, "")
    return s


def sanitize_messages(msgs):
    """A `tool` message body is raw target output — clamp it hard and strip
    control tokens so we never train on large attacker-controlled blobs or let
    them forge ChatML structure. Other turns are stripped (keeping <tool_call>)
    and capped."""
    out = []
    for m in msgs:
        role = m.get("role", "")
        cap = TOOL_CAP if role == "tool" else MSG_CAP
        out.append({**m, "content": _strip(m.get("content", ""))[:cap]})
    return out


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
        key = hashlib.sha1(json.dumps(run.get("messages"), sort_keys=True).encode()).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        try:
            text = render({"messages": sanitize_messages(run["messages"])})
            positives.append({"text": text})
        except Exception as e:
            print(f"  skip {os.path.basename(path)}: {e}")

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
