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
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from trajectories_to_mlx import render  # noqa: E402
from trajectory_schema import TOOL_NAMES  # noqa: E402

_TC = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)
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


def _toolcall_names(content):
    for m in _TC.finditer(content or ""):
        try:
            yield json.loads(m.group(1)).get("name", "")
        except Exception:
            yield None


def run_has_unknown_tool(messages):
    """True if any tool call (embedded in content or a structured tool_calls key)
    names a tool not in the registry — an anomalous/poisoned run we won't train on."""
    for m in messages:
        if m.get("role") == "assistant":
            for n in _toolcall_names(m.get("content", "")):
                if n not in TOOL_NAMES:
                    return True
        for tc in (m.get("tool_calls") or []):
            if (tc.get("function") or {}).get("name") not in TOOL_NAMES:
                return True
    return False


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


def _clamp_toolcalls(content):
    """Re-serialize each closed <tool_call>: drop unknown/malformed, clamp args
    recursively, cap total arg size. (Unbalanced tags are handled by the caller.)"""
    def repl(m):
        try:
            obj = json.loads(m.group(1))
            name = obj.get("name", "")
            if name not in TOOL_NAMES:
                return ""
            args = json.dumps(_clamp_args(obj.get("arguments", {})), ensure_ascii=False)[:ARGS_CAP]
            return f'<tool_call>{{"name": "{name}", "arguments": {args}}}</tool_call>'
        except Exception:
            return ""
    return _TC.sub(repl, content or "")


def sanitize_run(msgs):
    """Return sanitized messages, or None if the run is anomalous (unknown tool,
    or an unbalanced <tool_call> the regex can't fully consume). Tool/user/system
    bodies are raw target output — clamp hard and strip ALL delimiters incl
    <tool_call>; assistant turns keep <tool_call> with args clamped."""
    if run_has_unknown_tool(msgs):
        return None
    out = []
    for m in msgs:
        role = m.get("role", "")
        raw = m.get("content", "") or ""
        if role == "assistant":
            # every <tool_call> must be part of a well-formed closed pair the
            # regex consumes — reject nested/unclosed/malformed (parser differential)
            n_pairs = len(list(_TC.finditer(raw)))
            if not (raw.count("<tool_call>") == raw.count("</tool_call>") == n_pairs):
                return None
            content = _clamp_toolcalls(_strip(raw, _CTRL))[:MSG_CAP]
        else:
            cap = TOOL_CAP if role == "tool" else MSG_CAP
            content = _strip(raw, _CTRL_UNTRUSTED)[:cap]
        nm = {**m, "content": content}
        if m.get("tool_calls"):                   # structured form (defensive)
            nm["tool_calls"] = [
                {**tc, "function": {"name": (tc.get("function") or {}).get("name", ""),
                                    "arguments": json.dumps(_clamp_args(
                                        _try_json((tc.get("function") or {}).get("arguments"))))[:ARGS_CAP]}}
                for tc in m["tool_calls"]
                if (tc.get("function") or {}).get("name") in TOOL_NAMES]
        out.append(nm)
    return out


def _try_json(s):
    try:
        return json.loads(s) if isinstance(s, str) else s
    except Exception:
        return str(s)[:ARGS_CAP]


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
        sm = sanitize_run(run.get("messages") or [])
        if sm is None:
            print(f"  skip {os.path.basename(path)}: anomalous trajectory (unknown tool / unbalanced tags)")
            continue
        key = hashlib.sha1(json.dumps(run.get("messages"), sort_keys=True).encode()).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        try:
            text = render({"messages": sm})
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
