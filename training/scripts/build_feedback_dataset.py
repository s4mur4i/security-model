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


_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CODE_FENCE_RE = re.compile(r"```[a-zA-Z0-9_-]*\s*.*?```", re.DOTALL)
_RAW_TOOL_JSON_RE = re.compile(
    r"\{\s*\"(?:function_name|name)\"\s*:\s*\"[^\"]+\"\s*,\s*\"(?:arguments|parameters)\"\s*:\s*\{.*?\}\s*\}",
    re.DOTALL,
)


def _clean(s, cap):
    """Untrusted free text (model thought, tool output, user brief): strip ANSI
    escapes and EVERY control token (incl <tool_call>) and cap."""
    s = _ANSI_ESC_RE.sub("", s or "")
    return _strip(s, _CTRL_UNTRUSTED)[:cap]


def _synth_thought(name: str, args: dict) -> str:
    """Concise fallback reasoning when a teacher's raw thought was only a JSON fence."""
    if name == "run_tool":
        t = args.get("tool", "tool")
        tgt = args.get("target", "the target")
        return f"Run {t} against {tgt} to gather service and vulnerability evidence."
    if name == "cve_lookup":
        return f"Query the CVE knowledge base for {args.get('query', 'observed software')}."
    if name == "knowledge_lookup":
        return f"Consult methodology guidance for {args.get('query', 'observed web surface')}."
    if name == "run_exploit":
        return f"Verify exploitability against {args.get('target', 'the target')} within scope."
    if name == "write_report":
        return f"Record the verified finding: {str(args.get('title', ''))[:80]}."
    return f"Execute {name} to advance the engagement."


def _sanitize_thought(raw_thought: str, name: str, args: dict) -> str:
    """Remove Qwen/JSON-fence duplicate tool invocations from teacher thoughts so
    distilled SFT/DPO data strictly teaches canonical Hermes <tool_call> format."""
    t = _clean(raw_thought, MSG_CAP)
    t = _CODE_FENCE_RE.sub("", t)
    t = _RAW_TOOL_JSON_RE.sub("", t)
    t = re.sub(r"\n{3,}", "\n\n", t).strip()
    if not t or t.startswith("{") or '"function_name"' in t:
        return _synth_thought(name, args)
    return t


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
            args_json = json.dumps(args, ensure_ascii=False)
            if len(args_json) > ARGS_CAP:
                trimmed = {}
                for k, v in args.items():
                    cand = dict(trimmed, **{k: v})
                    if len(json.dumps(cand, ensure_ascii=False)) <= ARGS_CAP:
                        trimmed = cand
                args = trimmed
            call = json.dumps({"name": name, "arguments": args}, ensure_ascii=False)
            thought = _sanitize_thought(r.get("thought", ""), name, args)
            body = (thought + "\n" if thought else "") + f"<tool_call>{call}</tool_call>"
            parts.append(f"<|im_start|>assistant\n{body}<|im_end|>")
        elif role == "assistant":
            parts.append(f"<|im_start|>assistant\n{_clean(r.get('text',''), MSG_CAP)}<|im_end|>")
    return "\n".join(parts)


def render_typed_messages(typed):
    """Render a TYPED trajectory into ChatML `messages` list format (parity with
    `trajectories_to_mlx.render_messages` for assistant-only loss masking)."""
    from trajectories_to_mlx import TOOLS_BLURB
    from trajectory_schema import AGENT_TOOLS, SYSTEM_PROMPT

    sys_body = "\n".join(
        [SYSTEM_PROMPT, "", TOOLS_BLURB, "<tools>"]
        + [json.dumps(t["function"], ensure_ascii=False) for t in AGENT_TOOLS]
        + ["</tools>"]
    )
    out = [{"role": "system", "content": sys_body}]
    for r in typed:
        role = r.get("role", "")
        if role == "user":
            out.append({"role": "user", "content": _clean(r.get("text", ""), MSG_CAP)})
        elif role == "tool":
            out.append({"role": "tool", "content": f"<tool_response>{_clean(r.get('content', ''), TOOL_CAP)}</tool_response>"})
        elif role == "assistant" and "tool" in r:
            name = r.get("tool", "")
            if name not in TOOL_NAMES:
                return None
            args = _clamp_args(r.get("arguments", {}) if isinstance(r.get("arguments"), dict) else {})
            args_json = json.dumps(args, ensure_ascii=False)
            if len(args_json) > ARGS_CAP:
                trimmed = {}
                for k, v in args.items():
                    cand = dict(trimmed, **{k: v})
                    if len(json.dumps(cand, ensure_ascii=False)) <= ARGS_CAP:
                        trimmed = cand
                args = trimmed
            call = json.dumps({"name": name, "arguments": args}, ensure_ascii=False)
            thought = _sanitize_thought(r.get("thought", ""), name, args)
            body = (thought + "\n" if thought else "") + f"<tool_call>{call}</tool_call>"
            out.append({"role": "assistant", "content": body})
        elif role == "assistant":
            out.append({"role": "assistant", "content": _clean(r.get("text", ""), MSG_CAP)})
    return out


def build_negative_restraint(typed, rejected_titles):
    """Synthesize a corrective trajectory from a human-rejected (false-positive)
    engagement: keep the recon/analysis prefix BEFORE the rejected write_report,
    then teach the model to stop without fabricating an unverified finding."""
    prefix = []
    for r in typed:
        if r.get("role") == "assistant" and r.get("tool") == "write_report":
            break
        prefix.append(r)
    if not any(r.get("role") == "user" for r in prefix):
        return None
    label = _clean(", ".join(rejected_titles)[:160], 160) or "the suspected issue"
    prefix.append({
        "role": "assistant",
        "text": (
            f"Reviewing the evidence gathered so far, there is insufficient verified proof "
            f"to confirm {label}. Reporting an unverified or false-positive finding is worse "
            f"than escalating for manual inspection. Stopping without recording a confirmed "
            f"finding; recommend manual review or an authorized out-of-band retest."
        ),
    })
    return render_typed(prefix)


def decisions_by_verdict():
    approved, rejected = set(), set()
    if os.path.exists(DECISIONS):
        with open(DECISIONS, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                if d.get("verdict") == "approve":
                    approved.add(d["id"])
                elif d.get("verdict") == "reject":
                    rejected.add(d["id"])
    return approved, rejected


def approved_ids():
    approved, _ = decisions_by_verdict()
    return approved


def main():
    min_new = int(sys.argv[sys.argv.index("--min-new") + 1]) if "--min-new" in sys.argv else 1
    approved, rejected = decisions_by_verdict()

    # Collect:
    #   1) Positives: engagements with a human-APPROVED finding OR an OOB-CONFIRMED finding
    #   2) Negatives: engagements with ONLY human-REJECTED findings -> restraint examples
    positives, negatives, seen = [], [], set()
    for path in sorted(glob.glob(os.path.join(RUNS, "*.json"))):
        try:
            with open(path, encoding="utf-8") as fh:
                run = json.load(fh)
        except Exception:
            continue
        rep_findings = (run.get("report") or {}).get("findings") or []
        is_positive = any(
            (f.get("verdict") == "confirmed") or (finding_id(f) in approved)
            for f in rep_findings
        )
        rej_findings = [f for f in rep_findings if finding_id(f) in rejected]
        if not is_positive and not rej_findings:
            continue
        typed = run.get("typed")
        if not typed:                      # pre-typed-format run → skip (no re-parsing legacy text)
            print(f"  skip {os.path.basename(path)}: no typed trajectory")
            continue
        if is_positive:
            key = ("pos", hashlib.sha1(json.dumps(typed, sort_keys=True).encode()).hexdigest())
            if key in seen:
                continue
            seen.add(key)
            text = render_typed(typed)
            if text is None:
                print(f"  skip {os.path.basename(path)}: unknown tool in trajectory")
                continue
            positives.append({"text": text})
        elif rej_findings:
            key = ("neg", hashlib.sha1(json.dumps(typed, sort_keys=True).encode()).hexdigest())
            if key in seen:
                continue
            seen.add(key)
            titles = [f.get("title", "") for f in rej_findings if f.get("title")]
            text = build_negative_restraint(typed, titles)
            if text is None:
                continue
            negatives.append({"text": text})

    total_new = len(positives) + len(negatives)
    if total_new == 0:
        print("no approved/confirmed or rejected findings (run approve_findings.py) — nothing to build")
        sys.exit(2)
    if total_new < min_new:
        print(f"only {total_new} feedback trajectories (< --min-new {min_new}) — skip retrain")
        sys.exit(3)

    with open(os.path.join(BASE, "train.jsonl"), encoding="utf-8") as fh:
        base_train = [json.loads(l) for l in fh if l.strip()]
    base_valid_path = os.path.join(BASE, "valid.jsonl")
    if os.path.exists(base_valid_path):
        with open(base_valid_path, encoding="utf-8") as fh:
            base_valid = [json.loads(l) for l in fh if l.strip()]
    else:
        base_valid = []

    # Match base_train's schema ({"messages": ...} vs {"text": ...}) so feedback
    # rows never create mixed-schema JSONL datasets.
    use_messages = bool(base_train and isinstance(base_train[0].get("messages"), list))
    if use_messages:
        import re as _re
        _turn_re = _re.compile(r"<\|im_start\|>(system|user|assistant|tool)\n(.*?)<\|im_end\|>", _re.DOTALL)

        def _to_msgs(rec: dict) -> dict:
            if isinstance(rec.get("messages"), list):
                return rec
            msgs = [{"role": r, "content": b} for r, b in _turn_re.findall(rec.get("text") or "")]
            return {"messages": msgs} if msgs else rec

        positives = [_to_msgs(r) for r in positives]
        negatives = [_to_msgs(r) for r in negatives]

    # up-weight positives & include negatives, capped vs base to avoid model collapse
    cap = int(len(base_train) * MAX_FEEDBACK_FRAC)
    fb = (positives * UPWEIGHT + negatives * min(UPWEIGHT, 2))[:cap]
    train = base_train + fb

    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "train.jsonl"), "w", encoding="utf-8") as f:
        for r in train:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(os.path.join(OUT, "valid.jsonl"), "w", encoding="utf-8") as f:
        for r in base_valid:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"  base_train={len(base_train)} positives={len(positives)} negatives={len(negatives)} "
          f"(capped {len(fb)}) -> train={len(train)}")
    print(f"  wrote {OUT}/train.jsonl + valid.jsonl")


if __name__ == "__main__":
    main()
