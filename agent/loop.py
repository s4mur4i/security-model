#!/usr/bin/env python3
"""Agent loop driver (Phase 5) — the left half of the agent.

Ties the model to the tool-dispatch layer. Each step:
  1. render the conversation so far as Hermes-3 ChatML ending at an open
     assistant turn,
  2. generate until the model closes a <tool_call> or ends its turn,
  3. parse the tool call; if there is none, the turn is the final answer → stop,
  4. dispatch the call (agent/dispatch.py) and feed the result back as a
     <tool_response>, then repeat.

The driver knows nothing about what any tool does — it only moves text between
the model and dispatch(). Scope and safety are enforced inside dispatch.

Usage:
  python -I agent/loop.py --target 10.10.14.7 --url http://10.10.14.7:8080 \
      [--active] [--max-steps 12] [--base]   # --base = no LoRA adapter
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO_ROOT, "training/scripts"))

from dispatch import AgentContext, dispatch                   # noqa: E402
from trajectories_to_mlx import render_system                 # noqa: E402

MODEL = "mlx-community/Hermes-3-Llama-3.1-8B-4bit"
ADAPTER = os.path.join(REPO_ROOT, "training/checkpoints/pentest-lora")
TOOLCALL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)


# --- prompt rendering (mirror of the training format, but open-ended) -------
def render_prompt(messages):
    """System+tools block, the turns so far, then an open assistant turn for
    the model to continue. Matches trajectories_to_mlx.render exactly so the
    model sees inference inputs shaped like its training data."""
    parts = [render_system()]
    for m in messages:
        role = m["role"]
        if role == "user":
            parts.append(f"<|im_start|>user\n{m['content']}<|im_end|>")
        elif role == "assistant":
            parts.append(f"<|im_start|>assistant\n{m['content']}<|im_end|>")
        elif role == "tool":
            parts.append(f"<|im_start|>tool\n<tool_response>{m['content']}</tool_response><|im_end|>")
    parts.append("<|im_start|>assistant\n")
    return "\n".join(parts)


def parse_tool_call(text):
    """Return (name, args_dict) for the first <tool_call> in text, else None."""
    m = TOOLCALL_RE.search(text)
    if not m:
        return None
    try:
        obj = json.loads(m.group(1))
        return obj["name"], (obj.get("arguments") or {})
    except Exception:
        return None


# --- model -----------------------------------------------------------------
def load_model(use_adapter=True):
    from mlx_lm import load
    kw = {}
    if use_adapter and os.path.isdir(ADAPTER):
        kw["adapter_path"] = ADAPTER
    return load(MODEL, **kw)


def generate_turn(model, tok, prompt, max_tokens=512, temp=0.0):
    """Generate one assistant turn, stopping as soon as the turn ends
    (<|im_end|>) or a tool call is closed (</tool_call>) — so the model never
    hallucinates its own tool_response."""
    from mlx_lm import stream_generate
    try:
        from mlx_lm.sample_utils import make_sampler
        sampler = make_sampler(temp=temp)
        stream = stream_generate(model, tok, prompt, max_tokens=max_tokens, sampler=sampler)
    except Exception:
        stream = stream_generate(model, tok, prompt, max_tokens=max_tokens)
    text = ""
    for resp in stream:
        text += resp.text
        if "</tool_call>" in text or "<|im_end|>" in text:
            break
    text = text.split("<|im_end|>", 1)[0]
    # keep a closed tool_call intact; trim anything after it
    cut = text.find("</tool_call>")
    if cut != -1:
        text = text[:cut + len("</tool_call>")]
    return text.strip()


# --- the loop --------------------------------------------------------------
def run(target_host, url, mode="safe", max_steps=12, use_adapter=True, report_path=""):
    ctx = AgentContext(target_host=target_host, mode=mode,
                       report_path=report_path or os.path.join(REPO_ROOT, "feedback/findings.jsonl"))
    print(f"[loading {MODEL}{' + adapter' if use_adapter else ' (base)'}]", flush=True)
    model, tok = load_model(use_adapter)

    brief = (f"Authorized internal penetration test. In-scope target: {url} "
             f"(single host {target_host}). Identify the service, find any known "
             f"vulnerability, confirm it, and report it with remediation. "
             f"Mode: {mode}. Stay within scope.")
    messages = [{"role": "user", "content": brief}]
    print(f"\n=== ENGAGEMENT: {url}  (mode={mode}) ===\n{brief}\n", flush=True)

    last_call = None
    for step in range(1, max_steps + 1):
        out = generate_turn(model, tok, render_prompt(messages))
        call = parse_tool_call(out)
        if call is None:
            messages.append({"role": "assistant", "content": out})
            print(f"[{step}] FINAL:\n{out}\n", flush=True)
            break
        name, call_args = call
        messages.append({"role": "assistant", "content": out})
        # loop guard: identical call twice in a row → stop, model is stuck
        sig = (name, json.dumps(call_args, sort_keys=True))
        thought = TOOLCALL_RE.sub("", out).strip()
        print(f"[{step}] {('· ' + thought) if thought else ''}\n    → {name}({json.dumps(call_args)})", flush=True)
        if sig == last_call:
            print("    (repeated call — stopping to avoid a loop)", flush=True)
            break
        last_call = sig
        result = dispatch(name, call_args, ctx)
        messages.append({"role": "tool", "content": result})
        print(f"    ⤷ {result.splitlines()[0][:200] if result else '(empty)'}"
              + (" …" if result.count(chr(10)) else ""), flush=True)
        if name == "write_report":
            # one finding recorded; let the model deliver its closing summary
            continue
    else:
        print(f"[reached max_steps={max_steps}]", flush=True)

    print(f"\nFindings written to: {ctx.report_path}", flush=True)
    return messages


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="in-scope host, e.g. 10.10.14.7")
    ap.add_argument("--url", default="", help="base URL (default http://<target>:8080)")
    ap.add_argument("--active", action="store_true", help="enable exploitation (default: safe)")
    ap.add_argument("--max-steps", type=int, default=12)
    ap.add_argument("--base", action="store_true", help="use base model, no LoRA adapter")
    ap.add_argument("--report", default="")
    a = ap.parse_args()
    url = a.url or f"http://{a.target}:8080"
    run(a.target, url, mode="active" if a.active else "safe",
        max_steps=a.max_steps, use_adapter=not a.base, report_path=a.report)


if __name__ == "__main__":
    main()
