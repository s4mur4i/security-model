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
_CKPT = os.path.join(REPO_ROOT, "training/checkpoints")


def _current_adapter():
    """The promoted adapter: training/checkpoints/CURRENT names it (Phase 8 eval-
    gate writes it on a successful promotion); default to v4."""
    try:
        name = open(os.path.join(_CKPT, "CURRENT")).read().strip()
        p = os.path.join(_CKPT, name)
        if name and os.path.isdir(p):
            return p
    except Exception:
        pass
    return os.path.join(_CKPT, "pentest-lora-v4")


ADAPTER = _current_adapter()
TOOLCALL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)


# ChatML / tool delimiters an untrusted turn must never be able to inject.
# Tool content (target HTTP responses, RAG docs) and user content are untrusted,
# so ALL delimiters — including <tool_call> — are stripped from them: a tool
# response must not be able to inject a fake action. Assistant turns legitimately
# contain <tool_call>, so only turn/tool-response delimiters are stripped there.
_CTRL_UNTRUSTED = ("<|im_start|>", "<|im_end|>", "<tool_response>",
                   "</tool_response>", "<tool_call>", "</tool_call>")
_CTRL_ASSISTANT = ("<|im_start|>", "<|im_end|>", "<tool_response>", "</tool_response>")


def _strip(s, tokens):
    """Remove every token, repeatedly, until the string stops changing — so a
    split-up delimiter (e.g. '<|im_<|im_start|>start|>') cannot re-form one."""
    s = s or ""
    prev = None
    while prev != s:
        prev = s
        for t in tokens:
            s = s.replace(t, "")
    return s


def _neutralize(s, tokens, cap=6000):
    # cap FIRST so the fixpoint strip only ever runs on a bounded string
    # (a huge/deeply-nested payload can't make the loop expensive); truncation
    # at a fixed boundary cannot re-form a delimiter.
    s = s or ""
    if len(s) > cap:
        s = s[:cap] + " …[truncated]"
    return _strip(s, tokens)


# --- prompt rendering (mirror of the training format, but open-ended) -------
def render_prompt(messages):
    """System+tools block, the turns so far, then an open assistant turn for
    the model to continue. Every message body is neutralized so untrusted text
    (tool output, retrieved docs, echoed model tokens) cannot break the ChatML
    turn structure."""
    parts = [render_system()]
    for m in messages:
        role = m["role"]
        if role == "user":
            parts.append(f"<|im_start|>user\n{_neutralize(m['content'], _CTRL_UNTRUSTED)}<|im_end|>")
        elif role == "assistant":
            parts.append(f"<|im_start|>assistant\n{_neutralize(m['content'], _CTRL_ASSISTANT)}<|im_end|>")
        elif role == "tool":
            parts.append(f"<|im_start|>tool\n<tool_response>{_neutralize(m['content'], _CTRL_UNTRUSTED)}</tool_response><|im_end|>")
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


def generate_turn(model, tok, prompt, max_tokens=900, temp=0.0):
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
        # stop at turn end, a closed tool call, or any attempt to OPEN a new
        # turn (a model that emits <|im_start|> is trying to forge a role)
        if "</tool_call>" in text or "<|im_end|>" in text or "<|im_start|>" in text:
            break
    # cut at the first turn boundary the model produced, in either direction
    text = text.split("<|im_end|>", 1)[0].split("<|im_start|>", 1)[0]
    # keep a closed tool_call intact; trim anything after it
    cut = text.find("</tool_call>")
    if cut != -1:
        text = text[:cut + len("</tool_call>")]
    # strip any residual control/tool-response tokens the model echoed (to a
    # fixpoint); the legitimate <tool_call>/</tool_call> pair is preserved
    text = _strip(text, _CTRL_ASSISTANT)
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
    err_streak = same_name_streak = 0
    prev_name = None
    malformed = 0
    findings = []          # write_report calls made this engagement → verified below
    # Typed trajectory: tool calls captured as validated {tool, arguments} at the
    # moment they are parsed — never re-parsed from text later. This is what gets
    # persisted + trained on, so no attacker-controlled text ever forms structure.
    typed = [{"role": "user", "text": brief}]
    for step in range(1, max_steps + 1):
        out = generate_turn(model, tok, render_prompt(messages))
        call = parse_tool_call(out)
        if call is None:
            # An opening <tool_call> with no parseable call = a truncated/malformed
            # call (e.g. the model stuffed a huge payload into a field and hit the
            # token limit before </tool_call>). Don't silently treat it as the
            # final answer — nudge the model to reissue it concisely.
            if "<tool_call>" in out:
                malformed += 1
                print(f"[{step}] (malformed/truncated tool call — asking to reissue)", flush=True)
                if malformed >= 2:
                    print("    (repeated malformed calls — stopping)", flush=True)
                    break
                # the malformed call is UNCLOSED, so TOOLCALL_RE (closed pairs)
                # won't remove it — strip the bare delimiters too so a dangling
                # '<tool_call>' can't corrupt the re-rendered ChatML structure
                salvaged = _strip(TOOLCALL_RE.sub("", out), ("<tool_call>", "</tool_call>"))
                messages.append({"role": "assistant", "content": salvaged.strip()})
                messages.append({"role": "tool", "content":
                    "[your last tool call was malformed or too long — reissue it as a single "
                    "compact <tool_call> with short argument values (do not paste long payloads "
                    "into report fields)]"})
                continue
            messages.append({"role": "assistant", "content": out})
            typed.append({"role": "assistant", "text": out})
            print(f"[{step}] FINAL:\n{out}\n", flush=True)
            break
        name, call_args = call
        messages.append({"role": "assistant", "content": out})
        sig = (name, json.dumps(call_args, sort_keys=True))
        thought = TOOLCALL_RE.sub("", out).strip()
        typed.append({"role": "assistant", "thought": thought, "tool": name, "arguments": call_args})
        print(f"[{step}] {('· ' + thought) if thought else ''}\n    → {name}({json.dumps(call_args)})", flush=True)
        # guard 1: identical call twice in a row
        if sig == last_call:
            print("    (repeated identical call — stopping)", flush=True)
            break
        last_call = sig
        # guard 2: the SAME effective tool hammered 3× in a row is a stall. Use
        # the inner tool for run_tool (every recon/scan call shares that outer
        # name, so comparing names alone would false-trip on httpx→nmap→nuclei).
        ident = f"run_tool:{call_args.get('tool')}" if name == "run_tool" else name
        same_name_streak = same_name_streak + 1 if ident == prev_name else 0
        prev_name = ident
        if same_name_streak >= 2:
            print(f"    (called '{ident}' 3× in a row — stopping)", flush=True)
            break
        result = dispatch(name, call_args, ctx)
        if name == "write_report" and not result.startswith("["):
            # keep ONLY known fields — never carry a model-injected key such as
            # 'attested' (attestation comes solely from the verifier below)
            findings.append({k: call_args.get(k) for k in
                             ("title", "severity", "evidence", "remediation")})
        messages.append({"role": "tool", "content": result})
        typed.append({"role": "tool", "content": result})
        print(f"    ⤷ {result.splitlines()[0][:200] if result else '(empty)'}"
              + (" …" if result.count(chr(10)) else ""), flush=True)
        # guard 3: consecutive error-shaped tool results → the model is stuck
        is_err = result.startswith("[") and any(
            k in result.lower() for k in ("refused", "not callable", "unknown tool",
                                          "invalid", "missing required", "crashed"))
        err_streak = err_streak + 1 if is_err else 0
        if err_streak >= 2:
            print("    (two consecutive tool errors — stopping)", flush=True)
            break
    else:
        print(f"[reached max_steps={max_steps}]", flush=True)

    # Phase 7: out-of-band verification. Re-fire any RCE finding with a random
    # nonce (echo <nonce>); only a real RCE echoes it, so a target that forged
    # 'uid=0' in its response cannot earn a 'confirmed'. Active mode only.
    # Phase 7 verification. ONLY an out-of-band callback confirms (the target
    # must initiate an outbound connection it cannot fabricate or derive from the
    # request). In-band matching is advisory — against an adversarial target it
    # is forgeable, and findings feed training data, so it never earns 'confirmed'.
    from verify import generate_report, oob_probe, oob_confirmed, rce_probe, inband_rce_signal
    attested_idx = set()        # TRUSTED channel — only OOB confirmation writes here
    def _fire(f):
        """In-band execution signal: did the target actually COMPUTE expr's sum?
        A URL-fetcher/reflector can't. Returns True on a genuine exec signal."""
        pr = rce_probe(f)
        if not pr:
            return False
        purl, expected = pr
        res = dispatch("run_exploit", {"target": url, "method": "http", "payload": purl}, ctx)
        return inband_rce_signal(purl, expected, res)

    if mode == "active":
        for i, f in enumerate(findings):
            exec_sig = _fire(f)                   # execution-only signal (not forgeable by a URL-fetcher)
            oob = oob_probe(f)
            if oob:                               # collaborator configured → sound confirmation
                probe_url, token = oob
                dispatch("run_exploit", {"target": url, "method": "http", "payload": probe_url}, ctx)
                callback = oob_confirmed(token)
                # require BOTH: the outbound callback AND real command execution,
                # so an intermediary that merely fetches the URL cannot confirm
                if callback and exec_sig:
                    attested_idx.add(i)
                    print(f"  [confirmed] {f.get('title','')[:50]} — OOB callback + execution signal", flush=True)
                else:
                    print(f"  [needs_review] {f.get('title','')[:50]} — "
                          f"callback={callback} exec={exec_sig}", flush=True)
            elif exec_sig:                        # no collaborator → advisory only, never confirms
                print(f"  [in-band evidence] {f.get('title','')[:50]} — RCE reproduced; "
                      f"set AGENT_OOB_HOST to confirm out-of-band", flush=True)
    report = generate_report(findings, url, mode, attested_idx=attested_idx)
    t = report["totals"]
    print(f"\n=== Verification ({t['findings']} findings) ===", flush=True)
    print(f"  confirmed={t['confirmed']} needs_review={t['needs_review']} "
          f"false_positive={t['false_positive']}", flush=True)
    for c in report["findings"]:
        print(f"  [{c['verdict']}] {c.get('title','')[:70]}", flush=True)
    if report.get("_report_path"):
        print(f"\nReport → {report['_report_path']}", flush=True)
    print(f"Raw findings → {ctx.report_path}", flush=True)

    # Phase 8: persist the full engagement (trajectory + classified report) so the
    # self-improving loop can build training pairs from verified outcomes.
    try:
        import time as _t
        rundir = os.path.join(REPO_ROOT, "feedback/runs")
        os.makedirs(rundir, exist_ok=True)
        rp = os.path.join(rundir, _t.strftime("%Y%m%d-%H%M%S") + ".json")
        with open(rp, "w") as fh:
            json.dump({"target": url, "mode": mode,
                       "adapter": os.path.basename(ADAPTER) if use_adapter else "base",
                       "typed": typed, "report": report}, fh, ensure_ascii=False)
        print(f"Run saved → {rp}", flush=True)
    except Exception as e:
        print(f"[run not saved: {e}]", flush=True)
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
