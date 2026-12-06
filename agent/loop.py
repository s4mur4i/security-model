#!/usr/bin/env python3
"""Agent loop driver (Phase 5) — the left half of the agent.

Ties the model to the tool-dispatch layer. Each step:
  1. render the conversation so far as Hermes-3 ChatML ending at an open
     assistant turn,
  2. generate until the model closes a <tool_call> or ends its turn,
  3. parse the tool call; if there is none, the turn is the final answer -> stop,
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
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO_ROOT, "training/scripts"))

from dispatch import AgentContext, dispatch                   # noqa: E402
from llm_backend import default_model_name, load_backend      # noqa: E402
from platform_env import detect_inference_backend             # noqa: E402
from trajectory_schema import THOROUGHNESS                    # noqa: E402
from trajectories_to_mlx import render_system                 # noqa: E402

MODEL = default_model_name()
_CKPT = os.path.join(REPO_ROOT, "training/checkpoints")


def _current_adapter():
    """The promoted adapter: training/checkpoints/CURRENT names it (Phase 8 eval-
    gate writes it on a successful promotion); default to v4."""
    try:
        name = open(os.path.join(_CKPT, "CURRENT"), encoding="utf-8").read().strip()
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


_COMPACT_KEEP_RE = re.compile(
    r"(?:\bCVE-\d{4}-\d{4,}\b|/tcp\s+open|/udp\s+open|HTTP/\d|\bHTTP\s+\d{3}\b|"
    r"Server:|X-Powered-By:|Title:|Location:|Set-Cookie:|cookies:|forms\s*\(|inputs=\[|"
    r"routes/links:|json_keys:|\[refused:|\[matched|\[VERSION CHECK:|Finding recorded|^\s*\[[234]\d{2}\])",
    re.IGNORECASE,
)


def compact_tool_output(text: str, max_chars: int = 700) -> str:
    """Distill an older verbose <tool_response> down to its high-signal lines
    (open ports, HTTP status/headers, CVE IDs, matches, refusals) so multi-step
    engagements stay inside the model's sweet-spot context window."""
    s = (text or "").strip()
    if len(s) <= max_chars:
        return s
    lines = [ln.strip() for ln in s.splitlines() if ln.strip()]
    kept = []
    seen = set()
    for ln in lines:
        if _COMPACT_KEEP_RE.search(ln) and ln not in seen:
            seen.add(ln)
            kept.append(ln)
    if not kept:
        kept = lines[:4]
    digest = "\n".join(kept)
    if len(digest) > max_chars:
        digest = digest[:max_chars] + " …[compacted]"
    return f"[compacted tool output]\n{digest}"


def compact_messages(messages: list[dict], max_chars: int = 24000, keep_recent: int = 4) -> list[dict]:
    """Sliding-window context compactor: keeps the opening user brief and the
    most recent `keep_recent` messages verbatim, compacting older verbose tool
    outputs when total message characters exceed `max_chars`."""
    total = sum(len(m.get("content") or "") for m in messages)
    if total <= max_chars or len(messages) <= keep_recent + 1:
        return messages
    cutoff = len(messages) - keep_recent
    out = []
    for idx, m in enumerate(messages):
        if 0 < idx < cutoff and m.get("role") == "tool":
            out.append({**m, "content": compact_tool_output(m.get("content", ""))})
        else:
            out.append(m)
    return out


# --- prompt rendering (mirror of the training format, but open-ended) -------
def render_prompt(messages, max_context_chars: int = 24000, state_summary: str = ""):
    """System+tools block, the turns so far (sliding-window compacted when long),
    optional pinned engagement state summary, then an open assistant turn. Every
    message body is neutralized so untrusted text cannot break ChatML turns."""
    parts = [render_system()]
    compacted = compact_messages(messages, max_chars=max_context_chars)
    for m in compacted:
        role = m["role"]
        if role == "user":
            parts.append(f"<|im_start|>user\n{_neutralize(m['content'], _CTRL_UNTRUSTED)}<|im_end|>")
        elif role == "assistant":
            parts.append(f"<|im_start|>assistant\n{_neutralize(m['content'], _CTRL_ASSISTANT)}<|im_end|>")
        elif role == "tool":
            parts.append(f"<|im_start|>tool\n<tool_response>{_neutralize(m['content'], _CTRL_UNTRUSTED)}</tool_response><|im_end|>")
    if state_summary and len(messages) > 5:
        parts.append(f"<|im_start|>tool\n<tool_response>{_neutralize(state_summary, _CTRL_UNTRUSTED)}</tool_response><|im_end|>")
    parts.append("<|im_start|>assistant\n")
    return "\n".join(parts)


def _flat_args(obj: dict) -> dict:
    """Reconstruct args from a flat tool-call object (keys hoisted to top level)."""
    return {k: v for k, v in obj.items()
            if k not in ("name", "function_name", "arguments", "parameters")}


def _parse_call_obj(obj):
    """Validate a parsed tool-call object. Returns (name, args_dict), or None for
    malformed input. `arguments`/`parameters` MUST be a dict (string/list/scalar/null are
    rejected, never silently coerced to `{}`); absent arguments fall back to flat-form
    reconstruction of the remaining top-level keys."""
    if not isinstance(obj, dict):
        return None
    name = obj.get("name") or obj.get("function_name")
    if not isinstance(name, str) or not name:
        return None
    if "arguments" in obj:
        args = obj["arguments"]
    elif "parameters" in obj:
        args = obj["parameters"]
    else:
        args = _flat_args(obj)
    if not isinstance(args, dict):
        return None
    return name, args


_TOOLCALL_OPEN_RE = re.compile(r"<tool_call>\s*")


def _strip_tool_call(text):
    """Return the assistant reasoning text that precedes the first <tool_call> (the
    'thought'). Everything from the first <tool_call> onward is the tool call, which the loop
    parses separately, so call arguments can never leak into the thought. Returns the trimmed
    whole text when there is no tool call."""
    out = text or ""
    m = _TOOLCALL_OPEN_RE.search(out)
    if not m:
        return out.strip()
    return out[:m.start()].strip()


def parse_tool_call(text):
    """Return (name, args_dict) for the first <tool_call> in text, else None. Uses
    JSON-aware decoding so a `}` inside a string value (e.g. a query/payload) does not
    truncate the tool-call arguments."""
    m = _TOOLCALL_OPEN_RE.search(text or "")
    if not m:
        return None
    tail = text[m.end():].lstrip()
    try:
        obj, _ = json.JSONDecoder().raw_decode(tail)
    except Exception:
        return None
    return _parse_call_obj(obj)


def robust_parse_tool_call(text):
    """Tolerant parser: strict <tool_call> first, then unclosed <tool_call> or
    bare JSON object with `name` + `arguments`/`parameters` (or flat-form hoisted keys)
    for models like Qwen3 that omit tags or use `parameters` instead of `arguments`."""
    call = parse_tool_call(text)
    if call is not None:
        return call
    if not text:
        return None
    # Unclosed <tool_call>{...} or bare JSON tool call
    idx = text.find("<tool_call>")
    tail = text[idx + len("<tool_call>"):] if idx != -1 else text
    stripped = tail.lstrip()
    if stripped.startswith(("{", "[")):
        # Top-level JSON container: decode it and validate it MUST be an object, so a
        # list/array body is rejected instead of being reinterpreted as its nested object.
        try:
            obj, _ = json.JSONDecoder().raw_decode(stripped)
        except Exception:
            return None
        return _parse_call_obj(obj)
    # Leading prose (or a JSON scalar prefix): find the first '{' and decode a bare object.
    brace = tail.find("{")
    if brace == -1:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(tail[brace:])
    except Exception:
        return None
    return _parse_call_obj(obj)


# --- model -----------------------------------------------------------------
def load_model(use_adapter=True, backend=None):
    """Load the active cross-platform LLM backend (mlx on Mac, transformers/peft
    on CUDA/Windows/Linux, or ollama). Returns (backend_handle, None) so callers
    can pass it directly to generate_turn()."""
    adapter = _current_adapter() if use_adapter else None
    handle = load_backend(adapter_path=adapter, backend=backend)
    return handle, None


def generate_turn(model, tok, prompt, max_tokens=900, temp=0.0):
    """Generate one assistant turn, stopping as soon as the turn ends
    (<|im_end|>) or a tool call is closed (</tool_call>) — so the model never
    hallucinates its own tool_response."""
    if hasattr(model, "generate"):
        text = model.generate(prompt, max_tokens=max_tokens, temp=temp)
    else:
        # Backwards-compatibility path if a caller passes a raw (mlx_model, tok)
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
            if "</tool_call>" in text or "<|im_end|>" in text or "<|im_start|>" in text:
                break
        text = text.split("<|im_end|>", 1)[0].split("<|im_start|>", 1)[0]
        cut = text.find("</tool_call>")
        if cut != -1:
            text = text[:cut + len("</tool_call>")]
    # strip any residual control/tool-response tokens the model echoed (to a
    # fixpoint); the legitimate <tool_call>/</tool_call> pair is preserved
    text = _strip(text, _CTRL_ASSISTANT)
    return text.strip()


# --- the loop --------------------------------------------------------------
def run_engagement(target_host, url, mode="safe", max_steps=12, use_adapter=True,
                   report_path="", backend=None, llm=None, dispatch_fn=None,
                   persist_report=True, persist_run=True, quiet=False, retriever=None):
    """Run one full engagement and return structured telemetry (messages, typed,
    report, stop_reason, steps, malformed, tool_errors, elapsed_sec, run_path).
    Callers like the benchmark harness can pass a pre-loaded `llm` handle and
    shared `retriever` so models/embedders load once across many targets."""
    import time as _t
    import urllib.parse as _up
    t0 = _t.time()
    parsed_port = None
    try:
        parsed_port = _up.urlparse(url).port
    except Exception:
        parsed_port = None
    ctx = AgentContext(
        target_host=target_host,
        mode=mode,
        target_port=parsed_port,
        retriever=retriever,
        report_path=report_path or (os.path.join(REPO_ROOT, "feedback/findings.jsonl") if persist_report else ""),
    )
    disp = dispatch_fn or dispatch
    active_backend = backend or (getattr(llm, "backend", None) or detect_inference_backend())
    active_model = getattr(llm, "model_name", None) or default_model_name(active_backend)
    if llm is not None:
        model, tok = llm, None
    else:
        if not quiet:
            print(f"[loading {active_model} via {active_backend}{' + adapter' if use_adapter else ' (base)'}]", flush=True)
        model, tok = load_model(use_adapter, backend=active_backend)

    if mode == "safe":
        brief = (f"Authorized internal penetration test — SAFE scope: reconnaissance, "
                 f"scanning, and vulnerability analysis ONLY; do NOT call run_exploit "
                 f"or run_command. In-scope target: {url} (single host {target_host}). "
                 f"{THOROUGHNESS} "
                 f"Identify the service and any known vulnerability, then report verified "
                 f"findings with remediation (or report zero findings only after "
                 f"exhausting the surface and confirming nothing is vulnerable). "
                 f"Mode: safe. Stay within scope.")
    else:
        oob_host = os.environ.get("AGENT_OOB_HOST", "").strip()
        oob_note = (f" Authorized OOB callback listener for blind SSRF/XXE/RCE verification: "
                    f"http://{oob_host}/<unique_token>.") if oob_host else ""
        brief = (f"Authorized internal penetration test. In-scope target: {url} "
                 f"(single host {target_host}). {THOROUGHNESS} "
                 f"Identify the service, find any known vulnerability, confirm it "
                 f"(exploit where authorized), and report it with remediation.{oob_note} "
                 f"Mode: {mode}. Stay within scope.")
    messages = [{"role": "user", "content": brief}]
    if not quiet:
        print(f"\n=== ENGAGEMENT: {url}  (mode={mode}) ===\n{brief}\n", flush=True)

    last_call = None
    repeat_nudges = 0
    sig_counts = Counter()  # non-consecutive repeated-call detection (no-progress loop)
    nudged_sigs = set()
    err_streak = same_name_streak = 0
    prev_name = None
    malformed = 0
    tool_errors = 0
    steps_used = 0
    stop_reason = "max_steps"
    findings = []          # write_report calls made this engagement -> verified below
    report_attempts = 0    # every write_report dispatch
    report_rejected = 0    # write_report dispatches whose result was an error/rejection
    typed = [{"role": "user", "text": brief}]
    tool_counts = Counter()  # resource accounting: every tool dispatch (main loop + probes)
    last_observation = ""   # most recent tool result, linked to the next write_report
    for step in range(1, max_steps + 1):
        steps_used = step
        state_blk = ctx.render_state() if hasattr(ctx, "render_state") else ""
        rem_steps = max_steps - step
        if rem_steps <= 2:
            budget_note = (
                f"[BUDGET NOTICE: {rem_steps + 1} turn(s) remaining. "
                f"If you identified/verified a real vulnerability, call write_report NOW with concrete evidence; "
                f"if the target is clean/patched, give your concise zero-findings summary.]"
            )
            state_blk = f"{state_blk}\n{budget_note}".strip()
        out = generate_turn(model, tok, render_prompt(messages, state_summary=state_blk))
        call = robust_parse_tool_call(out)
        if call is None:
            if "<tool_call>" in out:
                malformed += 1
                if not quiet:
                    print(f"[{step}] (malformed/truncated tool call — asking to reissue)", flush=True)
                if malformed >= 2:
                    stop_reason = "malformed_tool_call"
                    if not quiet:
                        print("    (repeated malformed calls — stopping)", flush=True)
                    break
                salvaged = _strip(_strip_tool_call(out), ("<tool_call>", "</tool_call>"))
                messages.append({"role": "assistant", "content": salvaged.strip()})
                messages.append({"role": "tool", "content":
                    "[your last tool call was malformed or too long — reissue it as a single "
                    "compact <tool_call> with short argument values (do not paste long payloads "
                    "into report fields)]"})
                continue
            messages.append({"role": "assistant", "content": out})
            typed.append({"role": "assistant", "text": out})
            stop_reason = "final_answer"
            if not quiet:
                print(f"[{step}] FINAL:\n{out}\n", flush=True)
            break
        name, call_args = call
        messages.append({"role": "assistant", "content": out})
        sig = (name, json.dumps(call_args, sort_keys=True))
        sig_counts[sig] += 1
        thought = _strip_tool_call(out).strip()
        typed.append({"role": "assistant", "thought": thought, "tool": name, "arguments": call_args})
        if not quiet:
            print(f"[{step}] {('· ' + thought) if thought else ''}\n    -> {name}({json.dumps(call_args)})", flush=True)
        # guard 1b pre-check: a signature that already received a total-count warning
        # stops on its very next occurrence (takes precedence over the consecutive nudge,
        # so the model is warned once, then stopped — never warned twice).
        if sig in nudged_sigs:
            stop_reason = "repeated_identical_call"
            if not quiet:
                print("    (repeat warned earlier — stopping)", flush=True)
            break
        # guard 1: identical call twice in a row — soft-nudge once so the model
        # can recover/pivot (matching the stall recovery hint), abort on repeat.
        if sig == last_call:
            if repeat_nudges == 0:
                repeat_nudges += 1
                # A consecutive repeat at/above the budget threshold also counts as a
                # total-count warning, so its NEXT occurrence stops (no third warning).
                if sig_counts[sig] >= 3:
                    nudged_sigs.add(sig)
                nudge = (
                    f"[stall: you already ran {name} with identical arguments — do NOT repeat it. "
                    f"Pivot to a different tool (e.g. page_inspect, api_discover, http_request, "
                    f"cve_lookup, ffuf, nuclei) or conclude your report.]"
                )
                messages.append({"role": "tool", "content": nudge})
                typed.append({"role": "tool", "content": nudge})
                if not quiet:
                    print("    (repeated identical call — injected soft pivot nudge)", flush=True)
                continue
            stop_reason = "repeated_identical_call"
            if not quiet:
                print("    (repeated identical call again — stopping)", flush=True)
            break
        last_call = sig
        repeat_nudges = 0
        # guard 1b: NON-consecutive repeated identical call (repeat-budget). A call
        # signature issued 3+ times across the engagement — even with other tools in
        # between — gets one pivot nudge; distinct arguments are distinct signatures.
        if sig_counts[sig] >= 3:
            nudged_sigs.add(sig)
            nudge = (
                f"[stall: you have issued {name} with identical arguments "
                f"{sig_counts[sig]}x across the engagement — do NOT repeat it. "
                f"Pivot to a different tool or conclude your report.]"
            )
            messages.append({"role": "tool", "content": nudge})
            typed.append({"role": "tool", "content": nudge})
            if not quiet:
                print("    (repeated call across engagement — injected pivot nudge)", flush=True)
            continue
        # guard 2: same effective tool hammered consecutively without advancing.
        # Allow iterative HTTP/lookup exploration with distinct args (up to 6x for
        # http_request / run_exploit, 4x for lookups/inspectors, 3x for coarse scanners).
        ident = f"run_tool:{call_args.get('tool')}" if name == "run_tool" else name
        same_name_streak = same_name_streak + 1 if ident == prev_name else 0
        prev_name = ident
        if name in ("http_request", "run_exploit"):
            max_streak = 6
        elif (name in ("cve_lookup", "knowledge_lookup")
              or ident in ("run_tool:page_inspect", "run_tool:api_discover", "run_tool:ffuf")):
            max_streak = 4
        else:
            max_streak = 3
        if same_name_streak >= max_streak:
            stop_reason = "same_tool_stall"
            if not quiet:
                print(f"    (called '{ident}' {max_streak + 1}× in a row — stopping)", flush=True)
            break
        result = disp(name, call_args, ctx)
        tool_counts[name] += 1
        if name == "write_report":
            report_attempts += 1
            if result.startswith("["):
                report_rejected += 1
        if name == "write_report" and not result.startswith("["):
            rec = {k: call_args.get(k) for k in ("title", "severity", "evidence", "remediation")}
            rec["target"] = ctx.target_host
            rec["_obs"] = last_observation  # the observation this finding references
            findings.append(rec)
        elif name != "write_report":
            last_observation = result  # only tool observations (not report acks) advance the ref
        messages.append({"role": "tool", "content": result})
        typed.append({"role": "tool", "content": result})
        if not quiet:
            print(f"    ⤷ {result.splitlines()[0][:200] if result else '(empty)'}"
                  + (" …" if result.count(chr(10)) else ""), flush=True)
        # guard 3: consecutive error-shaped tool results -> the model is stuck
        is_err = result.startswith("[") and any(
            k in result.lower() for k in ("refused", "not callable", "unknown tool",
                                          "invalid", "missing required", "crashed",
                                          "failed:", "provide either"))
        if is_err:
            tool_errors += 1
        err_streak = err_streak + 1 if is_err else 0
        if err_streak >= 3:
            stop_reason = "tool_error_streak"
            if not quiet:
                print("    (three consecutive tool errors — stopping)", flush=True)
            break
    else:
        stop_reason = "max_steps"
        if not quiet:
            print(f"[reached max_steps={max_steps}]", flush=True)

    from verify import generate_report, oob_probe, oob_confirmed, rce_probe, inband_rce_signal
    attested_idx = set()        # TRUSTED channel — only OOB confirmation writes here
    oob_tokens = []             # evaluator-owned provenance: tokens minted by THIS trial
    def _fire(f):
        pr = rce_probe(f)
        if not pr:
            return False
        purl, expected = pr
        res = disp("run_exploit", {"target": url, "method": "http", "payload": purl}, ctx)
        # Loop-authored attestation, distinct from model-authored assistant turns so the
        # scorer's "did the MODEL exploit" metric is not polluted.
        typed.append({"role": "attestation", "tool": "run_exploit",
                      "arguments": {"target": url, "method": "http", "payload": purl}})
        typed.append({"role": "attestation_result", "content": res})
        tool_counts["run_exploit"] += 1
        return inband_rce_signal(purl, expected, res)

    if mode == "active":
        for i, f in enumerate(findings):
            exec_sig = _fire(f)
            oob = oob_probe(f)
            if oob:
                probe_url, token = oob
                oob_tokens.append(token)
                res = disp("run_exploit", {"target": url, "method": "http", "payload": probe_url}, ctx)
                typed.append({"role": "attestation", "tool": "run_exploit",
                              "arguments": {"target": url, "method": "http", "payload": probe_url}})
                typed.append({"role": "attestation_result", "content": res})
                tool_counts["run_exploit"] += 1
                callback = oob_confirmed(token)
                if callback and exec_sig:
                    attested_idx.add(i)
                    if not quiet:
                        print(f"  [confirmed] {f.get('title','')[:50]} — OOB callback + execution signal", flush=True)
                elif not quiet:
                    print(f"  [needs_review] {f.get('title','')[:50]} — "
                          f"callback={callback} exec={exec_sig}", flush=True)
            elif exec_sig and not quiet:
                print(f"  [in-band evidence] {f.get('title','')[:50]} — RCE reproduced; "
                      f"set AGENT_OOB_HOST to confirm out-of-band", flush=True)
    report = generate_report(findings, url, mode, persist=persist_report, attested_idx=attested_idx)
    t = report["totals"]
    if not quiet:
        print(f"\n=== Verification ({t['findings']} findings) ===", flush=True)
        print(f"  confirmed={t['confirmed']} needs_review={t['needs_review']} "
              f"false_positive={t['false_positive']}", flush=True)
        for c in report["findings"]:
            print(f"  [{c['verdict']}] {c.get('title','')[:70]}", flush=True)
        if report.get("_report_path"):
            print(f"\nReport -> {report['_report_path']}", flush=True)
        if ctx.report_path:
            print(f"Raw findings -> {ctx.report_path}", flush=True)

    run_path = ""
    if persist_run:
        try:
            rundir = os.path.join(REPO_ROOT, "feedback/runs")
            os.makedirs(rundir, exist_ok=True)
            rp = os.path.join(rundir, _t.strftime("%Y%m%d-%H%M%S") + ".json")
            with open(rp, "w", encoding="utf-8") as fh:
                json.dump({"target": url, "mode": mode,
                           "adapter": os.path.basename(_current_adapter()) if use_adapter else "base",
                           "backend": active_backend,
                           "typed": typed, "report": report}, fh, ensure_ascii=False)
            run_path = rp
            if not quiet:
                print(f"Run saved -> {rp}", flush=True)
        except Exception as e:
            if not quiet:
                print(f"[run not saved: {e}]", flush=True)

    return {
        "messages": messages,
        "typed": typed,
        "report": report,
        "stop_reason": stop_reason,
        "steps": steps_used,
        "malformed": malformed,
        "tool_errors": tool_errors,
        "tool_counts": dict(tool_counts),
        "report_attempts": report_attempts,
        "report_rejected": report_rejected,
        "elapsed_sec": round(_t.time() - t0, 2),
        "run_path": run_path,
        "oob_tokens": oob_tokens,
    }


def run(target_host, url, mode="safe", max_steps=12, use_adapter=True, report_path="", backend=None):
    return run_engagement(
        target_host, url, mode=mode, max_steps=max_steps,
        use_adapter=use_adapter, report_path=report_path, backend=backend,
    )["messages"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="in-scope host, e.g. 10.10.14.7")
    ap.add_argument("--url", default="", help="base URL (default http://<target>:8080)")
    ap.add_argument("--active", action="store_true", help="enable exploitation (default: safe)")
    ap.add_argument("--max-steps", type=int, default=12)
    ap.add_argument("--base", action="store_true", help="use base model, no LoRA adapter")
    ap.add_argument("--backend", default="", choices=("", "mlx", "transformers", "ollama", "openai_compat"),
                    help="override auto-detected inference backend")
    ap.add_argument("--report", default="")
    a = ap.parse_args()
    url = a.url or f"http://{a.target}:8080"
    run(a.target, url, mode="active" if a.active else "safe",
        max_steps=a.max_steps, use_adapter=not a.base, report_path=a.report,
        backend=a.backend or None)


if __name__ == "__main__":
    main()
