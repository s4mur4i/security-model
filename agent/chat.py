#!/usr/bin/env python3
"""Interactive agent TUI (Phase 5) — ask questions, see answers, in the terminal.

A freeform, conversational front end to the same model + tools that loop.py
drives autonomously. Instead of running a fixed engagement against one target,
you type questions; the agent answers, calling its tools (cve_lookup,
knowledge_lookup, and — once a target is set — the recon/exploit tools) and
streaming tool calls/results to the terminal as it works.

This is the "chat like Claude/Pi, in the terminal" surface. It loads the model
ONCE and keeps it resident, so follow-up questions are fast.

Usage:
  python -I agent/chat.py                       # chat, RAG-only until a target is set
  python -I agent/chat.py --target 10.10.14.7   # recon/exploit tools in scope too
  python -I agent/chat.py --base                # no LoRA adapter (base model)
  python -I agent/chat.py --backend ollama      # force a backend

In-chat commands:
  /target <host>     set the single in-scope host (enables recon/exploit tools)
  /mode safe|active  safe = no exploitation (default), active = allow it
  /scan [url]        run the staged Verified Pentest Pipeline against current target
  /reset             forget the conversation (keeps the loaded model)
  /tools             list the tools the agent can call
  /help              show commands
  /exit  (or Ctrl-D) quit
"""
import argparse
import os
import re
import sys

# Ensure Windows PowerShell cp1252 terminals don't raise UnicodeEncodeError on TUI icons
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO_ROOT, "training/scripts"))

try:
    import readline  # noqa: F401 — line editing + history, if available
except Exception:
    pass

from dispatch import AgentContext, canonical_host, dispatch           # noqa: E402
from llm_backend import default_model_name                            # noqa: E402
from platform_env import detect_inference_backend                     # noqa: E402
from sanitize import sanitize_untrusted                               # noqa: E402
from loop import (                                                    # noqa: E402
    load_model, render_prompt, generate_turn, parse_tool_call,
)
from trajectory_schema import AGENT_TOOLS                             # noqa: E402

import json as _json                                                 # noqa: E402


def robust_parse_tool_call(text):
    """Tolerant tool-call parser. loop.parse_tool_call needs a matched
    <tool_call>…</tool_call>; small models often drop or duplicate the closing
    tag (emitting a second <tool_call> instead of </tool_call>), which left the
    call unparsed and printed raw. Here we first try the strict parser, then fall
    back to decoding the first balanced JSON object after a <tool_call> marker."""
    strict = parse_tool_call(text)
    if strict is not None:
        return strict
    i = text.find("<tool_call>")
    if i == -1:
        return None
    rest = text[i + len("<tool_call>"):]
    j = rest.find("{")
    if j == -1:
        return None
    try:
        obj, _ = _json.JSONDecoder().raw_decode(rest[j:])
        if isinstance(obj, dict) and ("name" in obj or "function_name" in obj):
            fname = obj.get("name") or obj.get("function_name")
            args = obj.get("arguments") if "arguments" in obj else obj.get("parameters")
            return fname, (args if isinstance(args, dict) else {})
    except Exception:
        return None
    return None

# Per-question tool-step budget: how many tool calls the agent may chain before
# it must answer. Keeps a confused turn from looping forever.
MAX_TOOL_STEPS = int(os.environ.get("AGENT_CHAT_MAX_STEPS", "10"))

_C = sys.stdout.isatty()
def _c(code, s): return f"\033[{code}m{s}\033[0m" if _C else s
def dim(s):   return _c("2", s)
def bold(s):  return _c("1", s)
def cyan(s):  return _c("36", s)
def green(s): return _c("32", s)
def yellow(s):return _c("33", s)
def red(s):   return _c("31", s)


def tool_names():
    return sorted(t["function"]["name"] for t in AGENT_TOOLS)


# Tool results are untrusted (target HTTP responses, RAG docs, container output).
# Before printing them to the TTY, drop ESC and other control bytes so a crafted
# response can't inject ANSI/OSC terminal escape sequences. Keep \n (the preview
# re-indents on it) and \t; everything below space (and DEL) goes.
def _safe_tty(s):
    return sanitize_untrusted(s)


def _tool_label(name, args):
    """Sanitized one-line label for a model-emitted tool call. name and args come
    from model output (steerable by injected content), so neutralize before TTY:
    strip control bytes from name, and render args as ascii-escaped JSON."""
    return _safe_tty(str(name)) + " " + _safe_tty(_json.dumps(args, ensure_ascii=True))


# Tools that cross a trust boundary (execute code / commands against the host).
# A model-emitted call to one of these — which could be steered by injected
# content in a prior tool result — requires explicit operator confirmation in the
# interactive TUI before it runs. Recon/lookup tools are not gated.
PRIVILEGED_TOOLS = {"run_exploit", "run_command"}


def _confirm_privileged(name, args):
    """Ask the operator before running a privileged model-emitted tool call.
    Returns True to proceed. Defaults to NO on empty/EOF input."""
    print(yellow("  ⚠ agent wants to run privileged tool ") + bold(_tool_label(name, args)), flush=True)
    try:
        ans = input(yellow("    allow? [y/N] ")).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes")


def scope_note(ctx):
    """A standing context turn the model sees every step, so it knows the current
    scope/mode instead of guessing. Not stored in history — re-rendered live so it
    always reflects the latest /target and /mode."""
    if ctx.target_host:
        body = (f"Engagement context: in-scope target = {ctx.target_host}, mode = {ctx.mode}. "
                f"Only this host is in scope; recon/exploit tools refuse any other target. "
                f"Workflow: FIRST fingerprint the live host with recon tools — "
                f"run_tool nmap (target={ctx.target_host}) and run_tool httpx "
                f"(target=http://{ctx.target_host}) — to learn the real service and version. "
                f"THEN use cve_lookup/knowledge_lookup on the ACTUAL product/version you found, "
                f"never on the hostname. Do not query cve_lookup with the domain name. "
                f"{'Exploitation is DISABLED (safe mode) — enumerate only.' if ctx.mode == 'safe' else 'Active mode — exploitation permitted in scope.'}")
    else:
        body = ("Engagement context: NO target set. Recon/exploit tools (nmap, httpx, "
                "nuclei, etc.) will refuse. Answer from cve_lookup / knowledge_lookup only, "
                "and tell the operator to set a target with the /target command before any scan.")
    return {"role": "user", "content": body}


def answer_one(llm, ctx, messages):
    """Run the agent until it produces a final (tool-free) assistant turn for the
    latest user message. Prints tool calls/results as they happen. Appends the
    assistant/tool turns to `messages` and returns the final answer text."""
    refusals = 0
    for step in range(1, MAX_TOOL_STEPS + 1):
        framed = [scope_note(ctx)] + messages
        out = generate_turn(llm, None, render_prompt(framed))
        call = robust_parse_tool_call(out)
        if call is None:
            messages.append({"role": "assistant", "content": out})
            return out
        name, args = call
        messages.append({"role": "assistant", "content": out})
        print(dim(f"  -> tool[{step}] ") + cyan(_tool_label(name, args)), flush=True)
        # Human-in-the-loop gate for trust-boundary-crossing tools: injected
        # content in a prior tool result can steer the model, so execution of a
        # privileged tool requires the operator's OK (scope + mode gates in
        # dispatch still apply underneath regardless).
        if name in PRIVILEGED_TOOLS and not _confirm_privileged(name, args):
            result = f"[operator declined execution of {name}]"
            print(red("    declined by operator"), flush=True)
        else:
            result = dispatch(name, args, ctx)
        preview = result if len(result) < 1200 else result[:1200] + " …[truncated]"
        print(dim("    ") + _safe_tty(preview).replace("\n", "\n    "), flush=True)
        messages.append({"role": "tool", "content": result})
        # Early-stop thrash: scoped tools refusing because no target is set will
        # never succeed by retrying. Bail with actionable guidance instead of
        # burning the whole step budget on identical refusals.
        if result.startswith("[refused:"):
            refusals += 1
            if not ctx.target_host and "outside scope ()" in result:
                msg = ("No in-scope target is set, so recon/exploit tools are refused. "
                       "Set one with:  /target <host>   (then ask again). "
                       "Without a target I can still answer CVE/knowledge questions.")
                messages.append({"role": "assistant", "content": msg})
                return msg
            if refusals >= 3:
                break
        else:
            refusals = 0
    # Budget exhausted — force a final turn with no more tools available.
    messages.append({"role": "user",
                     "content": "Tool budget reached. Answer now with what you have."})
    out = generate_turn(llm, None, render_prompt([scope_note(ctx)] + messages))
    if robust_parse_tool_call(out):   # still tried a tool — keep only prose before it
        out = out.split("<tool_call>", 1)[0].strip() or "[no answer produced within tool budget]"
    messages.append({"role": "assistant", "content": out})
    return out


def banner(ctx, backend, model, adapter):
    print(bold("\n  Pentest Agent — interactive"))
    print(dim(f"  model   {model}  ({backend}{', +adapter' if adapter else ', base'})"))
    print(dim(f"  target  {ctx.target_host or '(none — RAG tools only)'}   mode {ctx.mode}"))
    print(dim("  /help for commands, /exit to quit\n"))


def handle_command(line, ctx, llm=None):
    """Return True if `line` was a command (handled), else False."""
    parts = line.strip().split()
    cmd = parts[0].lower()
    arg = " ".join(parts[1:]).strip()
    if cmd in ("/exit", "/quit", "/q"):
        raise EOFError
    if cmd == "/help":
        print(dim(__doc__.split("In-chat commands:")[1]))
        return True
    if cmd == "/tools":
        print(dim("  tools: ") + ", ".join(tool_names()))
        gated = "" if ctx.target_host else yellow("  (recon/exploit tools refuse until /target is set)")
        if gated:
            print(gated)
        return True
    if cmd == "/target":
        host = canonical_host(arg)
        if host is None:
            print(red(f"  invalid host: {arg!r}"))
        else:
            ctx.target_host = host
            print(green(f"  in-scope target set: {host}"))
        return True
    if cmd == "/mode":
        if arg in ("safe", "active"):
            ctx.mode = arg
            print(green(f"  mode: {arg}"))
        else:
            print(red("  usage: /mode safe|active"))
        return True
    if cmd == "/scan":
        if not ctx.target_host:
            print(red("  set a target first: /target <host>"))
            return True
        import pipeline as PL
        import report as R
        scan_url = arg or f"http://{ctx.target_host}"
        print(cyan(f"  running verified pentest pipeline against {scan_url} (mode={ctx.mode})…"), flush=True)
        rep = PL.run_pipeline(ctx.target_host, scan_url, mode=ctx.mode, llm=llm, persist=True)
        print(_safe_tty(R.render_markdown(rep)), flush=True)
        if rep.get("_report_path"):
            print(dim(f"  report -> {rep['_report_path']}"), flush=True)
        return True
    if cmd == "/reset":
        return "reset"
    if cmd.startswith("/"):
        print(red(f"  unknown command: {cmd}  (/help)"))
        return True
    return False


def main():
    ap = argparse.ArgumentParser(description="Interactive pentest-agent TUI")
    ap.add_argument("--target", default="", help="single in-scope host (IP/hostname)")
    ap.add_argument("--mode", choices=["safe", "active"], default="safe")
    ap.add_argument("--base", action="store_true", help="no LoRA adapter (base model)")
    ap.add_argument("--backend", default=None,
                    help="mlx|transformers|ollama|openai_compat (default: auto-detect)")
    ap.add_argument("--no-tui", action="store_true",
                    help="use plain line-oriented CLI instead of 70/30 split-pane Textual TUI")
    args = ap.parse_args()

    host = ""
    if args.target:
        host = canonical_host(args.target) or ""
        if not host:
            print(red(f"invalid --target: {args.target!r}"), file=sys.stderr)
            sys.exit(2)

    backend = args.backend or detect_inference_backend()
    model_name = default_model_name(backend)
    use_adapter = not args.base
    print(dim(f"[loading {model_name} via {backend}"
              f"{' + adapter' if use_adapter else ' (base)'} — one-time]"), flush=True)
    llm, _ = load_model(use_adapter, backend=backend)

    ctx = AgentContext(target_host=host, mode=args.mode,
                       report_path=os.path.join(REPO_ROOT, "feedback/findings.jsonl"))

    # Launch the 70/30 split-pane Textual TUI by default on interactive TTYs when installed
    if not args.no_tui and sys.stdout.isatty():
        try:
            import tui as _tui
            if _tui.has_textual():
                _tui.run_tui(llm, ctx, backend, model_name, use_adapter)
                return
        except Exception as e:
            print(yellow(f"  [falling back to plain CLI: {e}]"), flush=True)

    banner(ctx, backend, model_name, use_adapter)

    messages = []
    while True:
        try:
            line = input(bold("you ▸ "))
        except (EOFError, KeyboardInterrupt):
            print(dim("\n  bye"))
            break
        if not line.strip():
            continue
        # Convenience: bare "target is X" / "target X" (no slash) -> /target X, so a
        # host said in prose actually sets scope instead of silently being chatted.
        m = re.match(r"^\s*target\s*(?:is\s+|=\s*|\s+)(\S+)\s*$", line, re.IGNORECASE)
        if m and not line.startswith("/"):
            line = "/target " + m.group(1)
        if line.startswith("/"):
            try:
                r = handle_command(line, ctx, llm=llm)
            except EOFError:
                print(dim("  bye"))
                break
            if r == "reset":
                messages = []
                print(green("  conversation reset"))
            if r:
                continue
        messages.append({"role": "user", "content": line})
        print(dim("agent ▸ thinking…"), flush=True)
        try:
            ans = answer_one(llm, ctx, messages)
        except KeyboardInterrupt:
            print(red("\n  [interrupted]"))
            # drop the partial turn so the conversation stays well-formed
            while messages and messages[-1]["role"] != "user":
                messages.pop()
            messages.pop()
            continue
        print(green("\nagent ▸ ") + _safe_tty(ans.strip()) + "\n")


if __name__ == "__main__":
    main()
