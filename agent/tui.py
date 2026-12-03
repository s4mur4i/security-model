#!/usr/bin/env python3
"""70% / 30% Split-Pane Security Agent TUI (built on Textual + Rich).

Layout:
  ┌──────────────────────────────────────────────┬────────────────────────┐
  │  LEFT 70%: Reasoning & Live Status Stream    │  RIGHT 30% SIDEBAR:    │
  │  - Live agent reasoning, status, compact     │  1. Detected Services  │
  │    tool cards & conversation                 │  2. Potential &        │
  │  - In-place fail-closed Approval Card for    │     Verified Vulns     │
  │    privileged tools (run_exploit/run_command)│  3. Active Tool &      │
  │  - Bottom command/chat prompt                │     Task Checklist     │
  └──────────────────────────────────────────────┴────────────────────────┘
  Footer: model · backend · target · mode · key hints (Ctrl+B toggles sidebar)

Security invariants:
  * Every untrusted string passes through `sanitize.sanitize_untrusted()` AND
    is rendered via `rich.text.Text(...)` / `markup=False` (prevents Rich
    markup & OSC 8 hyperlink injection).
  * Privileged tools (`run_exploit`, `run_command`) pause the worker thread on
    a `threading.Event` and show a fail-closed Approval Card (Enter NEVER
    approves; only explicit `y` allows once; `n`/`Esc`/exit denies).
  * Pure-Python `TuiState` reducer handles all pipeline/chat events so state
    updates are unit-testable headlessly without a terminal.
"""
import json
import os
import re
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
for p in (REPO_ROOT, HERE, os.path.join(REPO_ROOT, "training", "scripts")):
    if p not in sys.path:
        sys.path.insert(0, p)

from sanitize import sanitize_untrusted  # noqa: E402


def _dump_traceback(where: str) -> str:
    """Write the active exception's full traceback to logs/tui_error.log and
    return the saved path. The TUI only shows str(e); this keeps the stack."""
    try:
        log_dir = os.path.join(REPO_ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        path = os.path.join(log_dir, "tui_error.log")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"\n===== {time.strftime('%Y-%m-%d %H:%M:%S')} [{where}] =====\n")
            fh.write(traceback.format_exc())
        return path
    except Exception:
        return ""

PRIVILEGED_TOOLS = frozenset({"run_exploit", "run_command"})

DEFAULT_PIPELINE_TASKS = [
    ("recon", "1. Recon (httpx / nmap / nuclei)"),
    ("enumerate", "2. Enumerate & extract candidates"),
    ("exploit_verify", "3. Verify candidates (Tier-1/2)"),
    ("summary", "4. Summarize verified facts"),
    ("report", "5. Emit verified report"),
]


@dataclass
class TuiState:
    """Pure-Python reactive state store for the 70/30 split TUI."""
    target: str = ""
    mode: str = "safe"
    model: str = ""
    backend: str = ""
    status: str = "idle"
    active_tool: str = ""
    services: list[str] = field(default_factory=list)
    vulnerabilities: list[dict] = field(default_factory=list)
    tasks: list[dict] = field(default_factory=lambda: [
        {"id": tid, "label": lbl, "status": "pending"} for tid, lbl in DEFAULT_PIPELINE_TASKS
    ])
    log_entries: list[tuple[str, str]] = field(default_factory=list)   # (channel, sanitized_text)

    def reset_pipeline_tasks(self):
        self.tasks = [
            {"id": tid, "label": lbl, "status": "pending"} for tid, lbl in DEFAULT_PIPELINE_TASKS
        ]
        self.active_tool = ""

    def _set_task(self, task_id: str, status: str, suffix: str = ""):
        for t in self.tasks:
            if t["id"] == task_id:
                t["status"] = status
                if suffix:
                    t["detail"] = sanitize_untrusted(suffix)
                return
        self.tasks.append({
            "id": task_id,
            "label": sanitize_untrusted(task_id),
            "status": status,
            "detail": sanitize_untrusted(suffix),
        })

    def _upsert_vuln(self, vid: str, title: str, kind: str = "", severity: str = "",
                     verdict: str = "potential", reason: str = ""):
        clean_title = sanitize_untrusted(title)[:100]
        clean_reason = sanitize_untrusted(reason)[:100]
        for v in self.vulnerabilities:
            if v["id"] == vid:
                v["verdict"] = verdict
                if reason:
                    v["reason"] = clean_reason
                if severity:
                    v["severity"] = sanitize_untrusted(severity).lower()
                return
        self.vulnerabilities.append({
            "id": sanitize_untrusted(vid),
            "title": clean_title,
            "kind": sanitize_untrusted(kind),
            "severity": sanitize_untrusted(severity or "info").lower(),
            "verdict": verdict,
            "reason": clean_reason,
        })

    def apply_event(self, kind: str, payload: dict) -> tuple[str, str] | None:
        """Update sidebar/task state from a pipeline or chat event; returns an
        optional `(channel, clean_text)` log entry for the 70% reasoning pane."""
        entry = None
        if kind == "stage_start":
            st = str(payload.get("stage", ""))
            self.status = f"stage: {st}"
            self._set_task(st, "running")
            entry = ("status", f"── Stage started: {st}")
        elif kind == "stage_done":
            st = str(payload.get("stage", ""))
            self._set_task(st, "done")
            self.active_tool = ""
            entry = ("status", f"✓ Stage complete: {st}")
        elif kind == "service_detected":
            line = sanitize_untrusted(payload.get("line", "")).strip()
            if line and line not in self.services:
                self.services.append(line)
            entry = ("service", f"Detected service: {line}")
        elif kind == "tool_start":
            tool = sanitize_untrusted(payload.get("tool", ""))
            args = payload.get("arguments") or {}
            arg_str = sanitize_untrusted(json.dumps(args, ensure_ascii=True))[:160]
            self.active_tool = f"{tool} {arg_str}".strip()
            self.status = f"running {tool}"
            entry = ("tool", f"• Running {tool} {arg_str}")
        elif kind == "tool_done":
            tool = sanitize_untrusted(payload.get("tool", ""))
            preview = sanitize_untrusted(payload.get("preview", ""))[:240]
            self.active_tool = ""
            # Also auto-extract open port lines from nmap tool output during free chat
            if "nmap" in tool:
                for ln in preview.splitlines():
                    if "/tcp" in ln and "open" in ln and ln.strip() not in self.services:
                        self.services.append(ln.strip())
            first = preview.splitlines()[0] if preview else "(no output)"
            entry = ("tool_out", f"  ↳ {tool}: {first}")
        elif kind == "candidates_extracted":
            cands = payload.get("candidates") or []
            for c in cands:
                self._upsert_vuln(
                    c.get("id", ""), c.get("title", ""),
                    kind=c.get("kind", ""), severity=c.get("severity", ""),
                    verdict="potential",
                )
            entry = ("status", f"Extracted {len(cands)} grounded candidate(s) for verification")
        elif kind == "candidate_testing":
            idx = payload.get("index", 0)
            tot = payload.get("total", 0)
            title = sanitize_untrusted(payload.get("title", ""))
            cid = str(payload.get("id", ""))
            self.active_tool = f"verify [{idx}/{tot}]: {title[:45]}"
            self._set_task("exploit_verify", "running", suffix=f"{idx}/{tot}")
            self._upsert_vuln(cid, title, kind=payload.get("kind", ""), verdict="testing")
            entry = ("status", f"Testing candidate [{idx}/{tot}]: {title}")
        elif kind == "candidate_verified":
            cid = str(payload.get("id", ""))
            title = sanitize_untrusted(payload.get("title", ""))
            verdict = str(payload.get("verdict", "inconclusive"))
            reason = sanitize_untrusted(payload.get("reason", ""))
            self.active_tool = ""
            self._upsert_vuln(cid, title, kind=payload.get("kind", ""), verdict=verdict, reason=reason)
            entry = ("verdict", f"[{verdict.upper()}] {title} — {reason}")
        elif kind == "reasoning":
            txt = sanitize_untrusted(payload.get("text", "")).strip()
            if txt:
                entry = ("reasoning", txt)
        elif kind == "assistant":
            txt = sanitize_untrusted(payload.get("text", "")).strip()
            if txt:
                entry = ("assistant", txt)
        elif kind == "user":
            txt = sanitize_untrusted(payload.get("text", "")).strip()
            if txt:
                entry = ("user", txt)
        elif kind == "error":
            txt = sanitize_untrusted(payload.get("message", "")).strip()
            self.status = "error"
            self.active_tool = ""
            entry = ("error", f"Error: {txt}")
        elif kind == "done":
            self.status = "idle"
            self.active_tool = ""
            entry = ("status", "Run finished.")

        if entry is not None:
            self.log_entries.append(entry)
            if len(self.log_entries) > 2000:
                self.log_entries = self.log_entries[-2000:]
        return entry


def has_textual() -> bool:
    import importlib.util
    return importlib.util.find_spec("textual") is not None


def _build_textual_app(llm, ctx, backend_name: str, model_name: str, use_adapter: bool):
    """Construct the 70/30 split-pane Textual Application (lazy-imports textual)."""
    from rich.text import Text
    from textual import on, work
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical
    from textual.message import Message
    from textual.widgets import Footer, Header, Input, RichLog, Static

    import dispatch as D
    import loop as L
    import pipeline as PL
    from agent import report as R
    from chat import MAX_TOOL_STEPS, robust_parse_tool_call, scope_note, tool_names

    class AgentEvent(Message):
        def __init__(self, kind: str, payload: dict):
            super().__init__()
            self.kind = kind
            self.payload = payload

    class ApprovalPrompt(Message):
        def __init__(self, name: str, args: dict):
            super().__init__()
            self.tool_name = name
            self.tool_args = args

    class PentestTUI(App):
        TITLE = "Security Agent — Split 70/30 Console"
        CSS = """
        Screen {
            layout: vertical;
        }
        #workspace {
            height: 1fr;
            layout: horizontal;
        }
        #left-pane {
            width: 70%;
            height: 1fr;
            border-right: solid $primary;
            layout: vertical;
        }
        #left-pane.full-width {
            width: 100%;
            border-right: none;
        }
        #right-pane {
            width: 30%;
            height: 1fr;
            layout: vertical;
            padding: 0 1;
        }
        #right-pane.hidden {
            display: none;
        }
        #reasoning-log {
            height: 1fr;
            padding: 0 1;
        }
        #approval-bar {
            display: none;
            height: auto;
            background: $warning-darken-3;
            border: heavy $warning;
            padding: 0 1;
        }
        #approval-bar.visible {
            display: block;
        }
        #cmd-input {
            dock: bottom;
            height: 3;
        }
        .side-box {
            height: 1fr;
            border: round $surface-lighten-2;
            padding: 0 1;
            margin-bottom: 1;
            overflow-y: auto;
        }
        #status-strip {
            height: 1;
            background: $panel;
            padding: 0 1;
        }
        """

        BINDINGS = [
            Binding("ctrl+b", "toggle_sidebar", "Toggle 30% Panel"),
            Binding("ctrl+l", "clear_log", "Clear Log"),
            Binding("ctrl+c", "quit", "Quit"),
        ]

        def __init__(self):
            super().__init__()
            self.llm = llm
            self.ctx = ctx
            self.messages: list[dict] = []
            self.state = TuiState(
                target=ctx.target_host,
                mode=ctx.mode,
                model=model_name + (" +adapter" if use_adapter else " (base)"),
                backend=backend_name,
            )
            self._busy = False
            self._approval_event = threading.Event()
            self._approval_result = False
            self._awaiting_approval = False

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            with Horizontal(id="workspace"):
                with Vertical(id="left-pane"):
                    yield RichLog(id="reasoning-log", markup=False, wrap=True, max_lines=2000)
                    yield Static("", id="approval-bar", markup=False)
                    yield Input(
                        placeholder="Ask a question, or /target <host> · /mode safe|active · /scan · /help",
                        id="cmd-input",
                    )
                with Vertical(id="right-pane"):
                    yield Static("", id="services-box", classes="side-box", markup=False)
                    yield Static("", id="vulns-box", classes="side-box", markup=False)
                    yield Static("", id="tasks-box", classes="side-box", markup=False)
            yield Static("", id="status-strip", markup=False)
            yield Footer()

        def on_mount(self) -> None:
            self._refresh_sidebar()
            self._refresh_status()
            self._write_log("status", f"Ready · model={self.state.model} ({self.state.backend})")
            self._write_log("status", "Commands: /target <host> | /mode safe|active | /scan | /tools | /reset | /export | /exit")
            self.query_one("#cmd-input", Input).focus()

        def action_toggle_sidebar(self) -> None:
            rp = self.query_one("#right-pane")
            lp = self.query_one("#left-pane")
            rp.toggle_class("hidden")
            lp.toggle_class("full-width")

        def action_clear_log(self) -> None:
            self.query_one("#reasoning-log", RichLog).clear()

        def _write_log(self, channel: str, text: str) -> None:
            log = self.query_one("#reasoning-log", RichLog)
            clean = sanitize_untrusted(text)
            styles = {
                "user": "bold cyan",
                "assistant": "green",
                "reasoning": "dim italic",
                "tool": "bold yellow",
                "tool_out": "dim",
                "status": "bold blue",
                "service": "cyan",
                "verdict": "bold magenta",
                "error": "bold red",
            }
            prefix = {"user": "you ▸ ", "assistant": "agent ▸ ", "reasoning": "⋯ "}.get(channel, "")
            log.write(Text(prefix + clean, style=styles.get(channel, "")))

        def _refresh_status(self) -> None:
            s = self.state
            tgt = s.target or "(no target)"
            strip = Text(
                f" Target: {tgt}  |  Mode: {s.mode.upper()}  |  Status: {s.status}  |  "
                f"Model: {s.model} ({s.backend}) ",
                style="bold",
            )
            self.query_one("#status-strip", Static).update(strip)

        def _refresh_sidebar(self) -> None:
            # 1. Detected Services
            svc_text = Text("DETECTED SERVICES\n", style="bold cyan")
            if not self.state.services:
                svc_text.append("  (none yet — run /scan or recon)\n", style="dim")
            else:
                for ln in self.state.services[-18:]:
                    svc_text.append(f"• {ln}\n")
            self.query_one("#services-box", Static).update(svc_text)

            # 2. Potential & Verified Vulnerabilities
            v_text = Text("VULNERABILITIES\n", style="bold magenta")
            if not self.state.vulnerabilities:
                v_text.append("  (none detected yet)\n", style="dim")
            else:
                badge_style = {
                    "confirmed_hard": "bold red",
                    "confirmed_observed": "bold red",
                    "potential": "yellow",
                    "testing": "bold yellow",
                    "refuted": "dim green",
                    "inconclusive": "dim",
                    "skipped": "dim",
                }
                for v in self.state.vulnerabilities[-20:]:
                    verd = v["verdict"]
                    v_text.append(f"[{verd.upper()}] ", style=badge_style.get(verd, ""))
                    v_text.append(f"{v['title'][:48]}\n")
            self.query_one("#vulns-box", Static).update(v_text)

            # 3. Active Tool + Task Checklist
            t_text = Text("EXECUTION & TASKS\n", style="bold yellow")
            if self.state.active_tool:
                t_text.append("▶ Active: ", style="bold green")
                t_text.append(f"{self.state.active_tool[:60]}\n\n")
            else:
                t_text.append("▶ Active: (idle)\n\n", style="dim")
            icons = {"done": ("✓", "green"), "running": ("▶", "bold yellow"),
                     "pending": (" ", "dim"), "skipped": ("–", "dim")}
            for task in self.state.tasks:
                ic, st = icons.get(task["status"], ("?", ""))
                det = f" ({task['detail']})" if task.get("detail") else ""
                t_text.append(f"[{ic}] {task['label']}{det}\n", style=st)
            self.query_one("#tasks-box", Static).update(t_text)

        def on_agent_event(self, msg: AgentEvent) -> None:
            entry = self.state.apply_event(msg.kind, msg.payload)
            if entry is not None:
                self._write_log(entry[0], entry[1])
            self._refresh_sidebar()
            self._refresh_status()

        def on_approval_prompt(self, msg: ApprovalPrompt) -> None:
            self._awaiting_approval = True
            label = sanitize_untrusted(msg.tool_name) + " " + sanitize_untrusted(json.dumps(msg.tool_args, ensure_ascii=True))
            bar = self.query_one("#approval-bar", Static)
            txt = Text()
            txt.append("⚠ PRIVILEGED TOOL APPROVAL REQUIRED ", style="bold yellow")
            txt.append(f"[{self.ctx.mode.upper()} · {self.ctx.target_host or 'no-target'}]\n", style="bold")
            txt.append(f"  {label[:240]}\n")
            txt.append("  Press 'y' to ALLOW ONCE, or 'n' / Esc to DENY (Enter does NOT approve).", style="bold")
            bar.update(txt)
            bar.add_class("visible")
            inp = self.query_one("#cmd-input", Input)
            inp.disabled = True
            self.set_focus(None)

        def on_key(self, event) -> None:
            if not self._awaiting_approval:
                return
            key = (event.key or "").lower()
            if key == "y":
                self._resolve_approval(True)
                event.stop()
            elif key in ("n", "escape"):
                self._resolve_approval(False)
                event.stop()

        def _resolve_approval(self, allow: bool) -> None:
            self._awaiting_approval = False
            self._approval_result = allow
            bar = self.query_one("#approval-bar", Static)
            bar.remove_class("visible")
            inp = self.query_one("#cmd-input", Input)
            inp.disabled = False
            inp.focus()
            self._write_log("status", "Operator ALLOWED privileged tool once." if allow else "Operator DENIED privileged tool.")
            self._approval_event.set()

        def on_unmount(self) -> None:
            # Fail-closed unblock if app exits while a worker awaits approval.
            if self._awaiting_approval:
                self._approval_result = False
                self._awaiting_approval = False
                self._approval_event.set()

        def _request_approval_sync(self, name: str, args: dict) -> bool:
            self._approval_result = False
            self._approval_event.clear()
            self.post_message(ApprovalPrompt(name, args))
            self._approval_event.wait()
            return self._approval_result

        @on(Input.Submitted, "#cmd-input")
        def on_input_submitted(self, event: Input.Submitted) -> None:
            line = event.value.strip()
            event.input.value = ""
            if not line or self._awaiting_approval:
                return
            if self._busy:
                self._write_log("error", "Agent is busy — wait for the current task to finish.")
                return

            # Slash commands
            m = re.match(r"^\s*target\s*(?:is\s+|=\s*|\s+)(\S+)\s*$", line, re.IGNORECASE)
            if m and not line.startswith("/"):
                line = "/target " + m.group(1)
            if line.startswith("/"):
                self._handle_slash(line)
                return

            self.post_message(AgentEvent("user", {"text": line}))
            self.messages.append({"role": "user", "content": line})
            self._run_chat_turn()

        def _handle_slash(self, line: str) -> None:
            parts = line.split()
            cmd = parts[0].lower()
            arg = " ".join(parts[1:]).strip()
            if cmd in ("/exit", "/quit", "/q"):
                self.exit()
                return
            if cmd == "/help":
                self._write_log("status", "/target <host> | /mode safe|active | /scan [url] | /tools | /reset | /export | /exit | Ctrl+B sidebar")
                return
            if cmd == "/tools":
                self._write_log("status", "Tools: " + ", ".join(tool_names()))
                return
            if cmd == "/target":
                host = D.canonical_host(arg)
                if host is None:
                    self._write_log("error", f"Invalid single-host target: {arg!r}")
                else:
                    self.ctx.target_host = host
                    self.state.target = host
                    self._write_log("status", f"In-scope target set: {host}")
                    self._refresh_status()
                return
            if cmd == "/mode":
                if arg in ("safe", "active"):
                    self.ctx.mode = arg
                    self.state.mode = arg
                    self._write_log("status", f"Mode set: {arg}")
                    self._refresh_status()
                else:
                    self._write_log("error", "Usage: /mode safe|active")
                return
            if cmd == "/reset":
                self.messages.clear()
                self.state.services.clear()
                self.state.vulnerabilities.clear()
                self.state.reset_pipeline_tasks()
                self._refresh_sidebar()
                self._write_log("status", "Conversation and sidebar reset.")
                return
            if cmd == "/export":
                os.makedirs(os.path.join(REPO_ROOT, "logs"), exist_ok=True)
                out_p = os.path.join(REPO_ROOT, "logs", f"tui_{time.strftime('%Y%m%d-%H%M%S')}.txt")
                with open(out_p, "w", encoding="utf-8") as fh:
                    for ch, txt in self.state.log_entries:
                        fh.write(f"[{ch}] {txt}\n")
                self._write_log("status", f"Exported log -> {out_p}")
                return
            if cmd == "/scan":
                if not self.ctx.target_host:
                    self._write_log("error", "Set a target first with: /target <host>")
                    return
                scan_url = arg or f"http://{self.ctx.target_host}"
                self.state.reset_pipeline_tasks()
                self._refresh_sidebar()
                self._run_verified_pipeline(scan_url)
                return
            self._write_log("error", f"Unknown command: {cmd} (try /help)")

        @work(thread=True)
        def _run_verified_pipeline(self, scan_url: str) -> None:
            self._busy = True
            try:
                def _on_ev(kind, payload):
                    self.post_message(AgentEvent(kind, payload))

                def _guarded_dispatch(name, args, ctx):
                    if name in PRIVILEGED_TOOLS and not self._request_approval_sync(name, args):
                        return f"[operator declined execution of {name}]"
                    return D.dispatch(name, args, ctx)

                rep = PL.run_pipeline(
                    self.ctx.target_host,
                    scan_url,
                    mode=self.ctx.mode,
                    llm=self.llm,
                    dispatch_fn=_guarded_dispatch,
                    persist=True,
                    on_event=_on_ev,
                )
                md = R.render_markdown(rep)
                self.post_message(AgentEvent("assistant", {"text": md}))
            except Exception as e:
                p = _dump_traceback("pipeline")
                suffix = f" (full traceback: {p})" if p else ""
                self.post_message(AgentEvent("error", {"message": f"{e}{suffix}"}))
            finally:
                self._busy = False

        @work(thread=True)
        def _run_chat_turn(self) -> None:
            self._busy = True
            try:
                refusals = 0
                for step in range(1, MAX_TOOL_STEPS + 1):
                    framed = [scope_note(self.ctx)] + self.messages
                    out = L.generate_turn(self.llm, None, L.render_prompt(framed))
                    call = robust_parse_tool_call(out)
                    if call is None:
                        self.messages.append({"role": "assistant", "content": out})
                        self.post_message(AgentEvent("assistant", {"text": out}))
                        break
                    name, args = call
                    thought = L.TOOLCALL_RE.sub("", out).strip()
                    if thought:
                        self.post_message(AgentEvent("reasoning", {"text": thought}))
                    self.messages.append({"role": "assistant", "content": out})
                    tlabel = f"run_tool:{args.get('tool')}" if name == "run_tool" else name
                    self.post_message(AgentEvent("tool_start", {"tool": tlabel, "arguments": args}))
                    if name in PRIVILEGED_TOOLS and not self._request_approval_sync(name, args):
                        result = f"[operator declined execution of {name}]"
                    else:
                        result = D.dispatch(name, args, self.ctx)
                    self.messages.append({"role": "tool", "content": result})
                    self.post_message(AgentEvent("tool_done", {"tool": tlabel, "preview": result[:400]}))
                    if result.startswith("[refused:"):
                        refusals += 1
                        if refusals >= 3:
                            break
                    else:
                        refusals = 0
                else:
                    self.messages.append({"role": "user", "content": "Tool budget reached. Answer now with what you have."})
                    out = L.generate_turn(self.llm, None, L.render_prompt([scope_note(self.ctx)] + self.messages))
                    if robust_parse_tool_call(out):
                        out = out.split("<tool_call>", 1)[0].strip() or "[no answer produced within tool budget]"
                    self.messages.append({"role": "assistant", "content": out})
                    self.post_message(AgentEvent("assistant", {"text": out}))
            except Exception as e:
                p = _dump_traceback("chat")
                suffix = f" (full traceback: {p})" if p else ""
                self.post_message(AgentEvent("error", {"message": f"{e}{suffix}"}))
            finally:
                self.post_message(AgentEvent("done", {}))
                self._busy = False

    return PentestTUI()


def run_tui(llm, ctx, backend_name: str, model_name: str, use_adapter: bool) -> None:
    app = _build_textual_app(llm, ctx, backend_name, model_name, use_adapter)
    app.run()
