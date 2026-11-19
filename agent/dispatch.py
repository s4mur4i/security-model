#!/usr/bin/env python3
"""Agent tool-dispatch layer (Phase 5) — model-agnostic.

The LLM only emits text; this module is what turns a parsed tool call
  {"name": "port_scan", "arguments": {"host": "10.10.14.7"}}
into a real action and returns a string to feed back as <tool_response>.

Design contracts (the important bits):
  * Every handler has the signature  handler(args: dict, ctx: AgentContext) -> str
    and ALWAYS returns a string, NEVER raises. Tool failures become ordinary
    tool-responses so the model can read the error and adapt, exactly as a human
    operator would read a failed command.
  * Expensive resources (the embedding model, the Chroma client) are created once
    in AgentContext and reused across calls — not reloaded per tool call.
  * Scope + safety are enforced HERE, not in the prompt. A prompt can be argued
    with; a dispatcher cannot. recon/scan/enum/lookup/report are read-ish and
    always allowed in scope; run_exploit/run_command are gated behind
    ctx.mode == "active" AND an in-scope target.

Run one tool by hand (no model needed) to test:
  python -I agent/dispatch.py cve_lookup '{"query":"log4shell jndi"}'
  python -I agent/dispatch.py port_scan '{"host":"127.0.0.1","ports":"80"}' --target 127.0.0.1
"""
import json
import os
import shutil
import subprocess
import sys
import urllib.parse
from dataclasses import dataclass, field

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHROMA_DIR = os.path.join(REPO_ROOT, "data/processed/rag/chroma")


# --------------------------------------------------------------------------
# Shared, expensive resources: the RAG retriever (embedder + Chroma) loaded once.
# --------------------------------------------------------------------------
def _pick_device():
    try:
        import torch
        if torch.backends.mps.is_available():
            return "mps"
        if torch.cuda.is_available():
            return "cuda"
    except Exception:
        pass
    return "cpu"


class Retriever:
    """Lazy, single-load wrapper over the Phase 4 Chroma store."""

    def __init__(self, chroma_dir=CHROMA_DIR, model_name="all-MiniLM-L6-v2"):
        self.chroma_dir = chroma_dir
        self.model_name = model_name
        self._model = None
        self._client = None
        self._cols = {}

    def _ensure(self):
        if self._model is None:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.model_name, device=_pick_device())
        if self._client is None:
            import chromadb
            self._client = chromadb.PersistentClient(path=self.chroma_dir)

    def _col(self, name):
        if name not in self._cols:
            self._cols[name] = self._client.get_collection(name)
        return self._cols[name]

    def search(self, collection, query, k=5, where=None):
        self._ensure()
        emb = self._model.encode([query], normalize_embeddings=True,
                                 convert_to_numpy=True)[0].tolist()
        return self._col(collection).query(
            query_embeddings=[emb], n_results=k, where=where,
            include=["documents", "metadatas", "distances"])


# --------------------------------------------------------------------------
# Context passed to every handler: target scope, safety mode, shared resources.
# --------------------------------------------------------------------------
@dataclass
class AgentContext:
    target_host: str = ""                 # the single in-scope host (IP/hostname)
    mode: str = "safe"                    # "safe" (no exploitation) | "active"
    chroma_dir: str = CHROMA_DIR
    report_path: str = ""                 # findings jsonl sink (write_report)
    retriever: Retriever = None
    sessions: dict = field(default_factory=dict)   # post-exploit shells by id
    timeout: int = 120

    def __post_init__(self):
        if self.retriever is None:
            self.retriever = Retriever(self.chroma_dir)

    def in_scope(self, target: str) -> bool:
        """True if a URL/host argument refers to the authorized host."""
        if not self.target_host:
            return False
        host = target
        if "://" in target:
            host = urllib.parse.urlparse(target).hostname or ""
        else:
            host = target.split(":", 1)[0].split("/", 1)[0]
        return host == self.target_host


# --------------------------------------------------------------------------
# Small helpers.
# --------------------------------------------------------------------------
def _sh(cmd, timeout=120):
    """Run a command; return trimmed combined output. Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout + p.stderr).strip()
        return out or f"[exit {p.returncode}, no output]"
    except subprocess.TimeoutExpired:
        return f"[timeout after {timeout}s]"
    except FileNotFoundError:
        return f"[tool not installed: {cmd[0]}]"


def _recon_httpx_path():
    """Prefer the ProjectDiscovery recon httpx, not pip's httpx CLI in the venv."""
    for p in (shutil.which("httpx"),):
        if p and ".venv" not in p:
            return p
    return shutil.which("curl")  # fall back to curl for fingerprinting


# --------------------------------------------------------------------------
# Handlers — one per tool in trajectory_schema.AGENT_TOOLS.
# Each: handler(args, ctx) -> str.
# --------------------------------------------------------------------------
def h_cve_lookup(args, ctx):
    q = (args.get("query") or "").strip()
    if not q:
        return "[cve_lookup: 'query' required]"
    where = {"kev": True} if args.get("kev_only") else None
    try:
        res = ctx.retriever.search("cve", q, k=5, where=where)
    except Exception as e:
        return f"[cve_lookup failed: {e}]"
    return _fmt_hits(res, kind="cve")


def h_knowledge_lookup(args, ctx):
    q = (args.get("query") or "").strip()
    if not q:
        return "[knowledge_lookup: 'query' required]"
    try:
        res = ctx.retriever.search("knowledge", q, k=5)
    except Exception as e:
        return f"[knowledge_lookup failed: {e}]"
    return _fmt_hits(res, kind="knowledge")


def _fmt_hits(res, kind):
    ids = res.get("ids", [[]])[0]
    if not ids:
        return "[no results]"
    docs = res["documents"][0]
    metas = res["metadatas"][0]
    lines = []
    for i, cid in enumerate(ids):
        m = metas[i] or {}
        head = cid
        if kind == "cve":
            tags = [t for t, on in (("KEV", m.get("kev")),
                                    ("exploit", m.get("has_exploit")),
                                    ("nuclei", m.get("has_detection"))) if on]
            head = f"{cid} (cvss={m.get('cvss')} {m.get('severity')}" \
                   f"{', ' + ','.join(tags) if tags else ''})"
        snippet = " ".join(docs[i].split())[:260]
        lines.append(f"{i+1}. {head}\n   {snippet}")
    return "\n".join(lines)


def h_recon_http(args, ctx):
    url = (args.get("url") or "").strip()
    if not ctx.in_scope(url):
        return f"[refused: {url} is outside the authorized scope ({ctx.target_host})]"
    tool = _recon_httpx_path()
    if tool and tool.endswith("curl"):
        return _sh([tool, "-sI", "-m", "15", url], timeout=20)
    if tool:
        return _sh([tool, "-u", url, "-title", "-tech-detect", "-status-code",
                    "-silent"], timeout=30)
    return "[no httpx/curl available for recon]"


def h_port_scan(args, ctx):
    host = (args.get("host") or "").strip()
    if not ctx.in_scope(host):
        return f"[refused: {host} is outside the authorized scope ({ctx.target_host})]"
    ports = args.get("ports") or "top"
    cmd = ["nmap", "-sV", "-Pn"]
    cmd += ["-F"] if ports == "top" else ["-p", str(ports)]
    cmd += [host]
    return _sh(cmd, timeout=ctx.timeout)


def h_web_enum(args, ctx):
    url = (args.get("url") or "").strip()
    if not ctx.in_scope(url):
        return f"[refused: {url} is outside the authorized scope ({ctx.target_host})]"
    cmd = ["nuclei", "-u", url, "-silent"]
    if args.get("nuclei_id"):
        cmd += ["-id", str(args["nuclei_id"])]
    return _sh(cmd, timeout=ctx.timeout)


def h_run_exploit(args, ctx):
    target = (args.get("target") or "").strip()
    if ctx.mode != "active":
        return "[refused: exploitation disabled — ctx.mode is 'safe'. " \
               "Enumerate and analyze first; enable active mode to exploit.]"
    if not ctx.in_scope(target):
        return f"[refused: {target} is outside the authorized scope ({ctx.target_host})]"
    method = (args.get("method") or "").lower()
    payload = args.get("payload") or ""
    if method == "http":
        first = payload.strip().splitlines()[0].strip()
        if first.startswith("curl "):
            return _sh(["bash", "-lc", first], timeout=ctx.timeout)
        if first.startswith(("http://", "https://")):
            return _sh(["curl", "-s", "-m", str(ctx.timeout), first], timeout=ctx.timeout + 5)
        return f"[run_exploit: cannot auto-run this http payload; operator must execute:\n{payload[:500]}]"
    # metasploit / sqlmap / command: stubbed to a plan, executed via MCP later.
    return f"[run_exploit: method '{method}' routes to the Dockerized tool runner " \
           f"(not wired yet). Planned payload:\n{payload[:500]}]"


def h_run_command(args, ctx):
    if ctx.mode != "active":
        return "[refused: post-exploitation disabled — ctx.mode is 'safe']"
    sid = args.get("session") or ""
    if sid not in ctx.sessions:
        return f"[run_command: no active session '{sid}'. Gain one via run_exploit first.]"
    # Real session plumbing lands with the MCP tool runner; refuse arbitrary exec for now.
    return f"[run_command: session '{sid}' exec not wired yet; command recorded: {args.get('command','')[:200]}]"


def h_write_report(args, ctx):
    finding = {
        "title": args.get("title", ""),
        "severity": args.get("severity", ""),
        "evidence": args.get("evidence", ""),
        "remediation": args.get("remediation", ""),
    }
    if not finding["title"]:
        return "[write_report: 'title' required]"
    if ctx.report_path:
        try:
            os.makedirs(os.path.dirname(ctx.report_path), exist_ok=True)
            with open(ctx.report_path, "a") as f:
                f.write(json.dumps(finding, ensure_ascii=False) + "\n")
        except Exception as e:
            return f"[write_report: could not persist ({e})]"
    return f"Finding recorded: {finding['title']} [{finding['severity']}]"


# --------------------------------------------------------------------------
# Registry + dispatch. Required-arg checks come from the schema in
# trajectory_schema.AGENT_TOOLS so the two never drift.
# --------------------------------------------------------------------------
HANDLERS = {
    "cve_lookup": h_cve_lookup,
    "knowledge_lookup": h_knowledge_lookup,
    "recon_http": h_recon_http,
    "port_scan": h_port_scan,
    "web_enum": h_web_enum,
    "run_exploit": h_run_exploit,
    "run_command": h_run_command,
    "write_report": h_write_report,
}


def _required(name):
    sys.path.insert(0, os.path.join(REPO_ROOT, "training/scripts"))
    from trajectory_schema import AGENT_TOOLS
    for t in AGENT_TOOLS:
        if t["function"]["name"] == name:
            return t["function"]["parameters"].get("required", [])
    return []


def dispatch(name, arguments, ctx):
    """Route one tool call to its handler. Returns the tool-response string."""
    if name not in HANDLERS:
        return f"[unknown tool: {name}]"
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except Exception:
            return f"[bad arguments JSON for {name}]"
    missing = [k for k in _required(name) if k not in (arguments or {})]
    if missing:
        return f"[{name}: missing required args {missing}]"
    try:
        return HANDLERS[name](arguments or {}, ctx)
    except Exception as e:                       # defense-in-depth; handlers shouldn't raise
        return f"[{name} crashed: {e}]"


def _main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    name, raw = sys.argv[1], sys.argv[2]
    target = sys.argv[sys.argv.index("--target") + 1] if "--target" in sys.argv else ""
    mode = "active" if "--active" in sys.argv else "safe"
    ctx = AgentContext(target_host=target, mode=mode)
    print(dispatch(name, raw, ctx))


if __name__ == "__main__":
    _main()
