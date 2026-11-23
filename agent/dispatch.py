#!/usr/bin/env python3
"""Agent tool-dispatch layer (Phase 5) — model-agnostic.

The LLM only emits text; this module is what turns a parsed tool call
  {"name": "run_tool", "arguments": {"tool": "nmap", "target": "10.10.14.7"}}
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
  python -I agent/dispatch.py run_tool '{"tool":"httpx","target":"http://127.0.0.1"}' --target 127.0.0.1
"""
import http.client
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHROMA_DIR = os.path.join(REPO_ROOT, "data/processed/rag/chroma")
FTS_DB = os.path.join(REPO_ROOT, "data/processed/rag/fts.sqlite")
# `python -I` strips the script's own dir from sys.path; re-add it so the lazy
# `import runner` works whether dispatch is run standalone or imported by loop.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from platform_env import detect_torch_device, which_outside_venv  # noqa: E402

# --------------------------------------------------------------------------
# Strict target canonicalization. The SAME function feeds the scope gate and
# the tool argv, so a value that passes the gate is byte-for-byte what the tool
# receives — no validator/consumer differential. Rejects CIDR, ranges, lists,
# ports-as-host, paths, credentials, whitespace: anything that would let one
# "in-scope" string expand to several hosts (e.g. 10.0.0.1/24, 10.0.0.1-50,
# "a,b", a@b). Our authorized scope is exactly one host.
# --------------------------------------------------------------------------
_HOSTLABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_OCTET_RANGE = re.compile(r"^\d+-\d+$")
_URL_TOKEN = re.compile(r"https?://[^\s'\"<>]+")


def canonical_host(value):
    """Return the canonical single-host string, or None if `value` is not a
    strict single IP/hostname literal."""
    v = (value or "").strip().rstrip(".")
    if not v or any(c in v for c in " \t\r\n,/\\%?#@"):
        return None
    # one optional :port — strip it (rejects IPv6-with-colons too, which we
    # don't target; add explicit IPv6 handling later if needed)
    if v.count(":") == 1:
        v = v.split(":", 1)[0]
    elif ":" in v:
        return None
    try:
        return str(ipaddress.ip_address(v))        # canonical IP form
    except ValueError:
        pass
    labels = v.split(".")
    if not all(_HOSTLABEL.match(lb) for lb in labels):
        return None
    if any(_OCTET_RANGE.match(lb) for lb in labels):  # nmap octet range 1-50
        return None
    return v.lower()


# --------------------------------------------------------------------------
# Shared, expensive resources: the RAG retriever (embedder + Chroma + FTS5)
# loaded once. Supports:
#   1. Exact CVE-ID fast path (col.get / FTS lookup) when CVE-YYYY-NNNN appears
#   2. True Hybrid RRF (SQLite FTS5 BM25 + Chroma dense cosine) when fts.sqlite
#      is present — recovers exact product/version terms outside dense top-40
#   3. Fallback BM25-lite lexical rerank over top-40 dense candidates if no FTS
# --------------------------------------------------------------------------
_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,}")
_WORD_RE = re.compile(r"[a-z0-9][a-z0-9.]{1,}")


def _pick_device():
    return detect_torch_device()


def _rerank(query, res, k, w_sem=0.6, w_lex=0.4):
    """Blend cosine similarity with BM25-lite lexical overlap over the candidate
    set, then take top-k. Lexical score uses candidate-set IDF so distinctive
    terms (a product name, a version) outweigh common words."""
    import math
    ids, docs = res["ids"][0], res["documents"][0]
    metas, dists = res["metadatas"][0], res["distances"][0]
    qterms = set(_WORD_RE.findall(query.lower()))
    toks = [set(_WORD_RE.findall(d.lower())) for d in docs]
    n = len(docs)
    df = {}
    for ts in toks:
        for t in ts & qterms:
            df[t] = df.get(t, 0) + 1
    scored = []
    denom = len(qterms) or 1
    for i in range(n):
        lex = sum(math.log((n + 1) / (df.get(t, 0) + 0.5)) for t in (toks[i] & qterms))
        sem = 1.0 - dists[i]
        scored.append((w_sem * sem + w_lex * (lex / denom), i))
    scored.sort(reverse=True)
    order = [i for _, i in scored[:k]]
    return {"ids": [[ids[i] for i in order]],
            "documents": [[docs[i] for i in order]],
            "metadatas": [[metas[i] for i in order]],
            "distances": [[dists[i] for i in order]]}


def _rrf_fuse(dense_res, fts_rows, k, rrf_k=60):
    """Reciprocal Rank Fusion over Chroma dense hits + SQLite FTS5 BM25 hits."""
    scores = {}
    payload = {}

    if dense_res and dense_res.get("ids") and dense_res["ids"][0]:
        d_ids = dense_res["ids"][0]
        d_docs = dense_res["documents"][0]
        d_metas = dense_res["metadatas"][0]
        d_dists = dense_res["distances"][0]
        for rank, cid in enumerate(d_ids, 1):
            scores[cid] = scores.get(cid, 0.0) + 1.0 / (rrf_k + rank)
            payload[cid] = (d_docs[rank - 1], d_metas[rank - 1] or {}, d_dists[rank - 1])

    for rank, (cid, doc, meta) in enumerate(fts_rows, 1):
        scores[cid] = scores.get(cid, 0.0) + 1.0 / (rrf_k + rank)
        if cid not in payload:
            payload[cid] = (doc, meta or {}, 1.0)

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:k]
    return {
        "ids": [[cid for cid, _ in ranked]],
        "documents": [[payload[cid][0] for cid, _ in ranked]],
        "metadatas": [[payload[cid][1] for cid, _ in ranked]],
        "distances": [[payload[cid][2] for cid, _ in ranked]],
    }


def _fts_query_str(query: str) -> str:
    """Turn free text into a safe FTS5 OR query (quoting tokens with dots/hyphens)."""
    toks = []
    seen = set()
    for t in _FTS_TOKEN_RE.findall(query or ""):
        tl = t.lower()
        if tl in seen or tl in ("and", "or", "not", "near"):
            continue
        seen.add(tl)
        toks.append('"' + t.replace('"', "") + '"')
        if len(toks) >= 16:
            break
    return " OR ".join(toks)


class Retriever:
    """Lazy, single-load wrapper over the Phase 4 Chroma + optional FTS5 store."""

    def __init__(self, chroma_dir=CHROMA_DIR, model_name="all-MiniLM-L6-v2", fts_db=None):
        self.chroma_dir = chroma_dir
        self.model_name = model_name
        if fts_db is not None:
            self.fts_db = fts_db
        else:
            self.fts_db = os.path.join(os.path.dirname(os.path.abspath(chroma_dir)), "fts.sqlite")
        self._model = None
        self._client = None
        self._cols = {}
        self._fts = None

    def _ensure_chroma(self):
        if self._model is None:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.model_name, device=_pick_device())
        if self._client is None:
            import chromadb
            self._client = chromadb.PersistentClient(path=self.chroma_dir)

    def _ensure(self):
        self._ensure_chroma()

    def _col(self, name):
        if name not in self._cols:
            self._cols[name] = self._client.get_collection(name)
        return self._cols[name]

    def _ensure_fts(self):
        if self._fts is not None:
            return self._fts
        if self.fts_db and os.path.exists(self.fts_db):
            conn = sqlite3.connect(self.fts_db, check_same_thread=False)
            self._fts = conn
            return conn
        return None

    def _fts_search(self, collection, query, limit=40, where=None):
        conn = self._ensure_fts()
        if conn is None or collection not in ("cve", "knowledge"):
            return []
        qstr = _fts_query_str(query)
        if not qstr:
            return []
        tbl = f"{collection}_fts"
        meta_tbl = f"{collection}_meta"
        try:
            sql = (f"SELECT f.id, f.text, m.meta_json FROM {tbl} f "
                   f"LEFT JOIN {meta_tbl} m ON f.id = m.id "
                   f"WHERE {tbl} MATCH ? ")
            params = [qstr]
            if where and where.get("kev") is True:
                sql += "AND m.kev = 1 "
            sql += "ORDER BY bm25(" + tbl + ") LIMIT ?"
            params.append(limit)
            rows = []
            for cid, doc, mjson in conn.execute(sql, params):
                meta = json.loads(mjson) if mjson else {}
                rows.append((cid, doc, meta))
            return rows
        except Exception:
            return []

    def exact_lookup(self, collection, ids):
        """Fetch exact document ids from FTS meta table or Chroma without vector search."""
        ids = [i.upper() for i in ids if i]
        if not ids:
            return []
        found = {}
        conn = self._ensure_fts()
        if conn is not None and collection in ("cve", "knowledge"):
            try:
                placeholders = ",".join("?" for _ in ids)
                sql = (f"SELECT m.id, f.text, m.meta_json FROM {collection}_meta m "
                       f"JOIN {collection}_fts f ON m.id = f.id "
                       f"WHERE m.id IN ({placeholders})")
                for cid, doc, mjson in conn.execute(sql, ids):
                    found[cid] = (cid, doc, json.loads(mjson) if mjson else {})
            except Exception:
                pass
        missing = [i for i in ids if i not in found]
        if missing and os.path.isdir(self.chroma_dir):
            try:
                if self._client is None:
                    import chromadb
                    self._client = chromadb.PersistentClient(path=self.chroma_dir)
                got = self._col(collection).get(ids=missing, include=["documents", "metadatas"])
                for cid, doc, meta in zip(got.get("ids") or [], got.get("documents") or [], got.get("metadatas") or []):
                    found[cid] = (cid, doc, meta or {})
            except Exception:
                pass
        return [found[i] for i in ids if i in found]

    def search(self, collection, query, k=5, where=None, rerank=False):
        """Semantic / hybrid top-k.
        * If `collection == 'cve'` and the query names explicit CVE IDs, exact
          records are fetched directly and pinned to the top.
        * With `rerank=True` and an FTS5 index present, fuses Chroma dense hits
          and SQLite FTS5 BM25 hits via Reciprocal Rank Fusion (RRF).
        * Otherwise falls back to dense-only or BM25-lite rerank over top-40.
        """
        exact_rows = []
        if collection == "cve":
            explicit_ids = list(dict.fromkeys(m.upper() for m in _CVE_ID_RE.findall(query or "")))
            if explicit_ids:
                exact_rows = self.exact_lookup("cve", explicit_ids)
                if where and where.get("kev") is True:
                    exact_rows = [r for r in exact_rows if (r[2] or {}).get("kev")]

        fts_rows = self._fts_search(collection, query, limit=max(k * 4, 40), where=where) if rerank else []

        dense_res = None
        if os.path.isdir(self.chroma_dir):
            self._ensure_chroma()
            emb = self._model.encode([query], normalize_embeddings=True,
                                     convert_to_numpy=True)[0].tolist()
            nfetch = max(k, 40) if rerank else k
            dense_res = self._col(collection).query(
                query_embeddings=[emb], n_results=nfetch, where=where,
                include=["documents", "metadatas", "distances"])

        if rerank and fts_rows:
            merged = _rrf_fuse(dense_res, fts_rows, k=k)
        elif dense_res is not None:
            merged = _rerank(query, dense_res, k) if (rerank and dense_res["ids"][0]) else dense_res
        elif exact_rows:
            merged = {"ids": [[]], "documents": [[]], "metadatas": [[]], "distances": [[]]}
        else:
            return {"ids": [[]], "documents": [[]], "metadatas": [[]], "distances": [[]]}

        if exact_rows:
            out_ids, out_docs, out_metas, out_dists = [], [], [], []
            seen = set()
            for cid, doc, meta in exact_rows:
                seen.add(cid)
                out_ids.append(cid); out_docs.append(doc); out_metas.append(meta); out_dists.append(0.0)
            for cid, doc, meta, dist in zip(merged["ids"][0], merged["documents"][0],
                                            merged["metadatas"][0], merged["distances"][0]):
                if cid in seen:
                    continue
                seen.add(cid)
                out_ids.append(cid); out_docs.append(doc); out_metas.append(meta); out_dists.append(dist)
            return {
                "ids": [out_ids[:k]],
                "documents": [out_docs[:k]],
                "metadatas": [out_metas[:k]],
                "distances": [out_dists[:k]],
            }
        return merged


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

    def register_session(self, sid: str, container_ref: str):
        """Record an active post-exploitation container session."""
        if sid and container_ref:
            self.sessions[str(sid)] = str(container_ref)

    def scope_host(self, value: str):
        """Return the canonical host if `value` is the single authorized host,
        else None. Callers MUST pass the returned value to the tool (not the raw
        input) so the gate and the sink can never diverge."""
        want = canonical_host(self.target_host)
        got = canonical_host(value)
        if want is None or got is None or got != want:
            return None
        return got

    def scope_url(self, value: str):
        """Return a rebuilt, in-scope http(s) URL (canonical host, creds dropped)
        or None. Validates the URL's OWN host — not a separate 'target' arg — so
        a payload can't point somewhere off-scope (SSRF)."""
        try:
            u = urllib.parse.urlparse(value.strip())
        except Exception:
            return None
        if u.scheme not in ("http", "https") or not u.hostname:
            return None
        host = self.scope_host(u.hostname)
        if host is None:
            return None
        try:
            port = u.port
        except ValueError:
            return None
        netloc = host + (f":{port}" if port else "")
        return urllib.parse.urlunparse((u.scheme, netloc, u.path, u.params, u.query, u.fragment))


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
    p = which_outside_venv("httpx")
    if p:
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
        res = ctx.retriever.search("cve", q, k=5, where=where, rerank=True)
    except Exception as e:
        return f"[cve_lookup failed: {e}]"
    return _fmt_hits(res, kind="cve")


def h_knowledge_lookup(args, ctx):
    q = (args.get("query") or "").strip()
    if not q:
        return "[knowledge_lookup: 'query' required]"
    try:
        res = ctx.retriever.search("knowledge", q, k=5, rerank=True)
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


# Host-run tools (execute on the Mac host, not a container). Each: input kind,
# scoped flag, and an argv builder taking the validated target. Fixed configs —
# the model supplies only the target, so there are no model-controlled flags.
def _httpx_argv(url):
    tool = _recon_httpx_path()
    if tool and tool.endswith("curl"):
        return [tool, "-sI", "-m", "15", url]
    if tool:
        return [tool, "-u", url, "-title", "-tech-detect", "-status-code", "-silent"]
    return None


HOST_TOOLS = {
    "httpx":  {"input": "url",  "scoped": True, "argv": _httpx_argv, "timeout": 30},
    "nmap":   {"input": "host", "scoped": True, "argv": lambda t: ["nmap", "-sV", "-Pn", "-F", t], "timeout": 300},
    "nuclei": {"input": "url",  "scoped": True, "argv": lambda t: ["nuclei", "-u", t, "-silent"], "timeout": 300},
}


_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _exec_http_spec(spec: dict, ctx: AgentContext) -> str:
    """Execute a structured HTTP request (GET/POST/headers/body) strictly inside
    scope with redirects disabled (prevents off-scope redirect SSRF) and no shell."""
    method = str(spec.get("method") or "GET").upper().strip()
    if method not in _HTTP_METHODS:
        return f"[refused: unsupported HTTP method '{method}']"
    raw_url = str(spec.get("url") or "").strip()
    url = ctx.scope_url(raw_url)
    if url is None:
        return f"[refused: exploit URL is outside the authorized scope ({ctx.target_host}) or malformed]"
    headers = {}
    raw_hdrs = spec.get("headers") or {}
    if isinstance(raw_hdrs, dict):
        for k, v in list(raw_hdrs.items())[:25]:
            ks = str(k).replace("\r", "").replace("\n", "").strip()
            vs = str(v).replace("\r", "").replace("\n", "").strip()
            if ks and ks.lower() != "host":
                headers[ks[:120]] = vs[:1000]
    body = spec.get("body")
    data = None
    if body is not None:
        data = body.encode("utf-8", errors="ignore") if isinstance(body, str) else json.dumps(body).encode("utf-8")
        if len(data) > 65536:
            return "[refused: HTTP exploit body exceeds 64KB limit]"
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=min(ctx.timeout, 60)) as resp:
            status = resp.status
            resp_hdrs = "\n".join(f"{k}: {v}" for k, v in list(resp.headers.items())[:20])
            text = resp.read(8192).decode("utf-8", errors="replace")
            return f"HTTP {status}\n{resp_hdrs}\n\n{text}".strip()
    except urllib.error.HTTPError as e:
        text = ""
        try:
            text = e.read(8192).decode("utf-8", errors="replace")
        except Exception:
            pass
        return f"HTTP {e.code} {e.reason}\n\n{text}".strip()
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as e:
        return f"[http error: {e}]"


def h_run_exploit(args, ctx):
    if ctx.mode != "active":
        return "[refused: exploitation disabled — ctx.mode is 'safe'. " \
               "Enumerate and analyze first; enable active mode to exploit.]"
    # The `target` arg is the schema-required anchor; require it in scope too.
    target = args.get("target") or ""
    if ctx.scope_url(target) is None and ctx.scope_host(target) is None:
        return f"[refused: target '{target}' is outside the authorized scope ({ctx.target_host})]"
    method = (args.get("method") or "").lower()
    payload = args.get("payload") or ""
    if method == "http":
        # Support either:
        #   1) A structured JSON HTTP spec: {"method":"POST","url":"...","headers":{...},"body":"..."}
        #   2) A single well-formed, in-scope GET URL (classic curl path, with --max-redirs 0)
        if isinstance(payload, dict):
            return _exec_http_spec(payload, ctx)
        stripped = payload.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                spec = json.loads(stripped)
                if isinstance(spec, dict) and "url" in spec:
                    return _exec_http_spec(spec, ctx)
            except Exception:
                pass
        tokens = _URL_TOKEN.findall(payload)
        if len(tokens) != 1:
            return ("[run_exploit: provide either one http(s) GET URL or a JSON spec "
                    '{"method":"POST","url":"http://...","headers":{},"body":"..."}. '
                    f"Recorded:\n{payload[:500]}]")
        url = ctx.scope_url(tokens[0].rstrip(".,);'\""))
        if url is None:
            return f"[refused: exploit URL is outside the authorized scope ({ctx.target_host}) or malformed]"
        return _sh(["curl", "-s", "--max-redirs", "0", "-m", str(ctx.timeout), url], timeout=ctx.timeout + 5)

    if method == "sqlmap":
        import runner
        # Only the target URL is taken from the model, and only when it resolves
        # to the scoped host. sqlmap then runs a FIXED safe profile — no
        # model-supplied flags reach it (no target-selector or exec flags).
        toks = _URL_TOKEN.findall(payload)
        url = ctx.scope_url(toks[0].rstrip(".,);'\"")) if toks else ctx.scope_url(target)
        if url is None:
            return f"[refused: sqlmap target URL is outside scope ({ctx.target_host}) or missing]"
        return runner.sqlmap(url, timeout=max(ctx.timeout, 600))

    if method == "metasploit":
        import runner
        m = re.search(r"\buse\s+(\S+)", payload)
        module = (m.group(1) if m else payload.split()[0] if payload.split() else "")
        try:
            rport = urllib.parse.urlparse(target).port
        except ValueError:
            rport = None
        # Only allowlisted, non-target-bearing option keys are forwarded; RHOSTS
        # is forced to the scoped host. runner re-checks the allowlist + values.
        opts = {}
        for k, v in re.findall(r"\bset\s+(\w+)\s+(\S+)", payload):
            if k.upper() in {o.upper() for o in runner.MSF_OPT_ALLOW}:
                opts[k] = v
        return runner.metasploit(module, ctx.target_host, rport, opts, timeout=max(ctx.timeout, 600))

    return f"[run_exploit: unknown method '{method}' (use http|sqlmap|metasploit). " \
           f"Recorded payload:\n{payload[:500]}]"


def h_run_command(args, ctx):
    if ctx.mode != "active":
        return "[refused: post-exploitation disabled — ctx.mode is 'safe']"
    sid = args.get("session") or ""
    if sid not in ctx.sessions:
        return f"[run_command: no active session '{sid}'. Gain one via run_exploit first.]"
    cmd = args.get("command") or ""
    if not cmd.strip():
        return "[run_command: 'command' required]"
    # ctx.sessions[sid] is the container id/name of the compromised host. Running
    # a shell there is the intended post-exploit action (operator already owns
    # the box); it is still gated by active mode + a known session.
    import runner
    return runner.exec_in_session(ctx.sessions[sid], ["sh", "-c", cmd])


def _cap(s, n):
    """Length-cap a model-supplied field; drop control chars that would corrupt
    the jsonl line or downstream parsing."""
    s = ("".join(ch for ch in str(s) if ch == " " or ch >= " "))
    return s[:n] + (" …[truncated]" if len(s) > n else "")


_EXT_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_EXT_USER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_EXT_IMAGEREF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:@-]{0,200}$")


def _allowlist(env):
    """Operator allowlist from an env var (comma-separated), or None if unset."""
    raw = os.environ.get(env, "").strip()
    return {x.strip().lower() for x in raw.split(",") if x.strip()} or None


def _host_allowed(host, allow):
    """host is allowed if it equals or is a subdomain of an allowlisted entry."""
    host = (host or "").lower()
    return any(host == a or host.endswith("." + a) for a in allow)


def _validate_ext(kind, value):
    """Validate an external (non-scoped) tool target by kind. Returns the clean
    value or None. Shape is pinned per kind (no arg smuggling; argv anyway), and
    when the operator sets an allowlist env the destination must be on it —
    otherwise external recon is unconstrained beyond these syntactic checks.
    (External tools also run on an isolated network; see runner.EXT_NETWORK.)"""
    v = (value or "").strip()
    if kind == "domain":
        if not _EXT_DOMAIN_RE.match(v):
            return None
        allow = _allowlist("AGENT_OSINT_DOMAINS")
        return v.lower() if (allow is None or _host_allowed(v, allow)) else None
    if kind == "username":
        return v if _EXT_USER_RE.match(v) else None
    if kind == "imageref":
        if not _EXT_IMAGEREF_RE.match(v):
            return None
        allow = _allowlist("AGENT_IMAGE_REGISTRIES")
        if allow is None:
            return v
        # a registry host exists only when there's a '/'; the head counts as the
        # registry only if it looks like one ('.' or ':port'). Bare 'alpine:tag'
        # (no '/') is Docker Hub ⇒ docker.io.
        if "/" not in v:
            reg = "docker.io"
        else:
            head = v.split("/", 1)[0]
            # Docker reference grammar: first component is a registry iff it has
            # '.' or ':' or equals 'localhost'; else it's a Docker Hub namespace.
            reg = head if ("." in head or ":" in head or head == "localhost") else "docker.io"
        return v if _host_allowed(reg.split(":", 1)[0], allow) else None
    if kind == "giturl":
        try:
            u = urllib.parse.urlparse(v)
        except Exception:
            return None
        if u.scheme not in ("http", "https") or not u.hostname or " " in v:
            return None
        allow = _allowlist("AGENT_GIT_HOSTS")
        return v if (allow is None or _host_allowed(u.hostname, allow)) else None
    return None


def h_run_tool(args, ctx):
    """The single recon/scan/enum surface. Host tools (httpx/nmap/nuclei) run on
    the Mac host; the rest run in containers (runner.TOOL_SPECS). Scoped tools
    hit the in-scope host and run in any mode; external tools reach beyond it and
    require active mode. Every tool runs a FIXED config — the model supplies only
    the validated target, so there are no model-controlled flags."""
    import runner
    name = (args.get("tool") or "").strip()
    host_spec = HOST_TOOLS.get(name)
    spec = host_spec or runner.TOOL_SPECS.get(name)
    if not spec:
        avail = sorted(set(HOST_TOOLS) | set(runner.TOOL_SPECS))
        return f"[run_tool: '{name}' not callable. Available: {', '.join(avail)}]"
    target = args.get("target") or ""
    ik = spec["input"]
    if spec["scoped"]:
        if ik == "host":
            # tolerate a URL where a host is expected (the model often passes the
            # full URL) — extract the hostname before the scope check
            raw = urllib.parse.urlparse(target).hostname or target if "://" in target else target
            tgt = ctx.scope_host(raw)
        else:
            tgt = ctx.scope_url(target)
        if tgt is None:
            return f"[refused: {name} target outside scope ({ctx.target_host}) or malformed]"
    else:
        if ctx.mode != "active":
            return (f"[refused: '{name}' reaches beyond the in-scope host "
                    f"({ik}); enable active mode for external recon]")
        tgt = _validate_ext(ik, target)
        if tgt is None:
            return f"[refused: invalid {ik} '{target}' for {name}]"
    if host_spec:
        argv = host_spec["argv"](tgt)
        if argv is None:
            return f"[{name}: tool not available on host]"
        return _sh(argv, timeout=host_spec["timeout"])
    return runner.run_tool(name, tgt)


def h_write_report(args, ctx):
    # Fields are model-supplied (attacker-influenced). Cap each, stamp
    # provenance so injected content is attributable, and mark the source.
    # NOTE: feedback/findings.jsonl is UNTRUSTED input anywhere it is later
    # consumed (training / RAG) — treat it like any other model output.
    finding = {
        "title": _cap(args.get("title", ""), 200),
        "severity": _cap(args.get("severity", ""), 32),
        "evidence": _cap(args.get("evidence", ""), 2000),
        "remediation": _cap(args.get("remediation", ""), 1000),
        "target": ctx.target_host,
        "mode": ctx.mode,
        "source": "agent-report",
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
    "run_exploit": h_run_exploit,
    "run_command": h_run_command,
    "write_report": h_write_report,
    "run_tool": h_run_tool,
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
