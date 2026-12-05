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
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
from platform_env import detect_torch_device, which_outside_venv  # noqa: E402


def _agent_runner():
    """Always load `agent/runner.py`, even if another `runner` module is on sys.path."""
    from agent import runner as _ar
    return _ar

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


def _rrf_fuse(dense_res, fts_rows, k, rrf_k=30, w_fts=0.68, w_dense=0.32):
    """Weighted Reciprocal Rank Fusion over Chroma dense hits + SQLite FTS5 BM25 hits.
    FTS5 carries higher weight (0.68 vs 0.32) so exact product/version lexical
    matches aren't dragged down by a small general-purpose dense embedder."""
    scores = {}
    payload = {}

    if dense_res and dense_res.get("ids") and dense_res["ids"][0]:
        d_ids = dense_res["ids"][0]
        d_docs = dense_res["documents"][0]
        d_metas = dense_res["metadatas"][0]
        d_dists = dense_res["distances"][0]
        for rank, cid in enumerate(d_ids, 1):
            scores[cid] = scores.get(cid, 0.0) + w_dense / (rrf_k + rank)
            payload[cid] = (d_docs[rank - 1], d_metas[rank - 1] or {}, d_dists[rank - 1])

    for rank, (cid, doc, meta) in enumerate(fts_rows, 1):
        scores[cid] = scores.get(cid, 0.0) + w_fts / (rrf_k + rank)
        if cid not in payload:
            payload[cid] = (doc, meta or {}, 1.0)

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:k]
    return {
        "ids": [[cid for cid, _ in ranked]],
        "documents": [[payload[cid][0] for cid, _ in ranked]],
        "metadatas": [[payload[cid][1] for cid, _ in ranked]],
        "distances": [[payload[cid][2] for cid, _ in ranked]],
    }


_FTS_STOPWORDS = frozenset({
    "and", "or", "not", "near", "the", "for", "with", "from", "that", "this",
    "via", "into", "when", "can", "may", "are", "was", "were", "has", "have",
    "been", "allow", "allows", "remote", "attacker", "attackers", "vulnerability",
    "issue", "flaw", "bug", "discovered", "found", "before", "after", "through",
    "using", "used", "could", "would", "which", "their", "there", "these", "those",
    "an", "in", "on", "of", "to", "by", "as", "at", "is", "it", "be",
})


def _fts_tokens(query: str) -> list[str]:
    """Extract deduplicated, stopword-stripped tokens for FTS5 queries."""
    toks = []
    seen = set()
    for t in _FTS_TOKEN_RE.findall(query or ""):
        tl = t.lower()
        if tl in seen or tl in _FTS_STOPWORDS:
            continue
        seen.add(tl)
        toks.append('"' + t.replace('"', "") + '"')
        if len(toks) >= 16:
            break
    return toks


def _fts_query_str(query: str) -> str:
    """Turn free text into a stopword-stripped FTS5 OR query."""
    return " OR ".join(_fts_tokens(query))


_VERSION_TOK_RE = re.compile(r"^v?\d+(?:\.\d+){1,3}(?:[a-z0-9._-]*)?$", re.IGNORECASE)
_PRODUCT_CPE_ALIASES = {
    "nginx": {"nginx"},
    "httpd": {"http_server", "httpd", "apache_http_server"},
    "apache": {"http_server", "httpd", "apache_http_server"},
    "tomcat": {"tomcat"},
    "struts": {"struts", "struts2"},
    "struts2": {"struts", "struts2"},
    "wordpress": {"wordpress"},
    "openssh": {"openssh"},
    "redis": {"redis"},
    "mysql": {"mysql"},
    "mariadb": {"mariadb"},
    "postgresql": {"postgresql"},
    "postgres": {"postgresql"},
    "php": {"php"},
    "jenkins": {"jenkins"},
    "grafana": {"grafana"},
    "elasticsearch": {"elasticsearch"},
    "activemq": {"activemq"},
    "solr": {"solr"},
    "shiro": {"shiro"},
    "log4j": {"log4j"},
    "drupal": {"drupal"},
    "joomla": {"joomla"},
    "gitlab": {"gitlab"},
    "confluence": {"confluence", "confluence_server", "confluence_data_center"},
    "jira": {"jira", "jira_server", "jira_data_center"},
}
_GENERIC_QUERY_WORDS = frozenset({
    "server", "web", "app", "application", "service", "software", "version",
    "latest", "patched", "debian", "ubuntu", "alpine", "linux", "windows",
    "http", "https", "tcp", "port", "open", "rce", "sqli", "xss", "ssrf",
    "xxe", "csrf", "idor", "lfi", "ssti", "cve", "cves", "exploit", "exploits",
    "remote", "code", "execution", "injection", "bypass", "disclosure",
    "traversal", "arbitrary", "file", "read", "upload", "deserialization",
    "authentication", "authorization", "privilege", "escalation", "denial",
    "buffer", "overflow", "command", "sql", "cross", "site", "scripting",
    "path", "directory", "known", "critical", "high", "medium", "low",
}) | _FTS_STOPWORDS


def _extract_cpe_products(meta: dict) -> list[str]:
    """Normalize `cpe_products` from either FTS meta_json (list) or Chroma (pipe-joined str)."""
    raw = (meta or {}).get("cpe_products")
    if not raw:
        return []
    if isinstance(raw, str):
        items = [x.strip().lower() for x in raw.split("|") if x.strip()]
    elif isinstance(raw, (list, tuple)):
        items = [str(x).strip().lower() for x in raw if str(x).strip()]
    else:
        return []
    return items


def _query_anchor_products(query: str) -> tuple[list[str], set[str]] | None:
    """Return ``(anchor_prods, wanted_cpes)`` for a product-focused query, or None
    when the query is not product-focused (generic / version-only / CVE id).
    ``wanted_cpes`` is alias-expanded (e.g. ``httpd`` -> ``http_server``)."""
    if _CVE_ID_RE.search(query or ""):
        return None
    raw_toks = [t.lower() for t in _FTS_TOKEN_RE.findall(query or "")]
    prod_toks = [
        t for t in raw_toks
        if t not in _GENERIC_QUERY_WORDS and not _VERSION_TOK_RE.match(t) and len(t) >= 2
    ]
    if not prod_toks:
        return None
    anchor_prods = [t for t in prod_toks if t in _PRODUCT_CPE_ALIASES]
    # "apache" is a VENDOR, not a specific product (its alias maps to httpd). When a query
    # names "apache" AND another product token, anchor on the SPECIFIC product — including
    # un-aliased ones like "druid"/"kafka"/"flink" — instead of collapsing to httpd.
    non_apache = [t for t in prod_toks if t != "apache"]
    if "apache" in anchor_prods and non_apache:
        anchor_prods = [t for t in anchor_prods if t != "apache"]
        if not anchor_prods:
            # Retain up to 2 specific products (matches the generic fallback cap below).
            anchor_prods = non_apache[:2]
    if not anchor_prods and len(prod_toks) <= 4:
        anchor_prods = prod_toks[:2]
    if not anchor_prods:
        return None
    wanted = set()
    for p in anchor_prods:
        wanted.add(p)
        wanted.update(_PRODUCT_CPE_ALIASES.get(p, ()))
    return anchor_prods, wanted


def _append_candidates(merged: dict, extra) -> dict:
    """Append extra ``(cid, doc, meta)`` candidates to a fused result dict,
    deduplicating by id. Appended candidates carry distance 1.0 (they come from
    metadata lookup, not dense ranking) and are re-ranked by the disambiguation."""
    if not extra:
        return merged
    ids = merged["ids"][0]
    have = set(ids)
    for cid, doc, meta in extra:
        if cid in have:
            continue
        have.add(cid)
        ids.append(cid)
        merged["documents"][0].append(doc)
        merged["metadatas"][0].append(meta or {})
        merged["distances"][0].append(1.0)
    return merged


_CPE_RANGE_ENTRY_RE = re.compile(r"([a-z0-9_.-]+/[a-z0-9_.-]+)\s*\(([^)]+)\)", re.IGNORECASE)
_CPE_BOUND_RE = re.compile(r"(<=|>=|<|>|=)\s*v?(\d+(?:\.\d+){1,3})")
_QUERY_VER_RE = re.compile(r"(?:^|[\s/:_-])v?(\d+\.\d+(?:\.\d+){0,2})(?:$|[\s,;:/_-]|[a-z])", re.IGNORECASE)


def _parse_version_tuple(ver: str) -> tuple[int, ...] | None:
    """Parse a dotted numeric version string like '2.4.71' or 'v1.31.10' into an int tuple."""
    if not ver:
        return None
    m = re.match(r"^v?(\d+(?:\.\d+){1,3})", ver.strip(), re.IGNORECASE)
    if not m:
        return None
    try:
        return tuple(int(p) for p in m.group(1).split("."))
    except ValueError:
        return None


def _extract_query_version(query: str) -> tuple[str, tuple[int, ...]] | None:
    """Extract the first dotted version string (e.g. '2.4.71', '1.31.10', '4.7.8')
    from a product query like 'Apache httpd 2.4.71' or 'Adminer:4.7.8'."""
    if not query or _CVE_ID_RE.search(query):
        return None
    m = _QUERY_VER_RE.search(query)
    if not m:
        return None
    raw = m.group(1)
    tup = _parse_version_tuple(raw)
    return (raw, tup) if tup else None


def _cmp_ver(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    pa = a + (0,) * (n - len(a))
    pb = b + (0,) * (n - len(b))
    return -1 if pa < pb else (1 if pa > pb else 0)


def _version_in_cpe_range(qver: tuple[int, ...], range_expr: str) -> bool | None:
    """Evaluate whether `qver` falls inside a rendered CPE range like '>=2.4.0 <2.4.69'
    or '<=1.3.13' or '=0.7.61'. Returns None if unbounded ('*') or unparseable."""
    s = (range_expr or "").strip()
    if not s or s == "*":
        return None
    bounds = _CPE_BOUND_RE.findall(s)
    if not bounds:
        return None
    for op, bver in bounds:
        btup = _parse_version_tuple(bver)
        if btup is None:
            return None
        c = _cmp_ver(qver, btup)
        if op == "=" and c != 0:
            return False
        if op == "<" and not (c < 0):
            return False
        if op == "<=" and not (c <= 0):
            return False
        if op == ">" and not (c > 0):
            return False
        if op == ">=" and not (c >= 0):
            return False
    return True


def _evaluate_version_applicability(query: str, doc: str, wanted_cpes: set[str]) -> tuple[str, str]:
    """Compare a queried product version (if present) against matching-product
    NVD CPE 2.3 version ranges in `doc`. Returns (status, queried_version_str)
    where status is 'affected' | 'not_affected' | 'unknown'."""
    qv = _extract_query_version(query)
    if not qv or not doc:
        return "unknown", ""
    ver_str, ver_tup = qv
    idx = doc.find("Affected CPEs:")
    if idx == -1:
        return "unknown", ver_str
    cpe_section = doc[idx:idx + 1200].split("\n\n", 1)[0]
    entries = _CPE_RANGE_ENTRY_RE.findall(cpe_section)
    if not entries:
        return "unknown", ver_str

    saw_matching_bound = False
    saw_unknown = False
    for vp, rng in entries:
        prod = vp.split("/", 1)[-1].strip().lower()
        if prod not in wanted_cpes:
            continue
        in_rng = _version_in_cpe_range(ver_tup, rng)
        if in_rng is True:
            return "affected", ver_str
        if in_rng is False:
            saw_matching_bound = True
        else:
            saw_unknown = True
    if saw_matching_bound and not saw_unknown:
        return "not_affected", ver_str
    return "unknown", ver_str


def _apply_product_disambiguation(query: str, res: dict, k: int) -> dict:
    """Product-aware CPE 2.3 disambiguation + deterministic version applicability
    scoring for CVE retrieval.

    When a query names a product (e.g. `nginx 1.31.10` or `apache httpd 2.4.25`),
    boost CVEs whose NVD CPE product matches the core product and demote:
      * compound sub-products whose qualifier wasn't asked for (e.g. `nginx_ui`,
        `nginx_controller`, `nginx_proxy_manager` when querying `nginx 1.31.10`),
      * completely unrelated products that only collided on a version token
        (e.g. `mediawiki` matching `1.31.10`),
      * CVEs whose matching-product NVD CPE version ranges strictly exclude the
        queried version (e.g. `<2.4.69` when querying `Apache httpd 2.4.71`).
    """
    ids = (res.get("ids") or [[]])[0]
    if len(ids) <= 1:
        return res
    result = _query_anchor_products(query)
    if not result:
        return res
    anchor_prods, wanted_cpes = result
    q_parts = set(re.findall(r"[a-z0-9]+", (query or "").lower()))

    docs = res["documents"][0]
    metas = res["metadatas"][0]
    dists = res["distances"][0]
    n = len(ids)

    scored = []
    annotated_metas = []
    for idx in range(n):
        rank = (n - idx) / n  # normalized Stage-1 rank in (0, 1], tiebreaker only
        m = dict(metas[idx] or {})
        cpes = _extract_cpe_products(m)
        doc_head = (docs[idx] or "")[:300].lower()
        tier = 0.4  # default: no signal / partial overlap
        tag = ""

        if cpes:
            exact = any(cp in wanted_cpes for cp in cpes)
            if exact:
                tier = 2.0
                tag = "exact"
                ver_status, ver_str = _evaluate_version_applicability(query, docs[idx] or "", wanted_cpes)
                if ver_status == "affected":
                    tier = 3.0
                    m["_version_status"] = "affected"
                    m["_queried_version"] = ver_str
                elif ver_status == "not_affected":
                    tier = 0.2  # exact product, but the queried version is excluded
                    m["_version_status"] = "not_affected"
                    m["_queried_version"] = ver_str
            else:
                # Check for compound sub-product like `nginx_ui` / `nginx-controller`
                # whose extra qualifier is NOT present in the query.
                sub_mismatch = False
                any_overlap = False
                for cp in cpes:
                    cp_parts = [pt for pt in re.split(r"[_.-]+", cp) if pt]
                    if any(pt in q_parts for pt in cp_parts if len(pt) >= 3):
                        any_overlap = True
                    for p in anchor_prods:
                        if p in cp_parts and cp not in wanted_cpes:
                            extra_parts = [pt for pt in cp_parts if pt != p and pt not in q_parts]
                            if extra_parts:
                                sub_mismatch = True
                if sub_mismatch:
                    tier = 0.5
                    tag = "sub_mismatch"
                elif not any_overlap:
                    tier = 0.0
                    tag = "unrelated"
        else:
            # Lightweight fallback when CPE metadata isn't present on the record
            tier = 0.4
            for p in anchor_prods:
                for suffix in (" ui", "-ui", "_ui", " controller", " proxy manager", " ingress", " unit"):
                    if (p + suffix) in doc_head and suffix.strip("-_ ") not in q_parts:
                        tier = 0.2
                        tag = "compound_suffix"
                        break
                if tag:
                    break
        if tag:
            m["_disambig"] = tag
        annotated_metas.append(m)
        scored.append((tier + rank * 0.05, -idx, idx))

    scored.sort(reverse=True)
    order = [idx for _, _, idx in scored[:k]]
    return {
        "ids": [[ids[i] for i in order]],
        "documents": [[docs[i] for i in order]],
        "metadatas": [[annotated_metas[i] for i in order]],
        "distances": [[dists[i] for i in order]],
    }


def _apply_intel_priors(res: dict, k: int, kev_boost: float = 0.08, epss_boost: float = 0.05) -> dict:
    """Optional live-triage tie-breaker: subtly boost actively exploited (CISA KEV)
    and high-EPSS CVEs within an already-relevant candidate set without overriding
    strong relevance gaps. Disabled by default so offline retrieval eval stays unbiased."""
    ids = (res.get("ids") or [[]])[0]
    if len(ids) <= 1:
        return res
    docs = res["documents"][0]
    metas = res["metadatas"][0]
    dists = res["distances"][0]
    n = len(ids)
    scored = []
    for idx in range(n):
        # Normalized base rank score in (0, 1]
        base = (n - idx) / n
        m = metas[idx] or {}
        bonus = (kev_boost if m.get("kev") else 0.0)
        epss = m.get("epss")
        if isinstance(epss, (int, float)) and epss > 0:
            bonus += epss_boost * min(float(epss), 1.0)
        scored.append((base + bonus, -idx, idx))
    scored.sort(reverse=True)
    order = [idx for _, _, idx in scored[:k]]
    return {
        "ids": [[ids[i] for i in order]],
        "documents": [[docs[i] for i in order]],
        "metadatas": [[metas[i] for i in order]],
        "distances": [[dists[i] for i in order]],
    }


DEFAULT_RERANKER_MODEL = "cross-encoder/ms-marco-MiniLM-L-6-v2"


class Retriever:
    """Lazy, single-load wrapper over the Phase 4 Chroma + optional FTS5 store,
    with optional Stage-2 Cross-Encoder reranking and KEV/EPSS triage priors."""

    def __init__(self, chroma_dir=CHROMA_DIR, model_name=None, fts_db=None,
                 reranker_model=None, use_cross_encoder=None):
        self.chroma_dir = chroma_dir
        self.model_name = model_name or os.environ.get("AGENT_EMBED_MODEL", "")
        if fts_db is not None:
            self.fts_db = fts_db
        else:
            self.fts_db = os.path.join(os.path.dirname(os.path.abspath(chroma_dir)), "fts.sqlite")
        self.reranker_model = reranker_model or os.environ.get("AGENT_RERANKER_MODEL", DEFAULT_RERANKER_MODEL)
        if use_cross_encoder is None:
            self.use_cross_encoder = os.environ.get("AGENT_USE_CROSS_ENCODER", "0") == "1"
        else:
            self.use_cross_encoder = bool(use_cross_encoder)
        self._model = None
        self._reranker = None
        self._reranker_failed = False
        self._client = None
        self._cols = {}
        self._fts = None

    def _ensure_chroma(self, collection_hint=None):
        if self._client is None:
            import chromadb
            self._client = chromadb.PersistentClient(path=self.chroma_dir)
        if not self.model_name:
            detected = ""
            for cname in ([collection_hint] if collection_hint else []) + ["cve", "knowledge"]:
                try:
                    c = self._col(cname)
                    em = (getattr(c, "metadata", None) or {}).get("embed_model")
                    if em:
                        detected = str(em)
                        break
                except Exception:
                    continue
            self.model_name = detected or "all-MiniLM-L6-v2"
        if self._model is None:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.model_name, device=_pick_device())

    def _ensure_reranker(self):
        if self._reranker is not None:
            return self._reranker
        if self._reranker_failed or not self.use_cross_encoder:
            return None
        try:
            from sentence_transformers import CrossEncoder
            self._reranker = CrossEncoder(self.reranker_model, device=_pick_device())
            return self._reranker
        except Exception:
            self._reranker_failed = True
            return None

    def _cross_encoder_rerank(self, query: str, res: dict, k: int) -> dict:
        ce = self._ensure_reranker()
        ids = (res.get("ids") or [[]])[0]
        if ce is None or len(ids) <= 1:
            return {
                "ids": [ids[:k]],
                "documents": [(res.get("documents") or [[]])[0][:k]],
                "metadatas": [(res.get("metadatas") or [[]])[0][:k]],
                "distances": [(res.get("distances") or [[]])[0][:k]],
            }
        docs = res["documents"][0]
        metas = res["metadatas"][0]
        dists = res["distances"][0]
        pairs = [(query, (d or "")[:1000]) for d in docs]
        try:
            raw_scores = [float(s) for s in ce.predict(pairs, show_progress_bar=False)]
            n = len(ids)
            s_min, s_max = min(raw_scores), max(raw_scores)
            span = (s_max - s_min) if (s_max - s_min) > 1e-9 else 1.0
            ce_weight = float(os.environ.get("AGENT_RERANKER_BLEND", "0.5"))
            ce_weight = max(0.0, min(1.0, ce_weight))
            blended = []
            for i in range(n):
                rrf_norm = 1.0 - (i / max(n - 1, 1))
                ce_norm = (raw_scores[i] - s_min) / span if (s_max - s_min) > 1e-9 else 0.5
                blended.append(((1.0 - ce_weight) * rrf_norm + ce_weight * ce_norm, -i, i))
            blended.sort(reverse=True)
            order = [i for _, _, i in blended[:k]]
            return {
                "ids": [[ids[i] for i in order]],
                "documents": [[docs[i] for i in order]],
                "metadatas": [[metas[i] for i in order]],
                "distances": [[dists[i] for i in order]],
            }
        except Exception:
            return {
                "ids": [ids[:k]],
                "documents": [docs[:k]],
                "metadatas": [metas[:k]],
                "distances": [dists[:k]],
            }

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
            try:
                conn.execute("PRAGMA cache_size=-65536")
                conn.execute("PRAGMA temp_store=MEMORY")
            except Exception:
                pass
            self._fts = conn
            return conn
        return None

    def _fts_search(self, collection, query, limit=40, where=None):
        """Dual-channel FTS5 BM25: runs a high-precision AND query over the top
        distinctive tokens first, then backfills with a stopword-stripped OR
        query capped to the top 8 longest/most-distinctive tokens."""
        conn = self._ensure_fts()
        if conn is None or collection not in ("cve", "knowledge"):
            return []
        toks = _fts_tokens(query)
        if not toks:
            return []
        tbl = f"{collection}_fts"
        meta_tbl = f"{collection}_meta"

        def _exec_q(qstr: str, lim: int):
            sql = (f"SELECT f.id, f.text, m.meta_json FROM {tbl} f "
                   f"LEFT JOIN {meta_tbl} m ON f.id = m.id "
                   f"WHERE {tbl} MATCH ? ")
            params = [qstr]
            if where and where.get("kev") is True:
                sql += "AND m.kev = 1 "
            sql += "ORDER BY bm25(" + tbl + ") LIMIT ?"
            params.append(lim)
            out = []
            for cid, doc, mjson in conn.execute(sql, params):
                out.append((cid, doc, json.loads(mjson) if mjson else {}))
            return out

        rows = []
        seen = set()
        try:
            # High-precision AND over top 2-4 distinctive terms (when multi-term)
            if len(toks) >= 2:
                and_q = " AND ".join(toks[:min(4, len(toks))])
                for row in _exec_q(and_q, min(limit, 20)):
                    if row[0] not in seen:
                        seen.add(row[0])
                        rows.append(row)
            # Recall backfill with top-8 longest/distinctive stopword-stripped OR terms
            if len(rows) < limit:
                or_toks = sorted(toks, key=len, reverse=True)[:8]
                for row in _exec_q(" OR ".join(or_toks), limit):
                    if row[0] not in seen:
                        seen.add(row[0])
                        rows.append(row)
                        if len(rows) >= limit:
                            break
            return rows
        except Exception:
            return []

    def _cpe_product_candidates(self, products, limit=40, where=None):
        """Return CVEs whose NVD `cpe_products` metadata exactly matches one of
        `products`, honoring `where` (e.g. `kev=True`) so non-KEV records never
        leak into KEV-only lookups."""
        conn = self._ensure_fts()
        if conn is None:
            return []
        kev_only = bool(where and where.get("kev") is True)
        out, seen = [], set()
        try:
            for p in products:
                sql = (
                    "SELECT f.id, f.text, m.meta_json FROM cve_fts f "
                    "LEFT JOIN cve_meta m ON f.id = m.id "
                    "WHERE EXISTS (SELECT 1 FROM json_each(m.meta_json, '$.cpe_products') "
                    "WHERE lower(json_each.value) = lower(?))"
                )
                if kev_only:
                    sql += " AND json_extract(m.meta_json, '$.kev') = 1"
                sql += " ORDER BY m.id DESC LIMIT ?"
                for cid, doc, mjson in conn.execute(sql, (p, limit)):
                    if cid in seen:
                        continue
                    meta = json.loads(mjson) if mjson else {}
                    if kev_only and not meta.get("kev"):
                        continue
                    seen.add(cid)
                    out.append((cid, doc, meta))
        except Exception:
            return []
        return out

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

    def search(self, collection, query, k=5, where=None, rerank=False, prioritize_intel=False):
        """Semantic / hybrid top-k.
        * If `collection == 'cve'` and the query names explicit CVE IDs, exact
          records are fetched directly and pinned to the top (short-circuiting
          Chroma/FTS5 when the query is purely CVE IDs and satisfies `k`).
        * With `rerank=True` and an FTS5 index present, fuses Chroma dense hits
          and SQLite FTS5 BM25 hits via weighted Reciprocal Rank Fusion (RRF),
          optionally followed by Stage-2 Cross-Encoder reranking.
        * With `prioritize_intel=True` (live triage only; default False for
          unbiased eval), applies a subtle KEV/EPSS tie-breaker over candidates.
        """
        exact_rows = []
        if collection == "cve":
            explicit_ids = list(dict.fromkeys(m.upper() for m in _CVE_ID_RE.findall(query or "")))
            if explicit_ids:
                exact_rows = self.exact_lookup("cve", explicit_ids)
                if where and where.get("kev") is True:
                    exact_rows = [r for r in exact_rows if (r[2] or {}).get("kev")]
                # Short-circuit whenever the query is purely explicit CVE ID(s) and
                # at least one exact record matched — never pad slots 2..k with
                # unrelated semantic/BM25 CVEs that pollute the agent's context.
                residual = _CVE_ID_RE.sub("", query or "").strip(" ,;:")
                if not residual and exact_rows:
                    top = exact_rows[:k]
                    return {
                        "ids": [[r[0] for r in top]],
                        "documents": [[r[1] for r in top]],
                        "metadatas": [[r[2] for r in top]],
                        "distances": [[0.0 for _ in top]],
                    }

        stage1_k = max(k * 4, 40) if (rerank and (collection == "cve" or self.use_cross_encoder or prioritize_intel)) else k
        fts_rows = self._fts_search(collection, query, limit=max(k * 4, 40), where=where) if rerank else []

        dense_res = None
        if os.path.isdir(self.chroma_dir):
            self._ensure_chroma(collection_hint=collection)
            enc_q = (
                f"Represent this sentence for searching relevant passages: {query}"
                if "bge-" in (self.model_name or "").lower()
                else query
            )
            emb = self._model.encode([enc_q], normalize_embeddings=True,
                                     convert_to_numpy=True)[0].tolist()
            nfetch = max(k, 40) if rerank else k
            dense_res = self._col(collection).query(
                query_embeddings=[emb], n_results=nfetch, where=where,
                include=["documents", "metadatas", "distances"])

        if rerank and fts_rows:
            if collection == "knowledge":
                merged = _rrf_fuse(dense_res, fts_rows, k=stage1_k, w_dense=0.65, w_fts=0.35)
            else:
                merged = _rrf_fuse(dense_res, fts_rows, k=stage1_k, w_dense=0.32, w_fts=0.68)
                # Product-aware candidate expansion: pull in CVEs whose metadata
                # cpe_products matches the query's product, so the core product is
                # present for disambiguation even if BM25/dense ranked it out.
                wanted = _query_anchor_products(query)
                if wanted:
                    merged = _append_candidates(
                        merged,
                        self._cpe_product_candidates(wanted[1], limit=stage1_k, where=where),
                    )
                merged = _apply_product_disambiguation(query, merged, k=stage1_k)
            if self.use_cross_encoder:
                merged = self._cross_encoder_rerank(query, merged, k=max(k, 20) if prioritize_intel else k)
        elif dense_res is not None:
            merged = _rerank(query, dense_res, stage1_k) if (rerank and dense_res["ids"][0]) else dense_res
            if rerank and collection == "cve":
                merged = _apply_product_disambiguation(query, merged, k=stage1_k)
            if rerank and self.use_cross_encoder:
                merged = self._cross_encoder_rerank(query, merged, k=max(k, 20) if prioritize_intel else k)
        elif exact_rows:
            merged = {"ids": [[]], "documents": [[]], "metadatas": [[]], "distances": [[]]}
        else:
            return {"ids": [[]], "documents": [[]], "metadatas": [[]], "distances": [[]]}

        if prioritize_intel and collection == "cve":
            merged = _apply_intel_priors(merged, k=k)
        elif len((merged.get("ids") or [[]])[0]) > k:
            merged = {
                "ids": [merged["ids"][0][:k]],
                "documents": [merged["documents"][0][:k]],
                "metadatas": [merged["metadatas"][0][:k]],
                "distances": [merged["distances"][0][:k]],
            }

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
    cookie_jar: object = None                      # persistent CookieJar for stateful HTTP flows
    target_port: int | None = None                 # optional known port from engagement URL
    timeout: int = 120
    state: dict = field(default_factory=lambda: {
        "services": [],
        "routes": [],
        "forms": [],
        "cookies": [],
        "cves": [],
        "tools_run": [],
    })

    def __post_init__(self):
        if self.retriever is None:
            self.retriever = Retriever(self.chroma_dir)
        if self.cookie_jar is None:
            import http.cookiejar
            self.cookie_jar = http.cookiejar.CookieJar()

    def cookie_header_for_url(self) -> str:
        """Serialize active cookies from ctx.cookie_jar as a Cookie header string."""
        if self.cookie_jar is None:
            return ""
        try:
            pairs = [f"{c.name}={c.value}" for c in self.cookie_jar]
            return "; ".join(pairs)
        except Exception:
            return ""

    def update_state(self, tool_name: str, args: dict, output: str) -> None:
        """Extract compact durable facts (services, routes, forms/CSRF, cookies, CVEs)
        from tool outputs so context compaction never erases discovered web state."""
        st = self.state
        label = f"{tool_name}:{args.get('tool')}" if tool_name == "run_tool" else tool_name
        if label not in st["tools_run"]:
            st["tools_run"].append(label)
        text = output or ""
        if not text:
            return
        # Services / versions / headers
        for ln in text.splitlines():
            s = ln.strip()
            if not s:
                continue
            low = s.lower()
            if (low.startswith(("server:", "x-powered-by:", "title:"))
                    or "/tcp" in low and "open" in low
                    or (tool_name == "run_tool" and args.get("tool") == "httpx" and s.startswith("http"))):
                item = s[:140]
                if item not in st["services"] and len(st["services"]) < 12:
                    st["services"].append(item)
            elif low.startswith("- get ") or low.startswith("- post ") or "inputs=[" in low:
                item = s.lstrip("- ").strip()[:180]
                if item not in st["forms"] and len(st["forms"]) < 12:
                    st["forms"].append(item)
            elif low.startswith("routes/links:"):
                for r in s.split(":", 1)[1].split(","):
                    r = r.strip()
                    if r and r not in st["routes"] and len(st["routes"]) < 25:
                        st["routes"].append(r)
            elif re.match(r"^\[[234]\d{2}\]\s+(/\S+|https?://\S+)", s):
                m_r = re.match(r"^\[(\d{3})\]\s+(\S+)", s)
                if m_r:
                    tok = f"[{m_r.group(1)}] {m_r.group(2)}"[:100]
                    if tok not in st["routes"] and len(st["routes"]) < 25:
                        st["routes"].append(tok)
        # Cookies from jar
        for c in (list(self.cookie_jar) if self.cookie_jar is not None else []):
            ck = f"{c.name}={str(c.value)[:32]}"
            if ck not in st["cookies"] and len(st["cookies"]) < 10:
                st["cookies"].append(ck)
        # CVEs mentioned in cve_lookup / nuclei (skip if VERSION CHECK flagged all not_affected)
        if "[VERSION CHECK:" not in text and "[no NVD CVEs" not in text:
            for cid in _CVE_ID_RE.findall(text):
                cu = cid.upper()
                if cu not in st["cves"] and len(st["cves"]) < 12:
                    st["cves"].append(cu)

    def render_state(self, max_chars: int = 1400) -> str:
        """Render pinned engagement state summary for long multi-step turns."""
        st = self.state
        parts = []
        if st["tools_run"]:
            parts.append("tools_run: " + ", ".join(st["tools_run"][:15]))
        if st["services"]:
            parts.append("services: " + " | ".join(st["services"][:6]))
        if st["routes"]:
            parts.append("routes: " + ", ".join(st["routes"][:18]))
        if st["forms"]:
            parts.append("forms: " + " ; ".join(st["forms"][:6]))
        if st["cookies"]:
            parts.append("cookies: " + "; ".join(st["cookies"][:6]))
        if st["cves"]:
            parts.append("cves_seen: " + ", ".join(st["cves"][:10]))
        if not parts:
            return ""
        body = "[PINNED ENGAGEMENT STATE]\n" + "\n".join(parts)
        return body[:max_chars]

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
_CUSTOM_WEBAPP_NAMES = (
    "dvwa", "damn vulnerable web", "bwapp", "juice shop", "juiceshop",
    "webgoat", "vampi", "mutillidae", "nodegoat", "railsgoat", "dvna", "crapi",
)


def h_cve_lookup(args, ctx):
    q = (args.get("query") or "").strip()
    if not q:
        return "[cve_lookup: 'query' required]"
    kev_only = bool(args.get("kev_only"))
    where = {"kev": True} if kev_only else None
    prioritize = bool(args.get("prioritize_intel", True))
    try:
        res = ctx.retriever.search("cve", q, k=5, where=where, rerank=True, prioritize_intel=prioritize)
    except Exception as e:
        return f"[cve_lookup failed: {e}]"
    # Guard against unrelated CVE pollution for both kev_only=True AND product-anchored
    # or custom training-app queries (e.g. "DVWA v1.10", "Flask") that have zero matching
    # NVD CVEs — prevents FTS/dense from returning random version-number collisions.
    if res.get("ids") and res["ids"][0] and not _CVE_ID_RE.search(q):
        q_low = q.lower()
        anchor = _query_anchor_products(q)
        custom_hits = [w for w in _CUSTOM_WEBAPP_NAMES if w in q_low]
        if anchor or custom_hits:
            anchor_prods = list(anchor[0]) if anchor else []
            wanted_cpes = set(anchor[1]) if anchor else set()
            for w in custom_hits:
                anchor_prods.append(w)
            docs = res["documents"][0]
            metas = res["metadatas"][0]
            any_match = False
            for doc, m in zip(docs, metas):
                cpes = set(_extract_cpe_products(m or {}))
                low_doc = (doc or "")[:450].lower()
                if (wanted_cpes and (cpes & wanted_cpes)) or any(p in low_doc for p in anchor_prods):
                    any_match = True
                    break
            if not any_match:
                if kev_only:
                    return (f"[no CISA KEV CVEs found matching '{q}'. Retry cve_lookup without kev_only=true, "
                            f"or inspect the web application directly using page_inspect / api_discover / http_request / ffuf.]")
                return (f"[no NVD CVEs matched product '{q}' (retrieved records belonged to unrelated products). "
                        f"Do NOT report unrelated CVEs; pivot to live web-app exploration using "
                        f"page_inspect / api_discover / http_request / ffuf and OWASP vulnerability testing.]")
    return _fmt_hits(res, kind="cve")


def h_knowledge_lookup(args, ctx):
    q = (args.get("query") or "").strip()
    if not q:
        return "[knowledge_lookup: 'query' required]"
    doc_type = (args.get("type") or args.get("doc_type") or "").strip()
    where = {"type": doc_type} if doc_type else None
    try:
        res = ctx.retriever.search("knowledge", q, k=5, where=where, rerank=True)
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
    ver_statuses = []
    queried_ver = ""
    for i, cid in enumerate(ids):
        m = metas[i] or {}
        head = cid
        if kind == "cve":
            tags = [t for t, on in (("KEV", m.get("kev")),
                                    ("exploit", m.get("has_exploit")),
                                    ("nuclei", m.get("has_detection"))) if on]
            vs = m.get("_version_status")
            qv = m.get("_queried_version") or ""
            if vs:
                ver_statuses.append(vs)
                if qv:
                    queried_ver = qv
                if vs == "affected":
                    tags.append(f"AFFECTS {qv}")
                elif vs == "not_affected":
                    tags.append(f"NOT_AFFECTED ({qv} patched/outside CPE range)")
            head = f"{cid} (cvss={m.get('cvss')} {m.get('severity')}" \
                   f"{', ' + ', '.join(tags) if tags else ''})"
            snippet = " ".join(docs[i].split())[:650]
            lines.append(f"{i+1}. {head}\n   {snippet}")
        else:
            # Preserve line breaks / code snippets in methodology & playbook guides
            raw = (docs[i] or "").strip()
            cleaned = re.sub(r"\n{3,}", "\n\n", raw)[:950]
            indented = "\n   ".join(cleaned.splitlines())
            lines.append(f"{i+1}. {head}\n   {indented}")
    if kind == "cve" and queried_ver and ver_statuses and "affected" not in ver_statuses:
        banner = (
            f"[VERSION CHECK: Observed version {queried_ver} did NOT match any affected CPE range "
            f"in the retrieved CVEs below (they apply to older/different releases). Do NOT report "
            f"unmatched or patched CVEs as findings for this target.]"
        )
        return banner + "\n" + "\n".join(lines)
    return "\n".join(lines)


# Host-run tools (prefer native host binary first, fall back to Docker container
# automatically when missing on PATH and Docker is available). Fixed configs —
# the model supplies only the validated target, so there are no model-controlled flags.
def _httpx_argv(url):
    tool = which_outside_venv("httpx")
    if tool:
        return [tool, "-u", url, "-title", "-tech-detect", "-status-code", "-fhr", "-silent"]
    return None


def _http_fingerprint_fallback(url: str, ctx: AgentContext) -> str:
    """In-process GET fingerprint (status + headers + HTML <title> + snippet)
    used when neither native httpx nor Docker httpx is available."""
    raw = _exec_http_spec({"method": "GET", "url": url}, ctx)
    if not raw or raw.startswith("["):
        return raw
    m_title = re.search(r"<title[^>]*>(.*?)</title>", raw, re.IGNORECASE | re.DOTALL)
    title = " ".join(m_title.group(1).split())[:120] if m_title else ""
    hdr_block = raw.split("\n\n", 1)[0]
    if title:
        return f"{hdr_block}\nTitle: {title}"
    return raw[:1200]


def _host_or_docker(name: str, host_argv: list[str] | None, docker_args: list[str], timeout: int) -> str:
    """Prefer running natively on the host; fall back to Docker container only if
    the native binary is unavailable on PATH."""
    if host_argv and shutil.which(host_argv[0]):
        return _sh(host_argv, timeout=timeout)
    runner = _agent_runner()
    if runner.docker_available():
        return runner.run_host_fallback(name, docker_args, timeout=timeout)
    missing_bin = host_argv[0] if host_argv else name
    return f"[tool not installed: {missing_bin} (and Docker unavailable for fallback)]"


_SAFE_TEMPLATE_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _nuclei_docker_args(url: str, template_id: str | None = None) -> list[str]:
    runner = _agent_runner()
    vol = runner.ensure_nuclei_templates_volume()
    has_templates = bool(vol or runner.nuclei_templates_dir())
    if template_id:
        args = ["-u", url, "-id", template_id, "-duc", "-silent", "-timeout", "5"]
        if has_templates:
            args += ["-ud", "/root/nuclei-templates"]
        return args
    # Automatic Wappalyzer-guided scan (-as) over the fast Linux Docker volume
    # loads 6,700+ templates (CVEs, misconfigs, exposures, default-logins) and
    # completes in ~3s instead of timing out over Windows NTFS bind mounts.
    if vol:
        return [
            "-u", url, "-as", "-ud", "/root/nuclei-templates", "-duc",
            "-follow-host-redirects", "-s", "critical,high,medium", "-et", "eol",
            "-silent", "-timeout", "5", "-rl", "300", "-c", "50",
        ]
    args = ["-u", url, "-follow-host-redirects", "-s", "critical,high,medium", "-et", "eol", "-duc", "-silent", "-timeout", "5", "-rl", "150"]
    if has_templates:
        args += [
            "-ud", "/root/nuclei-templates",
            "-t", "/root/nuclei-templates/http/default-logins",
            "-t", "/root/nuclei-templates/http/exposures",
            "-t", "/root/nuclei-templates/http/misconfiguration",
        ]
    else:
        args += ["-as"]
    return args


def run_nuclei_template(url: str, template_id: str, ctx: AgentContext, timeout: int = 120) -> str:
    """Scope-forced single-template nuclei execution for Tier-1 curated detection.
    Prefers native host `nuclei`, falls back to Docker `projectdiscovery/nuclei`."""
    scoped = ctx.scope_url(url)
    if scoped is None:
        return f"[refused: nuclei target outside scope ({ctx.target_host}) or malformed]"
    tid = (template_id or "").strip()
    if not _SAFE_TEMPLATE_RE.match(tid):
        return f"[refused: invalid nuclei template id '{template_id}']"
    host_args = ["-u", scoped, "-id", tid, "-duc", "-silent"]
    return _host_or_docker("nuclei", ["nuclei"] + host_args, _nuclei_docker_args(scoped, tid), timeout=timeout)


def _ffuf_wordlist(for_docker: bool = False) -> str | None:
    """Locate a compact SecLists web-content wordlist for scoped ffuf discovery."""
    runner = _agent_runner()
    sd = runner.seclists_dir()
    if not sd:
        return None
    rel_cands = (
        os.path.join("Discovery", "Web-Content", "common.txt"),
        os.path.join("Discovery", "Web-Content", "raft-small-words.txt"),
        os.path.join("Discovery", "Web-Content", "quickhits.txt"),
    )
    for rel in rel_cands:
        full = os.path.join(sd, rel)
        if os.path.isfile(full):
            if for_docker:
                return "/seclists/" + rel.replace("\\", "/")
            return full
    return None


def _ffuf_argv(url: str) -> list[str] | None:
    wl = _ffuf_wordlist(for_docker=False)
    if not wl:
        return None
    base = url.rstrip("/") + "/FUZZ"
    return ["ffuf", "-u", base, "-w", wl, "-mc", "200,204,301,302,307,401,403",
            "-t", "20", "-maxtime", "60", "-of", "json", "-o", "-", "-s"]


def _ffuf_docker_args(url: str) -> list[str]:
    wl = _ffuf_wordlist(for_docker=True) or "/seclists/Discovery/Web-Content/common.txt"
    base = url.rstrip("/") + "/FUZZ"
    return ["-u", base, "-w", wl, "-mc", "200,204,301,302,307,401,403",
            "-t", "20", "-maxtime", "60", "-of", "json", "-o", "-", "-s"]


def _summarize_ffuf_json(raw: str, max_hits: int = 30) -> str:
    """Parse ffuf JSON output into a compact, readable path table."""
    s = (raw or "").strip()
    if not s or s.startswith("["):
        return s
    try:
        start = s.find("{")
        obj = json.loads(s[start:] if start != -1 else s)
        results = obj.get("results") or []
        if not results:
            return "[ffuf: 0 matching paths found]"
        lines = []
        for r in results[:max_hits]:
            st = r.get("status", "?")
            ln = r.get("length", "?")
            u = r.get("url") or r.get("input", {}).get("FUZZ", "")
            lines.append(f"[{st}] {u} (size={ln})")
        if len(results) > max_hits:
            lines.append(f"…and {len(results) - max_hits} more paths")
        return "\n".join(lines)
    except Exception:
        return s[:2000]


_API_DISCOVER_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/swagger.json",
    "/swagger-ui.html",
    "/docs",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/graphql",
    "/api",
    "/api/v1/",
    "/rest/",
    "/users/v1",
    "/login",
    "/register",
    "/createdb",
    "/actuator",
    "/actuator/health",
    "/.well-known/security.txt",
    "/phpinfo.php",
    "/server-status",
)
_FORM_TAG_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r"([a-zA-Z0-9_-]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))")
_INPUT_TAG_RE = re.compile(r"<(?:input|select|textarea)\b([^>]*)>", re.IGNORECASE)
_LINK_RE = re.compile(r"(?:href|src|action)\s*=\s*[\"']([^\"'#][^\"']*)[\"']", re.IGNORECASE)
_SCRIPT_SRC_RE = re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+\.js(?:\?[^\"']*)?)[\"']", re.IGNORECASE)
_API_PATH_RE = re.compile(r"['\"](/(?:api|rest|v[1-9]|graphql|admin|login|auth|users|books|search|upload|setup|console|actuator)[A-Za-z0-9_./:-]{0,80})['\"]")


def _http_get_raw(url: str, ctx: AgentContext, timeout: int = 12, max_bytes: int = 32768,
                  follow_redirects: bool = True) -> tuple[int, dict[str, str], list[str], str]:
    """Read-only, single-host-scoped HTTP GET returning (status, headers_lower, set_cookies, body).
    Follows same-host in-scope redirects by default (refusing any off-scope redirect)."""
    redir_handler = _SameHostRedirect(ctx) if follow_redirects else _NoRedirect()
    opener = urllib.request.build_opener(
        redir_handler, urllib.request.HTTPCookieProcessor(ctx.cookie_jar)
    )
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "SecBench-Inspector/1.0", "Accept": "text/html,application/json,*/*;q=0.8"},
        method="GET",
    )
    try:
        with opener.open(req, timeout=min(ctx.timeout, timeout)) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            final_url = resp.geturl()
            if final_url and final_url != url:
                hdrs["_final_url"] = final_url
            cookies = resp.headers.get_all("Set-Cookie") or []
            body = resp.read(max_bytes).decode("utf-8", errors="replace")
            return int(resp.status), hdrs, cookies, body
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        cookies = (e.headers.get_all("Set-Cookie") or []) if e.headers else []
        body = ""
        try:
            body = e.read(max_bytes).decode("utf-8", errors="replace")
        except Exception:
            pass
        return int(e.code), hdrs, cookies, body
    except Exception as e:
        return 0, {}, [], f"[http error: {e}]"


def _parse_attrs(attr_str: str) -> dict[str, str]:
    out = {}
    for k, v1, v2, v3 in _ATTR_RE.findall(attr_str or ""):
        out[k.lower()] = v1 or v2 or v3
    return out


def _page_inspect(url: str, ctx: AgentContext) -> str:
    """Read-only scoped web-page inspector: follows same-host redirects and returns
    HTTP status, headers/cookie security posture, <title>, HTML forms & inputs
    (including hidden CSRF token values), discovered routes/API paths (including
    same-origin JS bundles for SPAs), and a concise body snippet."""
    status, hdrs, cookies, body = _http_get_raw(url, ctx, follow_redirects=True)
    if status == 0:
        return body
    eff_url = hdrs.get("_final_url") or url
    lines = [f"HTTP {status} {eff_url}" + (f" (redirected from {url})" if eff_url != url else "")]
    for hk in ("server", "x-powered-by", "content-type", "location", "access-control-allow-origin", "access-control-allow-credentials"):
        if hdrs.get(hk):
            lines.append(f"  {hk}: {hdrs[hk][:180]}")
    if cookies:
        cookie_notes = []
        for c in cookies[:4]:
            cname = c.split("=", 1)[0].strip()
            low_c = c.lower()
            missing = [f for f in ("httponly", "secure", "samesite") if f not in low_c]
            cookie_notes.append(f"{cname} (missing: {','.join(missing) or 'none'})")
        lines.append("  cookies: " + "; ".join(cookie_notes))

    m_title = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if m_title:
        lines.append("  title: " + " ".join(m_title.group(1).split())[:120])

    # HTML forms & input fields (preserve hidden values so CSRF tokens are visible)
    forms = []
    for fattrs, fbody in _FORM_TAG_RE.findall(body)[:8]:
        fa = _parse_attrs(fattrs)
        method = (fa.get("method") or "GET").upper()
        action = fa.get("action") or "(self)"
        fields = []
        for iattrs in _INPUT_TAG_RE.findall(fbody)[:15]:
            ia = _parse_attrs(iattrs)
            fname = ia.get("name") or ia.get("id")
            ftype = (ia.get("type") or "text").lower()
            fval = ia.get("value", "")
            if fname:
                if ftype == "hidden" and fval:
                    fields.append(f"{fname}:hidden={fval[:64]}")
                else:
                    fields.append(f"{fname}:{ftype}")
        forms.append(f"{method} {action} inputs=[{', '.join(fields)}]")
    if forms:
        lines.append("  forms (" + str(len(forms)) + "):")
        for f in forms:
            lines.append("    - " + f)

    # Internal links, inline JS API paths, and up to 2 same-origin JS bundles (SPAs)
    links = []
    seen = set()
    for lnk in _LINK_RE.findall(body):
        lnk = lnk.strip()
        if lnk.startswith(("http://", "https://", "mailto:", "javascript:", "data:")):
            continue
        if lnk not in seen:
            seen.add(lnk)
            links.append(lnk)
            if len(links) >= 20:
                break
    for ap in _API_PATH_RE.findall(body):
        if ap not in seen:
            seen.add(ap)
            links.append(ap)
            if len(links) >= 30:
                break
    js_scanned = 0
    for src in _SCRIPT_SRC_RE.findall(body):
        if js_scanned >= 2 or len(links) >= 35:
            break
        js_url = urllib.parse.urljoin(eff_url, src.strip())
        scoped_js = ctx.scope_url(js_url)
        if not scoped_js:
            continue
        js_st, _, _, js_body = _http_get_raw(scoped_js, ctx, timeout=5, max_bytes=131072, follow_redirects=False)
        js_scanned += 1
        if js_st == 200 and js_body:
            for ap in _API_PATH_RE.findall(js_body):
                if ap not in seen:
                    seen.add(ap)
                    links.append(ap)
                    if len(links) >= 35:
                        break
    if links:
        lines.append("  routes/links: " + ", ".join(links[:30]))

    # JSON keys or concise visible text snippet
    ct = hdrs.get("content-type", "").lower()
    if "json" in ct or body.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                lines.append("  json_keys: " + ", ".join(list(obj.keys())[:20]))
            elif isinstance(obj, list):
                lines.append(f"  json_array_len: {len(obj)}")
        except Exception:
            pass
    text_only = re.sub(r"<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>|<[^>]+>", " ", body, flags=re.IGNORECASE | re.DOTALL)
    text_only = " ".join(text_only.split())[:550]
    if text_only:
        lines.append("  snippet: " + text_only)
    return "\n".join(lines)


def _api_discover(url: str, ctx: AgentContext) -> str:
    """Fast, read-only scoped discovery of common API schemas, debug endpoints,
    and robots/sitemap files on the authorized origin (with soft-404 filtering)."""
    u = urllib.parse.urlparse(url)
    origin = f"{u.scheme}://{u.netloc}"
    # Soft-404 baseline using a random nonexistent path
    base_st, _, _, base_body = _http_get_raw(f"{origin}/__secbench_nonexistent_404_check__", ctx, timeout=6, max_bytes=4096, follow_redirects=False)
    base_len = len(base_body)

    hits = []
    for path in _API_DISCOVER_PATHS:
        target_u = origin + path
        if ctx.scope_url(target_u) is None:
            continue
        st, hdrs, _, body = _http_get_raw(target_u, ctx, timeout=6, max_bytes=16384, follow_redirects=False)
        if st not in (200, 301, 302, 307, 401, 403, 405):
            continue
        # Filter identical soft-404 catch-all SPA responses
        if st == base_st and base_st == 200 and abs(len(body) - base_len) <= 32:
            continue
        note = ""
        if path == "/robots.txt" and st == 200:
            dis = [ln.strip() for ln in body.splitlines() if ln.strip().lower().startswith(("disallow:", "allow:"))]
            note = " | " + "; ".join(dis[:8]) if dis else ""
        elif ("openapi" in path or "swagger" in path or "api-docs" in path) and st == 200:
            try:
                spec = json.loads(body)
                if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
                    ps = list(spec["paths"].keys())[:15]
                    note = f" | OpenAPI paths ({len(spec['paths'])}): " + ", ".join(ps)
            except Exception:
                pass
        elif st in (301, 302, 307) and hdrs.get("location"):
            note = f" -> {hdrs['location'][:100]}"
        elif st == 200 and body.lstrip().startswith(("{", "[")):
            try:
                obj = json.loads(body)
                if isinstance(obj, dict):
                    note = " | keys=" + ",".join(list(obj.keys())[:10])
            except Exception:
                pass
        hits.append(f"[{st}] {path} (size={len(body)}){note}")
    if not hits:
        return f"[api_discover: 0 discovery/API endpoints exposed on {origin}]"
    return f"Discovered endpoints on {origin}:\n" + "\n".join(hits)


HOST_TOOLS = {
    "httpx":  {
        "input": "url", "scoped": True, "timeout": 30,
        "argv": _httpx_argv,
        "docker_args": lambda t: ["-u", t, "-title", "-tech-detect", "-status-code", "-fhr", "-duc", "-silent"],
    },
    "nmap":   {
        "input": "host", "scoped": True, "timeout": 120,
        "argv": lambda t: ["nmap", "-sV", "-Pn", "-F", t],
        "docker_args": lambda t: ["-sV", "-Pn", "-F", t],
    },
    "nuclei": {
        "input": "url", "scoped": True, "timeout": 45,
        "argv": lambda t: ["nuclei", "-u", t, "-as", "-duc", "-silent", "-timeout", "5"],
        "docker_args": lambda t: _nuclei_docker_args(t),
    },
    "ffuf":   {
        "input": "url", "scoped": True, "timeout": 90,
        "argv": _ffuf_argv,
        "docker_args": _ffuf_docker_args,
        "post": _summarize_ffuf_json,
    },
    "page_inspect": {
        "input": "url", "scoped": True, "timeout": 20,
        "handler": _page_inspect,
    },
    "api_discover": {
        "input": "url", "scoped": True, "timeout": 45,
        "handler": _api_discover,
    },
}


_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_SAFE_HTTP_METHODS = {"GET", "POST", "HEAD", "OPTIONS"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects ONLY when the destination remains on the single
    authorized in-scope host (blocks off-scope redirect SSRF)."""

    def __init__(self, ctx: AgentContext, max_hops: int = 5):
        super().__init__()
        self._ctx = ctx
        self._max_hops = max_hops
        self._hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self._hops >= self._max_hops:
            return None
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        scoped = self._ctx.scope_url(resolved)
        if scoped is None:
            return None
        self._hops += 1
        return super().redirect_request(req, fp, code, msg, headers, scoped)


def _parse_raw_http_request(raw: str, default_target: str) -> dict | None:
    """Parse a raw HTTP request string (e.g. `POST /login.php HTTP/1.1\\n...`)
    into a structured spec dict so models emitting raw HTTP text work seamlessly."""
    s = (raw or "").strip()
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*(?:\r?\n|$)", s, re.IGNORECASE)
    if not m:
        return None
    method = m.group(1).upper()
    path_or_url = m.group(2)
    rest = s[m.end():]
    if "\n\n" in rest or "\r\n\r\n" in rest:
        parts = re.split(r"\r?\n\r?\n", rest, maxsplit=1)
        hdr_part, body_part = parts[0], parts[1] if len(parts) > 1 else ""
    else:
        hdr_part, body_part = rest, ""
    headers = {}
    for ln in hdr_part.splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    if path_or_url.startswith(("http://", "https://")):
        url = path_or_url
    else:
        base = default_target if "://" in (default_target or "") else f"http://{default_target}"
        url = urllib.parse.urljoin(base, path_or_url)
    spec = {"method": method, "url": url, "headers": headers}
    if body_part:
        spec["body"] = body_part
    return spec


def _exec_http_spec(spec: dict, ctx: AgentContext) -> str:
    """Execute a structured HTTP request (GET/POST/headers/body) strictly inside
    scope with shared session cookies and optional same-host redirect following."""
    method = str(spec.get("method") or "GET").upper().strip()
    if method not in _HTTP_METHODS:
        return f"[refused: unsupported HTTP method '{method}']"
    raw_url = str(spec.get("url") or "").strip()
    params = spec.get("params")
    if isinstance(params, dict) and params:
        sep = "&" if "?" in raw_url else "?"
        raw_url = raw_url + sep + urllib.parse.urlencode(params)
    url = ctx.scope_url(raw_url)
    if url is None:
        return f"[refused: URL is outside the authorized scope ({ctx.target_host}) or malformed]"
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
            return "[refused: HTTP body exceeds 64KB limit]"
    follow = bool(spec.get("follow_redirects", True))
    redir = _SameHostRedirect(ctx) if follow else _NoRedirect()
    opener = urllib.request.build_opener(
        redir, urllib.request.HTTPCookieProcessor(ctx.cookie_jar)
    )
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=min(ctx.timeout, 60)) as resp:
            status = resp.status
            final_u = resp.geturl()
            resp_hdrs = "\n".join(f"{k}: {v}" for k, v in list(resp.headers.items())[:20])
            text = resp.read(8192).decode("utf-8", errors="replace")
            head_line = f"HTTP {status} {final_u}" if (final_u and final_u != url) else f"HTTP {status}"
            return f"{head_line}\n{resp_hdrs}\n\n{text}".strip()
    except urllib.error.HTTPError as e:
        text = ""
        try:
            text = e.read(8192).decode("utf-8", errors="replace")
        except Exception:
            pass
        resp_hdrs = "\n".join(f"{k}: {v}" for k, v in list((e.headers.items() if e.headers else []))[:15])
        return f"HTTP {e.code} {e.reason}\n{resp_hdrs}\n\n{text}".strip()
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as e:
        return f"[http error: {e}]"


def h_http_request(args, ctx):
    """Scoped HTTP client usable in both safe and active modes (shares ctx.cookie_jar)."""
    method = str(args.get("method") or "GET").upper().strip()
    if ctx.mode != "active" and method not in _SAFE_HTTP_METHODS:
        return f"[refused: HTTP {method} requires active mode; safe mode allows GET/POST/HEAD/OPTIONS]"
    spec = {
        "method": method,
        "url": args.get("url") or "",
        "headers": args.get("headers") or {},
        "body": args.get("body"),
        "params": args.get("params"),
        "follow_redirects": args.get("follow_redirects", True),
    }
    return _exec_http_spec(spec, ctx)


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
        # Support:
        #   1) Structured JSON HTTP spec: {"method":"POST","url":"...","headers":{...},"body":"..."}
        #   2) Raw HTTP request text: "POST /login.php HTTP/1.1\n..."
        #   3) Single well-formed in-scope GET URL (routed through _exec_http_spec to share cookie_jar)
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
        raw_spec = _parse_raw_http_request(stripped, target)
        if raw_spec is not None:
            return _exec_http_spec(raw_spec, ctx)
        tokens = _URL_TOKEN.findall(payload)
        if len(tokens) != 1:
            return ("[run_exploit: provide either one http(s) GET URL, a raw HTTP request, or a JSON spec "
                    '{"method":"POST","url":"http://...","headers":{},"body":"..."}. '
                    f"Recorded:\n{payload[:500]}]")
        url = ctx.scope_url(tokens[0].rstrip(".,);'\""))
        if url is None:
            return f"[refused: exploit URL is outside the authorized scope ({ctx.target_host}) or malformed]"
        return _exec_http_spec({"method": "GET", "url": url, "follow_redirects": False}, ctx)

    if method == "sqlmap":
        runner = _agent_runner()
        data_arg = None
        url_cand = None
        if isinstance(payload, dict):
            url_cand = payload.get("url")
            data_arg = payload.get("data") or payload.get("body")
        else:
            s_pay = payload.strip()
            if s_pay.startswith("{") and s_pay.endswith("}"):
                try:
                    sp = json.loads(s_pay)
                    if isinstance(sp, dict):
                        url_cand = sp.get("url")
                        data_arg = sp.get("data") or sp.get("body")
                except Exception:
                    pass
            if not url_cand:
                toks = _URL_TOKEN.findall(payload)
                url_cand = toks[0].rstrip(".,);'\"") if toks else target
        url = ctx.scope_url(url_cand or target)
        if url is None:
            return f"[refused: sqlmap target URL is outside scope ({ctx.target_host}) or missing]"
        cookie_hdr = ctx.cookie_header_for_url() or None
        return runner.sqlmap(url, timeout=max(ctx.timeout, 600), data=data_arg, cookie=cookie_hdr)

    if method == "metasploit":
        runner = _agent_runner()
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
    runner = _agent_runner()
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
    the host first (Docker fallback when missing); the rest run in containers
    (runner.TOOL_SPECS). Scoped tools hit the in-scope host and run in any mode;
    external tools reach beyond it and require active mode. Every tool runs a
    FIXED config — the model supplies only the validated target, so there are no
    model-controlled flags."""
    runner = _agent_runner()
    name = (args.get("tool") or "").strip()
    host_spec = HOST_TOOLS.get(name)
    spec = host_spec or runner.TOOL_SPECS.get(name)
    if not spec:
        avail = sorted(set(HOST_TOOLS) | set(runner.TOOL_SPECS))
        return f"[run_tool: '{name}' not callable. Available: {', '.join(avail)}]"
    target = args.get("target") or ""
    ik = spec["input"]
    port_hint = ctx.target_port
    if spec["scoped"]:
        if ik == "host":
            # tolerate a URL or host:port where a host is expected — preserve the
            # port hint for port-aware nmap/masscan scans before scope checking
            if "://" in target:
                u_parsed = urllib.parse.urlparse(target)
                raw = u_parsed.hostname or target
                if u_parsed.port:
                    port_hint = u_parsed.port
            else:
                if target.count(":") == 1 and target.rsplit(":", 1)[1].isdigit():
                    port_hint = int(target.rsplit(":", 1)[1])
                raw = target
            tgt = ctx.scope_host(raw)
        else:
            tgt = ctx.scope_url(target)
            if tgt:
                p_u = urllib.parse.urlparse(tgt).port
                if p_u:
                    port_hint = p_u
                    if ctx.target_port is None:
                        ctx.target_port = p_u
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
        if callable(host_spec.get("handler")):
            return host_spec["handler"](tgt, ctx)
        if name == "nmap" and port_hint:
            p_list = ",".join(dict.fromkeys([str(port_hint), "80", "443", "8080", "8443"]))
            argv = ["nmap", "-sV", "-Pn", "-p", p_list, tgt]
            dargs = ["-sV", "-Pn", "-p", p_list, tgt]
        else:
            argv = host_spec["argv"](tgt)
            dargs = host_spec["docker_args"](tgt)
        if name == "httpx" and argv is None and not runner.docker_available():
            return _http_fingerprint_fallback(tgt, ctx)
        raw_out = _host_or_docker(name, argv, dargs, timeout=host_spec["timeout"])
        if name == "httpx" and (not raw_out or raw_out.startswith("[exit") or raw_out.startswith("[tool not installed")):
            return _http_fingerprint_fallback(tgt, ctx)
        post = host_spec.get("post")
        return post(raw_out) if callable(post) else raw_out
    return runner.run_tool(name, tgt, port=port_hint)


_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})


def h_write_report(args, ctx):
    # Fields are model-supplied (attacker-influenced). Cap each, stamp
    # provenance so injected content is attributable, and mark the source.
    # NOTE: feedback/findings.jsonl is UNTRUSTED input anywhere it is later
    # consumed (training / RAG) — treat it like any other model output.
    title = _cap(args.get("title", ""), 200)
    severity = _cap(args.get("severity", ""), 32).strip().lower()
    if not title:
        return "[write_report: 'title' required]"
    # Guard against hedged "findings" that carry no real severity (e.g. the
    # v8 failure mode `write_report(severity="N/A")` on clean controls). An
    # invalid/absent severity is NOT a finding — reject it so it is never
    # persisted or counted as a false positive; the model should instead
    # conclude "zero findings".
    if severity not in _VALID_SEVERITIES:
        return (f"[write_report: invalid severity '{severity or '(empty)'}' — use one of "
                f"critical/high/medium/low/info, or do NOT record a finding if nothing is "
                f"actually vulnerable (report zero findings instead)]")
    finding = {
        "title": title,
        "severity": severity,
        "evidence": _cap(args.get("evidence", ""), 2000),
        "remediation": _cap(args.get("remediation", ""), 1000),
        "target": ctx.target_host,
        "mode": ctx.mode,
        "source": "agent-report",
    }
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
    "http_request": h_http_request,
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
        out = HANDLERS[name](arguments or {}, ctx)
        if hasattr(ctx, "update_state"):
            ctx.update_state(name, arguments or {}, out)
        return out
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
