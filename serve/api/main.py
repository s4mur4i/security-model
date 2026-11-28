#!/usr/bin/env python3
"""Phase 10 — FastAPI serving wrapper for the security agent, RAG, and feedback API.

Endpoints:
  GET  /health               platform auto-detection, backend, adapter, RAG status
  POST /rag/query            hybrid CVE / knowledge retrieval
  POST /agent/scan           queue an in-scope engagement (safe by default)
  GET  /agent/scans/{job_id} poll status + structured report
  GET  /feedback/pending     list findings awaiting human approval
  POST /feedback/decide      approve or reject a pending finding (human gate)

Security posture:
  * If AGENT_API_KEY is set, every non-/health endpoint requires
    `Authorization: Bearer <key>` or `X-API-Key: <key>`.
  * Refuses to start on a non-localhost bind address without AGENT_API_KEY
    (enforced in start_server() and scripts/phase10_serve.sh).
  * Strict single-host scope validation via agent.dispatch.canonical_host /
    AgentContext.scope_url before accepting any /agent/scan job.
"""
import hmac
import os
import secrets
import sys
import threading
import time
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AGENT_DIR = os.path.join(REPO_ROOT, "agent")
TRAIN_SCRIPTS = os.path.join(REPO_ROOT, "training", "scripts")
for p in (AGENT_DIR, TRAIN_SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

import approve_findings  # noqa: E402
from dispatch import AgentContext, CHROMA_DIR, FTS_DB, Retriever, canonical_host  # noqa: E402
from platform_env import platform_summary  # noqa: E402

app = FastAPI(
    title="Security Model Agent API",
    version="1.0.0",
    description="Local security LLM agent, hybrid RAG, and human-gated feedback API.",
)

_RETRIEVER: Optional[Retriever] = None
_LLM_CACHE: dict[tuple[str, bool], Any] = {}
_LLM_LOCK = threading.Lock()
_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()


def get_retriever() -> Retriever:
    global _RETRIEVER
    if _RETRIEVER is None:
        _RETRIEVER = Retriever(CHROMA_DIR, fts_db=FTS_DB)
    return _RETRIEVER


def get_cached_llm(backend: Optional[str], use_adapter: bool):
    """Reuse a resident LLM handle across /agent/scan jobs instead of reloading
    the base model + adapter weights per request."""
    import loop
    from platform_env import detect_inference_backend
    key = (backend or detect_inference_backend(), bool(use_adapter))
    with _LLM_LOCK:
        if key not in _LLM_CACHE:
            llm, _ = loop.load_model(use_adapter=key[1], backend=key[0])
            _LLM_CACHE[key] = llm
        return _LLM_CACHE[key]


def _current_adapter_name() -> str:
    cur = os.path.join(REPO_ROOT, "training", "checkpoints", "CURRENT")
    if os.path.exists(cur):
        try:
            name = open(cur, encoding="utf-8").read().strip()
            if name:
                return name
        except Exception:
            pass
    return "pentest-lora-v4"


def require_auth(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
):
    expected = os.environ.get("AGENT_API_KEY", "").strip()
    if not expected:
        return
    token = ""
    if x_api_key:
        token = x_api_key.strip()
    elif authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    if not token or not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


class RagQueryRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=500)
    collection: str = Field(default="cve", pattern="^(cve|knowledge)$")
    k: int = Field(default=5, ge=1, le=20)
    kev_only: bool = False
    rerank: bool = True


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=253)
    url: str = Field(default="", max_length=512)
    mode: str = Field(default="safe", pattern="^(safe|active)$")
    max_steps: int = Field(default=12, ge=1, le=30)
    use_adapter: bool = True
    pipeline: bool = False
    backend: Optional[str] = Field(default=None, pattern="^(mlx|transformers|ollama|openai_compat)$")


class DecisionRequest(BaseModel):
    finding_id: str = Field(..., min_length=6, max_length=32)
    verdict: str = Field(..., pattern="^(approve|reject)$")


@app.get("/health")
def health():
    return {
        "status": "ok",
        "platform": platform_summary(),
        "adapter": _current_adapter_name(),
        "rag": {
            "chroma_present": os.path.isdir(CHROMA_DIR),
            "fts_present": os.path.exists(FTS_DB),
        },
        "auth_enabled": bool(os.environ.get("AGENT_API_KEY", "").strip()),
    }


@app.post("/rag/query", dependencies=[Depends(require_auth)])
def rag_query(req: RagQueryRequest):
    r = get_retriever()
    where = {"kev": True} if (req.collection == "cve" and req.kev_only) else None
    try:
        res = r.search(req.collection, req.query, k=req.k, where=where, rerank=req.rerank)
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"RAG store unavailable: {e}")
    ids = res.get("ids", [[]])[0]
    docs = res.get("documents", [[]])[0]
    metas = res.get("metadatas", [[]])[0]
    dists = res.get("distances", [[]])[0]
    hits = [
        {"id": cid, "metadata": meta, "distance": dist, "snippet": " ".join(doc.split())[:400]}
        for cid, doc, meta, dist in zip(ids, docs, metas, dists)
    ]
    return {"collection": req.collection, "query": req.query, "count": len(hits), "hits": hits}


def _run_scan_worker(job_id: str, host: str, url: str, req: ScanRequest):
    with _JOBS_LOCK:
        _JOBS[job_id]["status"] = "running"
        _JOBS[job_id]["started_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        llm = get_cached_llm(req.backend, req.use_adapter)
        if req.pipeline:
            import pipeline as PL
            rep = PL.run_pipeline(
                host, url, mode=req.mode, llm=llm, persist=True,
            )
            payload = {"report": rep, "stop_reason": "pipeline_complete"}
        else:
            import loop
            res = loop.run_engagement(
                host,
                url,
                mode=req.mode,
                max_steps=req.max_steps,
                use_adapter=req.use_adapter,
                backend=req.backend,
                llm=llm,
                quiet=True,
            )
            payload = {
                "report": res.get("report"),
                "stop_reason": res.get("stop_reason"),
                "steps": res.get("steps"),
                "elapsed_sec": res.get("elapsed_sec"),
            }
        with _JOBS_LOCK:
            _JOBS[job_id]["status"] = "completed"
            _JOBS[job_id].update(payload)
            _JOBS[job_id]["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    except Exception as e:
        with _JOBS_LOCK:
            _JOBS[job_id]["status"] = "failed"
            _JOBS[job_id]["error"] = str(e)
            _JOBS[job_id]["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


@app.post("/agent/scan", dependencies=[Depends(require_auth)])
def start_scan(req: ScanRequest):
    host = canonical_host(req.target)
    if host is None:
        raise HTTPException(status_code=400, detail=f"Invalid single-host target: '{req.target}'")
    raw_url = req.url.strip() or f"http://{host}:8080"
    ctx = AgentContext(target_host=host, mode=req.mode)
    scoped_url = ctx.scope_url(raw_url)
    if scoped_url is None:
        raise HTTPException(status_code=400, detail=f"URL '{raw_url}' is outside single-host scope '{host}'")

    job_id = "scan-" + secrets.token_hex(8)
    job = {
        "job_id": job_id,
        "target": host,
        "url": scoped_url,
        "mode": req.mode,
        "status": "queued",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with _JOBS_LOCK:
        _JOBS[job_id] = job
    t = threading.Thread(target=_run_scan_worker, args=(job_id, host, scoped_url, req), daemon=True)
    t.start()
    return job


@app.get("/agent/scans/{job_id}", dependencies=[Depends(require_auth)])
def get_scan(job_id: str):
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    return job


@app.get("/feedback/pending", dependencies=[Depends(require_auth)])
def feedback_pending():
    done = approve_findings.decided_ids()
    seen = set()
    items = []
    for f in approve_findings._load_jsonl(approve_findings.NEEDS_REVIEW):
        fid = approve_findings.finding_id(f)
        if fid in done or fid in seen:
            continue
        seen.add(fid)
        items.append({"id": fid, **f})
    return {"count": len(items), "pending": items}


@app.post("/feedback/decide", dependencies=[Depends(require_auth)])
def feedback_decide(req: DecisionRequest):
    match = next(
        (f for f in approve_findings._load_jsonl(approve_findings.NEEDS_REVIEW)
         if approve_findings.finding_id(f) == req.finding_id),
        None,
    )
    if match is None:
        raise HTTPException(status_code=404, detail=f"No pending finding with id '{req.finding_id}'")
    done = approve_findings.decided_ids()
    if req.finding_id in done:
        return {"id": req.finding_id, "verdict": done[req.finding_id], "already_decided": True}
    os.makedirs(os.path.dirname(approve_findings.DECISIONS), exist_ok=True)
    rec = {
        "id": req.finding_id,
        "verdict": req.verdict,
        "title": match.get("title", ""),
        "target": match.get("target", ""),
        "decided": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(approve_findings.DECISIONS, "a", encoding="utf-8") as fh:
        import json
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return {"recorded": rec}


def check_bind_security(host: str):
    """Refuse non-localhost binding unless AGENT_API_KEY is configured."""
    local_hosts = {"127.0.0.1", "localhost", "::1"}
    if host not in local_hosts and not os.environ.get("AGENT_API_KEY", "").strip():
        raise RuntimeError(
            f"Refusing to bind to '{host}' without AGENT_API_KEY set. "
            f"Either bind to 127.0.0.1 or export AGENT_API_KEY."
        )


if __name__ == "__main__":
    import uvicorn
    host = os.environ.get("SERVE_HOST", "127.0.0.1")
    port = int(os.environ.get("SERVE_PORT", "8000"))
    check_bind_security(host)
    uvicorn.run(app, host=host, port=port)
