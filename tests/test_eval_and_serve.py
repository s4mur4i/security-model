"""Tests for Phase 9 metrics merging and Phase 10 FastAPI serving endpoints."""
import json
import os
import sys
import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "eval"))
sys.path.insert(0, os.path.join(REPO, "rag"))

import build_fts
import run_eval


def test_eval_merge_results_preserves_other_tracks(tmp_path):
    mp = tmp_path / "metrics.json"
    mp.write_text(json.dumps({"retrieval": {"hybrid": {"recall@5": 0.435}}}), encoding="utf-8")

    merged = run_eval.merge_results(
        str(mp),
        {"planning": {"v4": {"valid_tool_call": 1.0, "recon_first": 1.0, "safe_restraint": 1.0}}},
        mode="planning",
    )
    assert merged["retrieval"]["hybrid"]["recall@5"] == 0.435
    assert merged["planning"]["v4"]["safe_restraint"] == 1.0
    assert len(merged["history"]) == 1

    # Second planning run merges new adapter without dropping v4
    merged2 = run_eval.merge_results(
        str(mp),
        {"planning": {"v5": {"valid_tool_call": 1.0, "recon_first": 1.0, "safe_restraint": 1.0}}},
        mode="planning",
    )
    assert "v4" in merged2["planning"] and "v5" in merged2["planning"]
    assert len(merged2["history"]) == 2


def test_serve_api_bind_guard_and_endpoints(tmp_path, monkeypatch):
    fastapi = pytest.importorskip("fastapi")
    from serve.api import main as api_main

    # Verify OpenAPI schema & route registration
    schema = api_main.app.openapi()
    for route in ("/health", "/rag/query", "/agent/scan", "/agent/scans/{job_id}",
                  "/feedback/pending", "/feedback/decide"):
        assert route in schema["paths"]

    # Bind security: refuse 0.0.0.0 without AGENT_API_KEY
    monkeypatch.delenv("AGENT_API_KEY", raising=False)
    api_main.check_bind_security("127.0.0.1")
    with pytest.raises(RuntimeError):
        api_main.check_bind_security("0.0.0.0")

    monkeypatch.setenv("AGENT_API_KEY", "secret-test-key")
    api_main.check_bind_security("0.0.0.0")

    # Auth dependency: rejects missing/wrong key, accepts Bearer or X-API-Key
    with pytest.raises(fastapi.HTTPException) as exc:
        api_main.require_auth(authorization=None, x_api_key=None)
    assert exc.value.status_code == 401
    api_main.require_auth(authorization="Bearer secret-test-key", x_api_key=None)
    api_main.require_auth(authorization=None, x_api_key="secret-test-key")

    # /health
    h = api_main.health()
    assert h["status"] == "ok"
    assert h["auth_enabled"] is True
    assert h["platform"]["os"] in ("darwin", "windows", "linux")

    # Wire temporary FTS5 index to /rag/query
    corpus = tmp_path / "cve.jsonl"
    corpus.write_text(json.dumps({
        "id": "CVE-2021-44228",
        "text": "CVE-2021-44228 Apache Log4j2 JNDI RCE",
        "metadata": {"cve": "CVE-2021-44228", "cvss": 10.0, "kev": True},
    }) + "\n", encoding="utf-8")
    db = tmp_path / "fts.sqlite"
    build_fts.build_from_jsonl(str(corpus), str(db), "cve")

    from dispatch import Retriever
    monkeypatch.setattr(api_main, "_RETRIEVER", Retriever(chroma_dir=str(tmp_path / "none"), fts_db=str(db)))

    r = api_main.rag_query(api_main.RagQueryRequest(query="CVE-2021-44228"))
    assert r["count"] == 1
    assert r["hits"][0]["id"] == "CVE-2021-44228"

    # /agent/scan rejects CIDR expansion
    with pytest.raises(fastapi.HTTPException) as exc2:
        api_main.start_scan(api_main.ScanRequest(target="10.0.0.0/24"))
    assert exc2.value.status_code == 400
