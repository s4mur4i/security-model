"""Tests for agent/proof_shapes.py — Tier-2 proof-shapes, signature registry,
safe-mode gates, baseline auth diff, and scope enforcement."""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "agent"))

import candidates as C
import dispatch
import proof_shapes as P


def _ctx(mode="active"):
    return dispatch.AgentContext(target_host="dev.example.internal", mode=mode)


def test_content_retrieval_uses_code_owned_signature():
    cand = C.make_candidate(C.KIND_ENDPOINT, ".git exposed", "dev.example.internal", provenance="nuclei: git-config")
    fetch = lambda url, **k: "[core]\nrepositoryformatversion = 0"
    proof = P.run_proof_shape(cand, _ctx("safe"), {"url": "http://dev.example.internal/.git/config"}, fetch=fetch)
    assert proof["signal"] == "observed" and "[core]" in proof["artifact"]


def test_content_retrieval_rejects_generic_model_expect():
    cand = C.make_candidate(C.KIND_MISCONFIG, "weird header", "dev.example.internal", provenance="p")
    fetch = lambda url, **k: "<html><body>200 OK nginx</body></html>"
    proof = P.run_proof_shape(cand, _ctx("safe"), {"url": "http://dev.example.internal/", "expect": "html"}, fetch=fetch)
    assert proof["signal"] is None and proof["reason"] == "no-valid-signature"


def test_oob_callback_safe_mode_and_unconfigured(monkeypatch):
    cand = C.make_candidate(C.KIND_CVE, "rce", "dev.example.internal", provenance="p", cve="CVE-2021-44228")
    # Safe mode must never attempt active OOB probe
    p_safe = P.run_proof_shape(cand, _ctx("safe"), {"url": "http://dev.example.internal/?cmd=id"}, fetch=lambda u, **k: "")
    assert p_safe["signal"] is None and p_safe["reason"] == "safe-mode"

    monkeypatch.delenv("AGENT_OOB_HOST", raising=False)
    p_unconf = P.run_proof_shape(cand, _ctx("active"), {"url": "http://dev.example.internal/?cmd=id"}, fetch=lambda u, **k: "")
    assert p_unconf["signal"] is None and p_unconf["reason"] == "oob-unconfigured"


def test_proof_shape_refuses_off_scope():
    cand = C.make_candidate(C.KIND_ENDPOINT, "x", "dev.example.internal", provenance="p")
    proof = P.run_proof_shape(
        cand, _ctx("active"),
        {"url": "http://evil.example/.git/config", "signature": "git_config"},
        fetch=lambda u, **k: "[core]\nrepositoryformatversion = 0",
    )
    assert proof["signal"] is None and proof["reason"] == "off-scope"


def test_tls_observe_uses_handshake_callback_not_model_params():
    cand = C.make_candidate(C.KIND_TLS, "tls check", "dev.example.internal", provenance="nmap: 443/tcp", port=443)
    # Even if a model injects cipher_seen in params, real handshake wins (strong TLS -> absent/refuted)
    p_strong = P.run_proof_shape(
        cand, _ctx("safe"),
        params={"cipher_seen": "TLS_RSA_WITH_RC4"},
        handshake_fn=lambda h, p: ("TLSv1.3", "TLS_AES_256_GCM_SHA384"),
    )
    assert p_strong["signal"] == "absent"

    p_weak = P.run_proof_shape(
        cand, _ctx("safe"),
        handshake_fn=lambda h, p: ("TLSv1.0", "TLS_RSA_WITH_RC4_128_SHA"),
    )
    assert p_weak["signal"] == "observed" and "RC4" in p_weak["artifact"]


def test_auth_attempt_requires_active_mode_and_baseline_diff():
    cand = C.make_candidate(C.KIND_DEFAULT_CRED, "admin login", "dev.example.internal", provenance="httpx: /login")
    p_safe = P.run_proof_shape(
        cand, _ctx("safe"),
        {"url": "http://dev.example.internal/login", "username": "admin", "password": "password"},
        fetch=lambda u, **k: "HTTP 302\nSet-Cookie: sid=1",
    )
    assert p_safe["signal"] is None and p_safe["reason"] == "safe-mode"

    # Soft-200 login page returns identical 200 for bad and candidate creds -> refuted (absent)
    p_soft = P.run_proof_shape(
        cand, _ctx("active"),
        {"url": "http://dev.example.internal/login", "username": "admin", "password": "password"},
        fetch=lambda u, **k: "HTTP 200\n\nWelcome to Login - Invalid credentials",
    )
    assert p_soft["signal"] == "absent"

    # Genuine auth yields 302 + Set-Cookie only for valid creds
    def _auth_fetch(u, body="", **k):
        if "admin" in (body or ""):
            return "HTTP 302\nSet-Cookie: session=abc\nLocation: /dashboard"
        return "HTTP 200\n\nInvalid credentials"

    p_ok = P.run_proof_shape(
        cand, _ctx("active"),
        {"url": "http://dev.example.internal/login", "username": "admin", "password": "password"},
        fetch=_auth_fetch,
    )
    assert p_ok["signal"] == "observed"
