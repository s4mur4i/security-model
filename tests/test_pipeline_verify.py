"""Tests for agent/verify.py pipeline verdict vocabulary & Tier-1 -> Tier-2 flow."""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "agent"))

import candidates as C
import dispatch
import verify as V


def test_classify_maps_signal_to_verdict():
    assert V.classify_from_proof("cve", {"signal": "hard", "artifact": "nonce@sink"})[0] == V.CONFIRMED_HARD
    assert V.classify_from_proof("endpoint", {"signal": "observed", "artifact": "[core] ref"})[0] == V.CONFIRMED_OBSERVED
    assert V.classify_from_proof("cve", {"signal": "absent", "artifact": ""})[0] == V.REFUTED
    assert V.classify_from_proof("tls", None)[0] == V.INCONCLUSIVE


def test_verify_candidate_prefers_targeted_curated_detector():
    cand = C.make_candidate(
        C.KIND_ENDPOINT, "git", "dev.example.internal", provenance="p",
        enrichment={"template_id": "git-config", "url": "http://dev.example.internal/.git/config"},
    )
    ctx = dispatch.AgentContext(target_host="dev.example.internal", mode="safe")
    disp = lambda name, args, c: "[git-config] http://dev.example.internal/.git/config"
    out = V.verify_candidate(cand, ctx, dispatch_fn=disp)
    assert out.verdict == V.CONFIRMED_OBSERVED and "git-config" in out.proof_artifact


def test_curated_detector_does_not_misattribute_unrelated_template():
    cand = C.make_candidate(
        C.KIND_CVE, "CVE-2021-23017", "dev.example.internal", provenance="p", cve="CVE-2021-23017",
        enrichment={"has_detection": True, "url": "http://dev.example.internal"},
    )
    ctx = dispatch.AgentContext(target_host="dev.example.internal", mode="safe")
    disp = lambda name, args, c: "[http-missing-security-headers] http://dev.example.internal"
    out = V.verify_candidate(cand, ctx, dispatch_fn=disp)
    assert out.verdict == V.REFUTED


def test_verify_candidate_falls_back_to_proof_shape_when_no_template():
    cand = C.make_candidate(C.KIND_TLS, "weak tls", "dev.example.internal", provenance="nmap: 443/tcp", port=443)
    ctx = dispatch.AgentContext(target_host="dev.example.internal", mode="safe")
    out = V.verify_candidate(
        cand, ctx,
        handshake_fn=lambda h, p: ("TLSv1.0", "TLS_RSA_WITH_RC4_128_SHA"),
    )
    assert out.verdict == V.CONFIRMED_OBSERVED and "RC4" in out.proof_artifact
