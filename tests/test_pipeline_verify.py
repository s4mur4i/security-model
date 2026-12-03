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


def test_stronger_proof_ranks_signals():
    assert V._stronger_proof({"signal": "absent"}, {"signal": "observed"})["signal"] == "observed"
    assert V._stronger_proof({"signal": "observed"}, {"signal": "hard"})["signal"] == "hard"
    assert V._stronger_proof({"signal": "hard"}, {"signal": "observed"})["signal"] == "hard"
    assert V._stronger_proof(None, {"signal": "absent"})["signal"] == "absent"
    assert V._stronger_proof({"signal": "absent"}, None)["signal"] == "absent"


def test_verify_candidate_second_angle_confirms_after_clean_detector(monkeypatch):
    """A clean (refuted) Tier-1 curated template must NOT short-circuit the
    Tier-2 proof-shape: both run and the stronger signal wins."""
    import proof_shapes as PS
    cand = C.make_candidate(
        C.KIND_ENDPOINT, ".git exposed", "dev.example.internal", provenance="nuclei: git-config",
        enrichment={"template_id": "git-config", "url": "http://dev.example.internal/.git/config"},
    )
    ctx = dispatch.AgentContext(target_host="dev.example.internal", mode="safe")
    # Tier-1 curated detector returns clean (no match)
    disp = lambda name, args, c: "[exit 0, no output]"
    # Tier-2 proof-shape confirms via a code-owned signature
    monkeypatch.setattr(
        PS, "run_proof_shape",
        lambda cand, ctx, **k: {"signal": "observed", "artifact": "[core] repositoryformatversion = 0", "reason": "matched"},
    )
    out = V.verify_candidate(cand, ctx, dispatch_fn=disp)
    assert out.verdict == V.CONFIRMED_OBSERVED and "[core]" in out.proof_artifact


def test_curated_detector_tries_all_templates_not_just_first():
    """One clean nuclei template must not mask a hit on a later template id."""
    cand = C.make_candidate(
        C.KIND_CVE, "CVE-2021-23017", "dev.example.internal", provenance="p", cve="CVE-2021-23017",
        enrichment={"nuclei_templates": ["clean-first", "cve-2021-23017"], "url": "http://dev.example.internal"},
    )
    ctx = dispatch.AgentContext(target_host="dev.example.internal", mode="safe")
    calls = []

    def disp(name, args, c):
        tid = args["template_id"]
        calls.append(tid)
        if tid == "clean-first":
            return "[exit 0, no output]"
        return "[cve-2021-23017] http://dev.example.internal vulnerable"

    out = V.verify_candidate(cand, ctx, dispatch_fn=disp)
    assert out.verdict == V.CONFIRMED_OBSERVED
    assert calls == ["clean-first", "cve-2021-23017"]
