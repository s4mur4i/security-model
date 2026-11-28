"""Tests for agent/report.py — code-emitted structured report & verdict routing."""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "agent"))

import candidates as C
from agent import report as R
import verify as V


def test_report_evidence_is_proof_artifact_only():
    c = C.make_candidate(
        C.KIND_CVE, "Log4Shell", "dev.example.internal", provenance="nmap: 8080 http",
        cve="CVE-2021-44228", severity="critical",
    )
    c.verdict, c.proof_artifact, c.verdict_reason = V.CONFIRMED_HARD, "nonce abc123 seen at sink", "oob"
    rep = R.build_report([c], "dev.example.internal", "active", summary="1 confirmed RCE.")
    f = rep["findings"][0]
    assert f["evidence"] == "nonce abc123 seen at sink"
    assert rep["totals"]["by_verdict"]["confirmed_hard"] == 1
    assert "CONFIRMED" in R.render_markdown(rep)


def test_report_renders_with_zero_findings():
    rep = R.build_report([], "dev.example.internal", "safe")
    assert rep["totals"]["candidates"] == 0 and "No findings" in R.render_markdown(rep)


def test_persist_routes_by_verdict(tmp_path):
    c1 = C.make_candidate(C.KIND_CVE, "x", "dev.example.internal", provenance="p", cve="CVE-1")
    c1.verdict, c1.proof_artifact = V.REFUTED, ""
    c2 = C.make_candidate(C.KIND_ENDPOINT, "y", "dev.example.internal", provenance="p2")
    c2.verdict, c2.proof_artifact = V.CONFIRMED_OBSERVED, "[core]"
    c3 = C.make_candidate(C.KIND_TLS, "z", "dev.example.internal", provenance="p3")
    c3.verdict, c3.proof_artifact = V.INCONCLUSIVE, ""
    rep = R.build_report([c1, c2, c3], "dev.example.internal", "active")
    md_path = R.persist_report(rep, str(tmp_path))
    assert os.path.exists(md_path)
    assert (tmp_path / "confirmed" / "findings.jsonl").exists()
    assert (tmp_path / "refuted" / "findings.jsonl").exists()
    assert (tmp_path / "inconclusive" / "findings.jsonl").exists()


def test_save_back_seam_is_noop():
    assert R.save_back_curated(C.make_candidate(C.KIND_CVE, "x", "t", provenance="p")) is None
