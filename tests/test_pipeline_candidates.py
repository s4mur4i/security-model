"""Tests for agent/candidates.py — typed Candidate records & grounded recon extraction."""
import os
import sys
import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "agent"))

import candidates as C


def test_make_candidate_requires_provenance():
    with pytest.raises(ValueError):
        C.make_candidate(C.KIND_CVE, "CVE-2021-44228 on nginx", "dev.example.internal", provenance="")
    with pytest.raises(ValueError):
        C.make_candidate(C.KIND_CVE, "CVE-2021-44228 on nginx", "dev.example.internal", provenance="   ")


def test_make_candidate_rejects_unknown_kind():
    with pytest.raises(ValueError):
        C.make_candidate("fantasy", "x", "dev.example.internal", provenance="nmap: 80/tcp")


def test_make_candidate_sets_stable_id_and_fields():
    a = C.make_candidate(
        C.KIND_CVE, "CVE-2021-44228 on nginx", "dev.example.internal",
        provenance="nmap: 80/tcp nginx 1.18", cve="CVE-2021-44228", port=80,
    )
    b = C.make_candidate(
        C.KIND_CVE, "CVE-2021-44228 on nginx", "dev.example.internal",
        provenance="different line", cve="CVE-2021-44228", port=80,
    )
    assert a.id == b.id and a.kind == "cve" and a.port == 80 and a.verdict is None


def test_extract_from_nmap_expands_filtered_cves_and_tls():
    nmap = "80/tcp open http nginx 1.18.0\n443/tcp open ssl/https nginx 1.18.0\n22/tcp open ssh OpenSSH 8.2"

    class FakeR:
        def search(self, coll, q, k=5, where=None, rerank=False):
            if "nginx" in q:
                return {
                    "ids": [["CVE-2021-23017", "CVE-2020-99999"]],
                    "documents": [["nginx resolver off-by-one", "completely unrelated foo product"]],
                    "metadatas": [[
                        {"cvss": 7.7, "severity": "HIGH", "has_detection": True},
                        {"cvss": 9.8, "severity": "CRITICAL", "has_detection": False},
                    ]],
                }
            return {"ids": [[]], "documents": [[]], "metadatas": [[]]}

    cands = C.extract_candidates(
        {"nmap": nmap, "httpx": "https://dev.example.internal/admin-login [200]"},
        "dev.example.internal",
        FakeR(),
    )
    cves = [c for c in cands if c.kind == C.KIND_CVE]
    # Product-filtered: nginx CVE kept, unrelated "foo product" dropped
    assert any(c.cve == "CVE-2021-23017" and c.service == "nginx" and "nginx 1.18" in c.provenance for c in cves)
    assert not any(c.cve == "CVE-2020-99999" for c in cves)
    # TLS and default_cred candidates extracted automatically
    assert any(c.kind == C.KIND_TLS for c in cands)
    assert any(c.kind == C.KIND_DEFAULT_CRED for c in cands)


def test_extract_empty_or_error_recon_yields_no_candidates():
    assert C.extract_candidates({"nmap": "", "httpx": "[no output]", "nuclei": "[refused: scope]"}, "dev.example.internal", None) == []


def test_dedup_collapses_identical_ids():
    a = C.make_candidate(C.KIND_CVE, "x", "t", provenance="p", cve="CVE-1")
    b = C.make_candidate(C.KIND_CVE, "x", "t", provenance="q", cve="CVE-1")
    assert len(C.dedup([a, b])) == 1
