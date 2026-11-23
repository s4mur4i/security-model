"""Tests for SQLite FTS5 BM25 index, RRF fusion, and exact CVE-ID lookup."""
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "agent"))
sys.path.insert(0, os.path.join(REPO, "rag"))

import build_fts
import dispatch


def test_fts5_build_query_and_exact_cve_lookup(tmp_path):
    corpus = tmp_path / "cve_corpus.jsonl"
    docs = [
        {
            "id": "CVE-2021-44228",
            "type": "cve",
            "text": "CVE-2021-44228 Apache Log4j2 JNDI remote code execution (Log4Shell).",
            "metadata": {"cve": "CVE-2021-44228", "cvss": 10.0, "severity": "CRITICAL", "kev": True, "year": 2021},
        },
        {
            "id": "CVE-2017-5638",
            "type": "cve",
            "text": "CVE-2017-5638 Apache Struts2 Jakarta Multipart parser OGNL injection RCE.",
            "metadata": {"cve": "CVE-2017-5638", "cvss": 10.0, "severity": "CRITICAL", "kev": True, "year": 2017},
        },
        {
            "id": "CVE-2023-99999",
            "type": "cve",
            "text": "CVE-2023-99999 Minor info leak in ExampleWidget 1.2.",
            "metadata": {"cve": "CVE-2023-99999", "cvss": 4.3, "severity": "MEDIUM", "kev": False, "year": 2023},
        },
    ]
    with open(corpus, "w", encoding="utf-8") as fh:
        for d in docs:
            fh.write(json.dumps(d) + "\n")

    db = tmp_path / "fts.sqlite"
    added, skipped = build_fts.build_from_jsonl(str(corpus), str(db), "cve")
    assert added == 3 and skipped == 0

    # Idempotent re-run skips existing rows
    added2, skipped2 = build_fts.build_from_jsonl(str(corpus), str(db), "cve")
    assert added2 == 0 and skipped2 == 3

    # Lexical BM25 search
    rows = build_fts.query_fts(str(db), "cve", "Struts2 Jakarta Multipart", k=3)
    assert rows and rows[0][0] == "CVE-2017-5638"

    # KEV filter excludes non-KEV record
    kev_rows = build_fts.query_fts(str(db), "cve", "ExampleWidget", k=3, kev=True)
    assert kev_rows == []

    # Retriever exact CVE-ID fast path + FTS fallback (no Chroma dir needed!)
    retriever = dispatch.Retriever(chroma_dir=str(tmp_path / "no_chroma"), fts_db=str(db))
    exact = retriever.search("cve", "tell me about CVE-2021-44228", k=2, rerank=True)
    assert exact["ids"][0][0] == "CVE-2021-44228"

    # RRF fusion test
    dense_mock = {
        "ids": [["CVE-2023-99999", "CVE-2021-44228"]],
        "documents": [["doc3", "doc1"]],
        "metadatas": [[{"cvss": 4.3}, {"cvss": 10.0}]],
        "distances": [[0.2, 0.25]],
    }
    fts_mock = [("CVE-2021-44228", "doc1", {"cvss": 10.0}), ("CVE-2017-5638", "doc2", {"cvss": 10.0})]
    fused = dispatch._rrf_fuse(dense_mock, fts_mock, k=3)
    assert fused["ids"][0][0] == "CVE-2021-44228"
