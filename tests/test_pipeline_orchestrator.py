"""Tests for agent/pipeline.py — staged orchestrator, tool scoping, wall-clock, CLI & events."""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "agent"))

import candidates as C
import dispatch as D
import pipeline as PL
import verify as V


class FakeR:
    def search(self, coll, q, k=5, where=None, rerank=False):
        if "nginx" in q:
            return {
                "ids": [["CVE-2021-23017"]],
                "documents": [["nginx resolver vulnerability"]],
                "metadatas": [[{"severity": "HIGH", "cvss": 7.7, "has_detection": True}]],
            }
        return {"ids": [[]], "documents": [[]], "metadatas": [[]]}


def test_stage_prompt_omits_write_report():
    p = PL.render_stage_prompt([{"role": "user", "content": "scan"}], "Stage 1", PL.STAGE_ALLOWED_TOOLS["recon"])
    assert '"run_tool"' in p
    assert '"write_report"' not in p

    ctx = D.AgentContext(target_host="dev.example.internal", mode="active")
    res = PL._call_tool_scoped("write_report", {"title": "fake"}, ctx, PL.STAGE_ALLOWED_TOOLS["recon"], D.dispatch)
    assert res.startswith("[refused:")


def test_pipeline_runs_stages_emits_events_and_reports():
    events = []

    def gen(prompt, **k):
        return "done"

    def disp(name, args, ctx):
        if args.get("tool") == "nmap":
            return "80/tcp open http nginx 1.18.0"
        if args.get("tool") == "nuclei":
            return "[CVE-2021-23017] http://dev.example.internal"
        return "[no output]"

    rep = PL.run_pipeline(
        "dev.example.internal", "http://dev.example.internal", mode="active",
        generate_fn=gen, dispatch_fn=disp, retriever=FakeR(), persist=False,
        on_event=lambda k, p: events.append((k, p)),
    )
    assert rep["target"] == "dev.example.internal"
    assert rep["totals"]["candidates"] >= 1
    assert all(f["verdict"] in V.PIPELINE_VERDICTS for f in rep["findings"])
    ev_kinds = [k for k, _ in events]
    assert "stage_start" in ev_kinds and "candidates_extracted" in ev_kinds and "done" in ev_kinds


def test_pipeline_wall_clock_skips_remaining():
    rep = PL.run_pipeline(
        "dev.example.internal", "http://dev.example.internal", mode="safe",
        wall_clock_sec=0, generate_fn=lambda p, **k: "done",
        dispatch_fn=lambda n, a, c: "80/tcp open http nginx 1.18.0",
        retriever=FakeR(), persist=False,
    )
    assert rep["findings"] and all(f["verdict"] == V.SKIPPED for f in rep["findings"])


def test_pipeline_cli_smoke(monkeypatch, capsys):
    monkeypatch.setattr(
        PL, "run_pipeline",
        lambda *a, **k: {
            "target": "dev.example.internal", "mode": "safe", "summary": "",
            "totals": {"by_verdict": {}, "by_severity": {}, "candidates": 0}, "findings": [],
        },
    )
    PL._main(["--target", "dev.example.internal", "--url", "http://dev.example.internal", "--no-llm"])
    assert "No findings" in capsys.readouterr().out
