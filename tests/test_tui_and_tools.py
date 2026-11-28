"""Tests for terminal sanitizer, 70/30 TUI state reducer, chat.py helpers,
host-first + Docker fallback tools, and benchmark-to-training utilities."""
import json
import os
import sys
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "agent"))
sys.path.insert(0, os.path.join(REPO, "training", "scripts"))

import chat
import dispatch
import merge_and_export
from agent import runner
import sanitize
import tui


def test_sanitize_strips_ansi_osc_c1_and_bidi():
    dirty = "\x1b[31mRED\x1b[0m \x1b]8;;https://evil.test\x07click\x1b]8;;\x07 \u202espoof\x9b2J\rok\n\ttab"
    clean = sanitize.sanitize_untrusted(dirty)
    assert "\x1b" not in clean
    assert "\u202e" not in clean
    assert "\x9b" not in clean
    assert "\r" not in clean
    assert "[31m" not in clean
    assert "RED" in clean and "click" in clean and "\n\ttab" in clean


def test_tui_state_reducer_tracks_services_vulns_and_tasks():
    st = tui.TuiState(target="10.10.14.7", mode="safe")
    st.apply_event("stage_start", {"stage": "recon"})
    st.apply_event("service_detected", {"line": "80/tcp open http nginx 1.18.0"})
    st.apply_event("stage_done", {"stage": "recon"})
    st.apply_event("candidates_extracted", {
        "candidates": [{"id": "abc123", "kind": "cve", "title": "CVE-2021-23017", "severity": "high"}]
    })
    st.apply_event("candidate_testing", {"index": 1, "total": 1, "id": "abc123", "title": "CVE-2021-23017", "kind": "cve"})
    assert "CVE-2021-23017" in st.active_tool
    st.apply_event("candidate_verified", {
        "id": "abc123", "title": "CVE-2021-23017", "kind": "cve",
        "verdict": "confirmed_observed", "reason": "curated hit",
    })
    assert st.services == ["80/tcp open http nginx 1.18.0"]
    assert st.vulnerabilities[0]["verdict"] == "confirmed_observed"
    recon_task = next(t for t in st.tasks if t["id"] == "recon")
    assert recon_task["status"] == "done"


def test_chat_robust_parser_and_handle_command():
    # Handles missing closing </tool_call>
    broken = 'Think.\n<tool_call>{"name":"cve_lookup","arguments":{"query":"log4j"}}<tool_call>'
    parsed = chat.robust_parse_tool_call(broken)
    assert parsed == ("cve_lookup", {"query": "log4j"})

    ctx = dispatch.AgentContext()
    assert chat.handle_command("/target 10.10.14.7", ctx) is True
    assert ctx.target_host == "10.10.14.7"
    assert chat.handle_command("/mode active", ctx) is True
    assert ctx.mode == "active"


def test_host_first_then_docker_fallback_and_nuclei_template():
    ctx = dispatch.AgentContext(target_host="127.0.0.1", mode="safe")
    # Invalid template id refused
    assert dispatch.run_nuclei_template("http://127.0.0.1:8080", "bad;id", ctx).startswith("[refused:")
    # Off-scope URL refused
    assert dispatch.run_nuclei_template("http://evil.example/", "CVE-2021-44228", ctx).startswith("[refused:")
    # When host binary is missing and Docker is available -> calls run_host_fallback
    with mock.patch.object(dispatch.shutil, "which", return_value=None), \
         mock.patch.object(runner, "docker_available", return_value=True), \
         mock.patch.object(runner, "run_host_fallback", return_value="[docker-nmap-ok]") as fb:
        res = dispatch.dispatch("run_tool", {"tool": "nmap", "target": "127.0.0.1"}, ctx)
        assert res == "[docker-nmap-ok]"
        fb.assert_called_once()


def test_merge_modelfile_writer(tmp_path):
    p = merge_and_export.write_ollama_modelfile(str(tmp_path), "custom.gguf")
    txt = open(p, encoding="utf-8").read()
    assert "FROM ./custom.gguf" in txt and "<|im_end|>" in txt


def test_loop_robust_parse_and_tui_builder():
    import loop
    # Unclosed <tool_call> tag and bare JSON both parse cleanly
    assert loop.robust_parse_tool_call('<tool_call>{"name":"cve_lookup","arguments":{"query":"nginx"}}') == (
        "cve_lookup", {"query": "nginx"}
    )
    assert loop.robust_parse_tool_call('Check now {"name":"run_tool","arguments":{"tool":"httpx","target":"http://127.0.0.1"}}') == (
        "run_tool", {"tool": "httpx", "target": "http://127.0.0.1"}
    )
    if tui.has_textual():
        app = tui._build_textual_app(None, dispatch.AgentContext(target_host="127.0.0.1", mode="safe"), "transformers", "demo", True)
        app.stylesheet.add_source(app.CSS)
        app.stylesheet.parse()
        assert len(app.stylesheet.rules) >= 10
