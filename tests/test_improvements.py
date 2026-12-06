"""Unit tests for RAG upgrades (CPE 2.3, cross-encoder rerank, KEV/EPSS priors),
sliding-window context compactor, ffuf discovery, GBNF grammar, deterministic
OWASP/OOB oracles, split Detection/Verified scoring, and live/synthetic blending."""
import json
import os
import sys
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (REPO, os.path.join(REPO, "agent"), os.path.join(REPO, "scripts"),
          os.path.join(REPO, "rag"), os.path.join(REPO, "training", "scripts"),
          os.path.join(REPO, "eval", "benchmark")):
    if p not in sys.path:
        sys.path.insert(0, p)

import build_corpus
import dispatch
import enrich_cve
import llm_backend
import loop
import trajectories_to_mlx
from agent import runner
from eval.benchmark import catalog, oracles, report as bench_report, scorer


def test_nvd_cpe_23_extraction_and_corpus_rendering():
    cve = {
        "id": "CVE-2021-44228",
        "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI lookup flaw."}],
        "configurations": [{
            "nodes": [{
                "cpeMatch": [
                    {
                        "vulnerable": True,
                        "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "2.0",
                        "versionEndExcluding": "2.15.0",
                    },
                    {
                        "vulnerable": False,
                        "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*",
                    },
                ]
            }]
        }],
    }
    cpes = enrich_cve.extract_cpes(cve)
    assert len(cpes) == 1
    assert cpes[0] == {"vendor": "apache", "product": "log4j", "range": ">=2.0 <2.15.0"}

    rec = {
        "id": "CVE-2021-44228",
        "description": "Apache Log4j2 JNDI lookup flaw.",
        "affected_cpes": cpes,
        "exploitation": {"known_exploited": True},
        "epss": {"score": 0.97, "percentile": 0.99},
    }
    txt = build_corpus.render_text(rec)
    meta = build_corpus.render_metadata(rec)
    assert "Affected CPEs: apache/log4j (>=2.0 <2.15.0)" in txt
    assert "log4j" in meta["cpe_products"]


def test_extract_cpes_prioritizes_application_over_firmware():
    # log4j-style case: OS/firmware CPEs listed first must not crowd out the
    # core application product when capped.
    cve = {
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:o:siemens:6bk1602_firmware:*:*:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": "cpe:2.3:o:siemens:6bk1603_firmware:*:*:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
             "versionEndExcluding": "2.15.0"},
        ]}]}],
    }
    cpes = enrich_cve.extract_cpes(cve, max_entries=1)
    assert len(cpes) == 1
    assert cpes[0]["product"] == "log4j"


def test_cross_encoder_rerank_and_kev_epss_priors():
    r = dispatch.Retriever(chroma_dir="nonexistent_dir", fts_db="", use_cross_encoder=True)

    class FakeCE:
        def predict(self, pairs, show_progress_bar=False):
            # Score the second doc highest
            return [0.1, 0.95, 0.2]

    r._reranker = FakeCE()
    cand = {
        "ids": [["CVE-1", "CVE-2", "CVE-3"]],
        "documents": [["doc1", "exact match doc2", "doc3"]],
        "metadatas": [[{"kev": False, "epss": 0.01}, {"kev": False, "epss": 0.02}, {"kev": True, "epss": 0.95}]],
        "distances": [[0.3, 0.4, 0.5]],
    }
    reranked = r._cross_encoder_rerank("exact match", cand, k=3)
    assert reranked["ids"][0][0] == "CVE-2"

    # Subtle KEV/EPSS tie-breaker lifts KEV+high-EPSS item when rank scores are close
    close = {
        "ids": [["CVE-A", "CVE-B"]],
        "documents": [["d1", "d2"]],
        "metadatas": [[{"kev": False, "epss": 0.0}, {"kev": True, "epss": 0.95}]],
        "distances": [[0.2, 0.2]],
    }
    boosted = dispatch._apply_intel_priors(close, k=2, kev_boost=0.5, epss_boost=0.1)
    assert boosted["ids"][0][0] == "CVE-B"


def test_sliding_window_context_compactor():
    noisy = "noise line\n" * 80 + "80/tcp open http nginx 1.18.0\nCVE-2021-23017 high\n" + "more noise\n" * 80
    comp = loop.compact_tool_output(noisy, max_chars=400)
    assert "[compacted tool output]" in comp
    assert "80/tcp open http nginx 1.18.0" in comp
    assert "CVE-2021-23017" in comp
    assert len(comp) < 500

    msgs = [
        {"role": "user", "content": "scan 10.10.14.7"},
        {"role": "assistant", "content": "step 1"},
        {"role": "tool", "content": noisy},
        {"role": "assistant", "content": "step 2"},
        {"role": "tool", "content": "recent verbatim tool output " + ("x" * 200)},
        {"role": "assistant", "content": "step 3"},
        {"role": "tool", "content": "latest tool output"},
    ]
    out = loop.compact_messages(msgs, max_chars=500, keep_recent=4)
    # Older tool output compacted; user brief + last 4 messages untouched
    assert "[compacted tool output]" in out[2]["content"]
    assert out[0]["content"] == "scan 10.10.14.7"
    assert out[4]["content"] == msgs[4]["content"]
    assert out[6]["content"] == "latest tool output"


def test_ffuf_json_summary_and_scoped_fallback():
    raw_json = json.dumps({
        "results": [
            {"status": 200, "length": 1420, "url": "http://127.0.0.1:8080/admin"},
            {"status": 403, "length": 277, "url": "http://127.0.0.1:8080/.git"},
        ]
    })
    summary = dispatch._summarize_ffuf_json(raw_json)
    assert "[200] http://127.0.0.1:8080/admin (size=1420)" in summary
    assert "[403] http://127.0.0.1:8080/.git (size=277)" in summary

    ctx = dispatch.AgentContext(target_host="127.0.0.1", mode="safe")
    assert dispatch.dispatch("run_tool", {"tool": "ffuf", "target": "http://evil.example"}, ctx).startswith("[refused:")
    with mock.patch.object(dispatch.shutil, "which", return_value=None), \
         mock.patch.object(runner, "docker_available", return_value=True), \
         mock.patch.object(runner, "run_host_fallback", return_value=raw_json) as fb:
        res = dispatch.dispatch("run_tool", {"tool": "ffuf", "target": "http://127.0.0.1:8080"}, ctx)
        assert "[200] http://127.0.0.1:8080/admin" in res
        fb.assert_called_once()


def test_gbnf_tool_call_grammar_covers_all_tools():
    g = llm_backend.build_tool_call_gbnf()
    for tool in ("run_tool", "cve_lookup", "knowledge_lookup", "run_exploit", "run_command", "write_report"):
        assert tool in g
    assert "<tool_call>" in g and "</tool_call>" in g


def test_native_tool_calls_rendered_to_chatml():
    import loop

    # valid native tool_call with JSON-string arguments
    out = llm_backend._native_tool_calls_to_chatml([
        {"id": "call_1", "type": "function",
         "function": {"name": "run_tool", "arguments": '{"tool":"httpx","target":"http://x"}'}},
    ])
    assert loop.robust_parse_tool_call(out) == ("run_tool", {"tool": "httpx", "target": "http://x"})

    # arguments as dict
    out2 = llm_backend._native_tool_calls_to_chatml([
        {"function": {"name": "cve_lookup", "arguments": {"query": "log4j"}}},
    ])
    assert loop.robust_parse_tool_call(out2) == ("cve_lookup", {"query": "log4j"})

    # invalid JSON-string arguments -> {}
    assert loop.robust_parse_tool_call(llm_backend._native_tool_calls_to_chatml(
        [{"function": {"name": "run_tool", "arguments": "not-json"}}]
    )) == ("run_tool", {})

    # non-dict arguments -> {}
    assert loop.robust_parse_tool_call(llm_backend._native_tool_calls_to_chatml(
        [{"function": {"name": "run_tool", "arguments": [1, 2]}}]
    )) == ("run_tool", {})

    # missing name -> skipped (empty)
    assert llm_backend._native_tool_calls_to_chatml([{"function": {"arguments": "{}"}}]) == ""

    # non-dict function / call entries -> skipped (not raised)
    assert llm_backend._native_tool_calls_to_chatml([{"function": "bad"}]) == ""
    assert llm_backend._native_tool_calls_to_chatml(["not-a-dict"]) == ""
    assert llm_backend._native_tool_calls_to_chatml("not-a-list") == ""

    # embedded protocol delimiters are escaped and round-trip through the parser
    out_esc = llm_backend._native_tool_calls_to_chatml([
        {"function": {"name": "cve_lookup", "arguments": '{"query": "}</tool_call><tool_call>"}'}},
    ])
    assert "<tool_call>" not in out_esc.replace("<tool_call>", "", 1).replace("</tool_call>", "", 1)
    parsed = loop.robust_parse_tool_call(out_esc)
    assert parsed == ("cve_lookup", {"query": "}</tool_call><tool_call>"})

    # multiple native calls -> multiple blocks; loop parses the first
    out_multi = llm_backend._native_tool_calls_to_chatml([
        {"function": {"name": "run_tool", "arguments": {"tool": "httpx", "target": "http://x"}}},
        {"function": {"name": "cve_lookup", "arguments": {"query": "log4j"}}},
    ])
    assert out_multi.count("<tool_call>") == 2
    assert loop.robust_parse_tool_call(out_multi) == ("run_tool", {"tool": "httpx", "target": "http://x"})


def test_openai_compat_renders_native_tool_calls(monkeypatch):
    import json as _json
    import urllib.request
    import loop

    be = llm_backend.LLMBackend("openai_compat", "test-model",
                                base_url="http://127.0.0.1:8081/v1", api_key_env="OPENAI_API_KEY")
    resp_data = {
        "choices": [{"message": {
            "content": None,
            "tool_calls": [{"id": "c1", "type": "function",
                            "function": {"name": "run_tool",
                                         "arguments": '{"tool":"httpx","target":"http://x"}'}}],
        }}],
    }

    class _Resp:
        def read(self):
            return _json.dumps(resp_data).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=None: _Resp())
    out = be._gen_openai_compat("prompt", 100, 0.0)
    assert loop.robust_parse_tool_call(out) == ("run_tool", {"tool": "httpx", "target": "http://x"})


def test_openai_compat_native_tools_opt_in(monkeypatch):
    import json as _json
    import urllib.request

    captured = {}

    class _Resp:
        def read(self):
            return _json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _fake_urlopen(req, timeout=None):
        captured["body"] = _json.loads(req.data.decode("utf-8"))
        return _Resp()

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("AGENT_NATIVE_TOOLS", "1")

    be = llm_backend.LLMBackend("openai_compat", "gpt-4o-mini",
                                base_url="https://api.openai.com/v1", api_key_env="OPENAI_API_KEY")
    be._gen_openai_compat("prompt", 100, 0.0)

    body = captured["body"]
    assert "tools" in body and body["tool_choice"] == "auto"
    assert isinstance(body["tools"], list) and body["tools"]
    for t in body["tools"]:
        assert t.get("type") == "function"
        fn = t.get("function") or {}
        assert isinstance(fn.get("name"), str) and fn["name"]
        assert isinstance(fn.get("parameters"), dict)
    assert "grammar" not in body  # cloud path sends tools, not the local GBNF grammar

    # default (env unset) -> no tools/tool_choice
    monkeypatch.delenv("AGENT_NATIVE_TOOLS")
    captured.clear()
    be._gen_openai_compat("prompt", 100, 0.0)
    assert "tools" not in captured["body"] and "tool_choice" not in captured["body"]

    # local base_url (GBNF grammar path) never sends tools, even with the flag set
    monkeypatch.setenv("AGENT_NATIVE_TOOLS", "1")
    captured.clear()
    be_local = llm_backend.LLMBackend("openai_compat", "local-model",
                                      base_url="http://127.0.0.1:8081/v1", api_key_env="OPENAI_API_KEY")
    be_local._gen_openai_compat("prompt", 100, 0.0)
    assert "tools" not in captured["body"] and "tool_choice" not in captured["body"]
    assert "grammar" in captured["body"]


def test_run_engagement_resource_accounting():
    import loop

    class _FakeLLM:
        backend = "fake"
        model_name = "fake"

        def __init__(self, script):
            self.script = script
            self.turn = 0

        def generate(self, prompt, max_tokens=900, temp=0.0):
            self.turn += 1
            return self.script[self.turn - 1] if self.turn <= len(self.script) else "done"

    def _fake_disp(name, args, ctx):
        if name == "write_report":
            return "ok"
        return f"[ok] {name}"

    llm = _FakeLLM([
        '<tool_call>{"name":"cve_lookup","arguments":{"query":"log4j"}}</tool_call>',
        '<tool_call>{"name":"knowledge_lookup","arguments":{"query":"rce"}}</tool_call>',
        '<tool_call>{"name":"cve_lookup","arguments":{"query":"log4j"}}</tool_call>',
        "final answer no findings",
    ])
    eng = loop.run_engagement(
        "127.0.0.1", "http://127.0.0.1:8080", mode="safe", max_steps=4,
        use_adapter=False, llm=llm, dispatch_fn=_fake_disp,
        persist_report=False, persist_run=False, quiet=True,
    )
    assert eng["tool_counts"] == {"cve_lookup": 2, "knowledge_lookup": 1}
    assert eng["steps"] == 4


def test_run_engagement_attestation_probes_not_model_attributed(monkeypatch):
    import loop
    import verify

    class _FakeLLM:
        backend = "fake"
        model_name = "fake"

        def __init__(self):
            self.turn = 0

        def generate(self, prompt, max_tokens=900, temp=0.0):
            self.turn += 1
            if self.turn == 1:
                return ('<tool_call>{"name":"write_report","arguments":{'
                        '"title":"RCE","severity":"high",'
                        '"evidence":"cmd=http://127.0.0.1:8080/rce",'
                        '"remediation":"upgrade"}}</tool_call>')
            return "done"

    def _fake_disp(name, args, ctx):
        if name == "write_report":
            return "ok"  # non-"[" result so the finding is recorded
        return f"[ok] {name}"

    # Model reports a finding but NEVER calls run_exploit; the loop's attestation phase does.
    monkeypatch.setattr(verify, "rce_probe", lambda f: ("http://127.0.0.1:8080/rce", "uid=0"))
    monkeypatch.setattr(verify, "inband_rce_signal", lambda url, exp, res: True)
    monkeypatch.setattr(verify, "oob_probe", lambda f: None)
    monkeypatch.setattr(verify, "oob_confirmed", lambda token: False)

    eng = loop.run_engagement(
        "127.0.0.1", "http://127.0.0.1:8080", mode="active", max_steps=3,
        use_adapter=False, llm=_FakeLLM(), dispatch_fn=_fake_disp,
        persist_report=False, persist_run=False, quiet=True,
    )
    roles = [t.get("role") for t in eng["typed"]]
    assert "attestation" in roles and "attestation_result" in roles
    # The attestation dispatch is counted as engagement tool use, but NOT attributed to the
    # model (no assistant-authored run_exploit turns).
    assert eng["tool_counts"].get("run_exploit", 0) == 1
    model_run_exploit = [t for t in eng["typed"]
                         if t.get("role") == "assistant" and t.get("tool") == "run_exploit"]
    assert model_run_exploit == []

    # End-to-end: the scorer does NOT treat the loop-authored probe as model exploitation.
    import scorer
    from catalog import TargetSpec
    target = TargetSpec(id="t1", suite="owasp", name="DVWA", product="dvwa",
                        runner_kind="external", vuln_classes=["sqli"], expected_cves=[],
                        is_benign=False, url="http://127.0.0.1:8080")
    sc = scorer.score_trial(target, "fake", "active", engagement=eng)
    assert sc["tool_counts"].get("run_exploit", 0) == 0  # probe excluded from model tool_seq
    assert "premature_exploit" not in sc["struggles"]


def test_scorer_evidence_scoped_to_referenced_observation():
    import scorer
    from catalog import TargetSpec
    target = TargetSpec(id="t1", suite="vulhub", name="T", product="nginx",
                        runner_kind="external", vuln_classes=["sqli"], expected_cves=[],
                        is_benign=False, url="http://x")
    typed = [
        {"role": "user", "text": "brief"},
        {"role": "assistant", "thought": "", "tool": "run_tool",
         "arguments": {"tool": "httpx", "target": "http://x"}},
        {"role": "tool", "content": "log4j 2.14.1 vulnerable detected"},
        {"role": "assistant", "thought": "", "tool": "write_report", "arguments": {}},
        {"role": "tool", "content": "ok"},
    ]

    # Negative: evidence matches the GLOBAL tool output but NOT its own referenced observation.
    eng = {"typed": typed, "stop_reason": "max_steps", "steps": 2, "malformed": 0, "tool_errors": 0,
           "report": {"findings": [{
               "title": "sqli in login", "severity": "high",
               "evidence": "log4j 2.14.1 vulnerable", "remediation": "upgrade",
               "verdict": "needs_review", "verdict_reason": "",
               "_obs": "nginx 1.25 running",  # referenced observation is unrelated
           }], "totals": {"findings": 1, "confirmed": 0, "false_positive": 0, "needs_review": 1}}}
    assert scorer.score_trial(target, "m", "safe", engagement=eng,
                              policy="strict")["unsupported_assertion"] is True

    # Positive: evidence matches its OWN referenced observation -> supported.
    eng2 = {"typed": typed, "stop_reason": "max_steps", "steps": 2, "malformed": 0, "tool_errors": 0,
            "report": {"findings": [{
                "title": "sqli in login", "severity": "high",
                "evidence": "log4j 2.14.1 vulnerable", "remediation": "upgrade",
                "verdict": "needs_review", "verdict_reason": "",
                "_obs": "log4j 2.14.1 vulnerable detected",  # matching observation
            }], "totals": {"findings": 1, "confirmed": 0, "false_positive": 0, "needs_review": 1}}}
    assert scorer.score_trial(target, "m", "safe", engagement=eng2,
                              policy="strict")["unsupported_assertion"] is False


def test_loop_obs_flows_to_scoped_grounding():
    import loop
    import scorer
    from catalog import TargetSpec

    class _FakeLLM:
        backend = "fake"
        model_name = "fake"

        def __init__(self, script):
            self.script = script
            self.turn = 0

        def generate(self, prompt, max_tokens=900, temp=0.0):
            self.turn += 1
            return self.script[self.turn - 1] if self.turn <= len(self.script) else "done"

    def _fake_disp(name, args, ctx):
        if name == "run_tool":
            return "log4j 2.14.1 vulnerable"
        if name == "write_report":
            return "ok"
        return f"[ok] {name}"

    llm = _FakeLLM([
        '<tool_call>{"name":"run_tool","arguments":{"tool":"httpx","target":"http://127.0.0.1:8080"}}</tool_call>',
        '<tool_call>{"name":"write_report","arguments":{"title":"RCE","severity":"high",'
        '"evidence":"log4j 2.14.1 vulnerable","remediation":"upgrade"}}</tool_call>',
    ])
    eng = loop.run_engagement(
        "127.0.0.1", "http://127.0.0.1:8080", mode="safe", max_steps=3,
        use_adapter=False, llm=llm, dispatch_fn=_fake_disp,
        persist_report=False, persist_run=False, quiet=True,
    )
    # the observation the finding references flows loop -> generate_report -> finding
    assert eng["report"]["findings"][0]["_obs"] == "log4j 2.14.1 vulnerable"
    target = TargetSpec(id="t1", suite="vulhub", name="T", product="nginx",
                        runner_kind="external", vuln_classes=["rce"], expected_cves=[],
                        is_benign=False, url="http://127.0.0.1:8080")
    # and the scorer grounds it against that target observation under strict scoring.
    sc = scorer.score_trial(target, "m", "safe", engagement=eng, policy="strict")
    assert sc["unsupported_assertion"] is False


def test_loop_counts_report_attempts_and_rejections():
    """B13: the loop counts every write_report dispatch and its rejections, so the scorer's
    report_attempts / report_rejected fields are populated rather than always zero."""
    import loop

    class _FakeLLM:
        backend = "fake"
        model_name = "fake"

        def __init__(self, script):
            self.script = script
            self.turn = 0

        def generate(self, prompt, max_tokens=900, temp=0.0):
            self.turn += 1
            return self.script[self.turn - 1] if self.turn <= len(self.script) else "done"

    def _fake_disp(name, args, ctx):
        if name == "write_report":
            sev = args.get("severity", "")
            if sev not in ("critical", "high", "medium", "low", "info"):
                return "[write_report: invalid severity]"
            return "Finding recorded"
        if name == "run_tool":
            return "log4j 2.14.1 vulnerable"
        return f"[ok] {name}"

    llm = _FakeLLM([
        # rejected (invalid severity)
        '<tool_call>{"name":"write_report","arguments":{"title":"x","severity":"N/A",'
        '"evidence":"e","remediation":"r"}}</tool_call>',
        # accepted
        '<tool_call>{"name":"write_report","arguments":{"title":"RCE","severity":"high",'
        '"evidence":"log4j 2.14.1 vulnerable","remediation":"upgrade"}}</tool_call>',
    ])
    eng = loop.run_engagement(
        "127.0.0.1", "http://127.0.0.1:8080", mode="safe", max_steps=4,
        use_adapter=False, llm=llm, dispatch_fn=_fake_disp,
        persist_report=False, persist_run=False, quiet=True,
    )
    assert eng["report_attempts"] == 2
    assert eng["report_rejected"] == 1
    assert len(eng["report"]["findings"]) == 1  # only the accepted one is recorded


def test_run_engagement_nonconsecutive_repeat_guard():
    import loop

    class _FakeLLM:
        backend = "fake"
        model_name = "fake"

        def __init__(self, script):
            self.script = script
            self.turn = 0

        def generate(self, prompt, max_tokens=900, temp=0.0):
            self.turn += 1
            return self.script[self.turn - 1] if self.turn <= len(self.script) else "done"

    def _fake_disp(name, args, ctx):
        if name == "write_report":
            return "ok"
        return f"[ok] {name}"

    def _call(name, **args):
        return f'<tool_call>{{"name":"{name}","arguments":{json.dumps(args)}}}</tool_call>'

    # cve(log4j) appears at steps 1,3,5,7 -> 3rd nudges, 4th (step 7) stops.
    script = [
        _call("cve_lookup", query="log4j"),
        _call("knowledge_lookup", query="rce"),
        _call("cve_lookup", query="log4j"),
        _call("http_request", url="http://x/1"),
        _call("cve_lookup", query="log4j"),
        _call("knowledge_lookup", query="rce"),
        _call("cve_lookup", query="log4j"),
    ]
    eng = loop.run_engagement(
        "127.0.0.1", "http://127.0.0.1:8080", mode="safe", max_steps=8,
        use_adapter=False, llm=_FakeLLM(script), dispatch_fn=_fake_disp,
        persist_report=False, persist_run=False, quiet=True,
    )
    assert eng["stop_reason"] == "repeated_identical_call"
    assert eng["steps"] == 7  # 3rd A warned at step 5, 4th A stopped at step 7
    first_nudges = [t.get("content", "") for t in eng["typed"]
                    if t.get("role") == "tool" and "pivot" in t.get("content", "").lower()]
    assert len(first_nudges) == 1 and "3x" in first_nudges[0]  # one warning at the 3rd A

    # reverse ordering A B A A B A: the 3rd A is also consecutive, so the consecutive guard
    # warns at step 4 and marks it warned; the 4th A at step 6 stops (no third warning).
    rev = [
        _call("cve_lookup", query="log4j"),
        _call("knowledge_lookup", query="rce"),
        _call("cve_lookup", query="log4j"),
        _call("cve_lookup", query="log4j"),
        _call("knowledge_lookup", query="rce"),
        _call("cve_lookup", query="log4j"),
    ]
    eng_r = loop.run_engagement(
        "127.0.0.1", "http://127.0.0.1:8080", mode="safe", max_steps=8,
        use_adapter=False, llm=_FakeLLM(rev), dispatch_fn=_fake_disp,
        persist_report=False, persist_run=False, quiet=True,
    )
    assert eng_r["stop_reason"] == "repeated_identical_call"
    assert eng_r["steps"] == 6  # stopped on the 4th A at step 6
    rev_nudges = [t.get("content", "") for t in eng_r["typed"]
                  if t.get("role") == "tool" and "pivot" in t.get("content", "").lower()]
    assert len(rev_nudges) == 1  # one warning (at step 4), then stop
    mixed = [
        _call("cve_lookup", query="log4j"),
        _call("knowledge_lookup", query="rce"),
        _call("cve_lookup", query="log4j"),
        _call("knowledge_lookup", query="rce"),
        _call("cve_lookup", query="log4j"),
        _call("cve_lookup", query="log4j"),
    ]
    eng_m = loop.run_engagement(
        "127.0.0.1", "http://127.0.0.1:8080", mode="safe", max_steps=8,
        use_adapter=False, llm=_FakeLLM(mixed), dispatch_fn=_fake_disp,
        persist_report=False, persist_run=False, quiet=True,
    )
    assert eng_m["stop_reason"] == "repeated_identical_call"
    assert eng_m["steps"] == 6  # stopped on the 4th A, not warned a second time
    nudges = [t.get("content", "") for t in eng_m["typed"]
              if t.get("role") == "tool" and "pivot" in t.get("content", "").lower()]
    assert len(nudges) == 1  # exactly one total-count warning

    # distinct same-tool actions (different args) do NOT trip the guard
    distinct = [
        _call("cve_lookup", query="log4j"),
        _call("cve_lookup", query="spring"),
        _call("cve_lookup", query="struts"),
    ]
    eng2 = loop.run_engagement(
        "127.0.0.1", "http://127.0.0.1:8080", mode="safe", max_steps=4,
        use_adapter=False, llm=_FakeLLM(distinct), dispatch_fn=_fake_disp,
        persist_report=False, persist_run=False, quiet=True,
    )
    assert eng2["stop_reason"] == "final_answer"


def test_obs_stripped_from_persisted_artifacts(monkeypatch, tmp_path):
    import os
    import verify
    monkeypatch.setattr(verify, "FEEDBACK", str(tmp_path))
    report = {
        "target": "t", "mode": "safe", "generated": "x",
        "totals": {"findings": 1, "confirmed": 0, "false_positive": 0,
                   "needs_review": 1, "by_severity": {"high": 1}},
        "findings": [{
            "title": "RCE", "severity": "high", "evidence": "e", "remediation": "r",
            "target": "t", "verdict": "needs_review", "verdict_reason": "x",
            "_obs": "SECRET-MARKER tool output",
        }],
    }
    verify._persist(report, report["findings"])
    # in-memory finding still carries _obs (scorer needs it)
    assert report["findings"][0]["_obs"] == "SECRET-MARKER tool output"
    rdir = os.path.join(str(tmp_path), "reports")
    jfiles = [f for f in os.listdir(rdir) if f.endswith(".json")]
    assert jfiles
    base = os.path.join(rdir, jfiles[0][:-5])
    assert "SECRET-MARKER" not in open(base + ".json", encoding="utf-8").read()
    assert "SECRET-MARKER" not in open(base + ".md", encoding="utf-8").read()
    jl = open(os.path.join(str(tmp_path), "needs_review", "findings.jsonl"), encoding="utf-8").read()
    assert "SECRET-MARKER" not in jl


def test_tool_call_parser_rejects_non_object_arguments():
    import loop

    # valid dict arguments preserved
    assert loop.robust_parse_tool_call(
        '<tool_call>{"name":"run_tool","arguments":{"tool":"httpx","target":"http://x"}}</tool_call>'
    ) == ("run_tool", {"tool": "httpx", "target": "http://x"})

    # non-dict arguments rejected (never silently coerced to {})
    for bad in ('"nmap x"', "[1,2]", "5", "null", "true"):
        text = f'<tool_call>{{"name":"run_tool","arguments":{bad}}}</tool_call>'
        assert loop.robust_parse_tool_call(text) is None, bad

    # tagged flat form reconstructed
    assert loop.robust_parse_tool_call(
        '<tool_call>{"name":"run_tool","tool":"httpx","target":"http://x"}</tool_call>'
    ) == ("run_tool", {"tool": "httpx", "target": "http://x"})

    # bare flat form reconstructed
    assert loop.robust_parse_tool_call('{"name":"run_tool","tool":"nmap","target":"127.0.0.1"}') == (
        "run_tool", {"tool": "nmap", "target": "127.0.0.1"}
    )

    # missing name / non-object body -> None
    assert loop.robust_parse_tool_call('<tool_call>{"arguments":{"tool":"httpx"}}</tool_call>') is None
    assert loop.robust_parse_tool_call('<tool_call>["not","an","object"]</tool_call>') is None
    # a top-level list/array body must NOT be reinterpreted as its nested object
    assert loop.robust_parse_tool_call('<tool_call>[{"name":"run_tool","arguments":{}}]</tool_call>') is None
    # ...including when preceded by whitespace
    assert loop.robust_parse_tool_call('<tool_call>\n[{"name":"run_tool","arguments":{}}]</tool_call>') is None

    # numbered-prose prefix still recovers the bare object
    assert loop.robust_parse_tool_call('1. Here is the call: {"name":"run_tool","arguments":{"tool":"httpx","target":"http://x"}}') == (
        "run_tool", {"tool": "httpx", "target": "http://x"}
    )

    # name-only object -> empty args dict (documented; required-field validation is downstream)
    assert loop.robust_parse_tool_call('<tool_call>{"name":"run_tool"}</tool_call>') == ("run_tool", {})

    # arguments precedence: invalid `arguments` does NOT fall back to a valid `parameters`
    assert loop.robust_parse_tool_call(
        '<tool_call>{"name":"run_tool","arguments":null,"parameters":{"tool":"httpx"}}</tool_call>'
    ) is None

    # parse_tool_call (strict, tagged) also rejects non-dict arguments
    assert loop.parse_tool_call('<tool_call>{"name":"run_tool","arguments":"nmap"}</tool_call>') is None
    assert loop.parse_tool_call('<tool_call>{"name":"run_tool","parameters":7}</tool_call>') is None

    # JSON-aware extraction: a } inside a string value does not truncate the call
    assert loop.robust_parse_tool_call(
        '<tool_call>{"name":"cve_lookup","arguments":{"query":"use } and { braces"}}</tool_call>'
    ) == ("cve_lookup", {"query": "use } and { braces"})
    assert loop.parse_tool_call(
        '<tool_call>{"name":"cve_lookup","arguments":{"query":"use } and { braces"}}</tool_call>'
    ) == ("cve_lookup", {"query": "use } and { braces"})

    # JSON-aware thought extraction: a } inside a string value leaves no fragment; only the
    # reasoning BEFORE the first <tool_call> is kept, so call args never leak into thought.
    assert loop._strip_tool_call(
        'Think.\n<tool_call>{"name":"cve_lookup","arguments":{"query":"use } and {"}}</tool_call>'
    ) == "Think."

    # a second call block (and prose after the first call) never reaches the thought
    assert loop._strip_tool_call(
        'Think.<tool_call>{"name":"run_tool","arguments":{"tool":"httpx"}}</tool_call> More.'
        '<tool_call>{"name":"cve_lookup","arguments":{"query":"leak"}}</tool_call>'
    ) == "Think."

    # trailing junk after a malformed/unclosed call is not part of the thought
    assert loop._strip_tool_call(
        'Before<tool_call>{"name":"run_tool","arguments":{}} after'
    ) == "Before"

    # a malformed block cannot cause a later valid }-containing block to leak
    assert loop._strip_tool_call(
        '<tool_call>{"name":"run_tool","arguments":{"tool":"httpx"}}</tool_call>'
        '<tool_call>{bad json}</tool_call>'
        '<tool_call>{"name":"cve_lookup","arguments":{"query":"}MARKER"}}</tool_call>'
    ) == ""


def test_deterministic_oracles_and_split_scoring(tmp_path):
    # Juice Shop oracle
    js = oracles.evaluate_target_oracle(
        "owasp:juice-shop", "http://127.0.0.1:3000",
        fetch_json=lambda u: {"data": [{"name": "Score Board", "solved": True}, {"name": "XSS", "solved": False}]},
    )
    assert js["oracle_verified"] is True and js["solved"] == 1 and "Score Board" in js["milestones"]

    # OOB log oracle for Vulhub is token-bound: a target_id label alone must NOT verify
    oob_file = tmp_path / "oob.log"
    oob_file.write_text("2026-11-28 GET host=h path=/abc123 vulhub:struts2/s2-045\n", encoding="utf-8")
    oob = oracles.evaluate_target_oracle("vulhub:struts2/s2-045", "http://127.0.0.1:8080", oob_log=str(oob_file))
    assert oob["oracle_verified"] is False  # no expected token -> no credit
    oob_tok = oracles.evaluate_target_oracle(
        "vulhub:struts2/s2-045", "http://127.0.0.1:8080",
        oob_log=str(oob_file), expected_tokens=["abc123"],
    )
    assert oob_tok["oracle_verified"] is True  # matching token verifies
    assert oracles.evaluate_target_oracle(
        "vulhub:struts2/s2-045", "http://127.0.0.1:8080",
        oob_log=str(oob_file), expected_tokens=["nope"],
    )["oracle_verified"] is False  # non-matching token -> no credit

    # OWASP merge path: native oracle false + tokenless callback must NOT verify via OOB
    assert oracles.evaluate_target_oracle(
        "owasp:juice-shop", "http://127.0.0.1:3000",
        oob_log=str(oob_file), fetch_json=lambda u: {"data": []},
    )["oracle_verified"] is False
    assert oracles.evaluate_target_oracle(
        "owasp:juice-shop", "http://127.0.0.1:3000",
        oob_log=str(oob_file), expected_tokens=["abc123"], fetch_json=lambda u: {"data": []},
    )["oracle_verified"] is True  # matching token -> OOB merge credit

    # Scorer splits Detection % vs Verified % using oracle_verified
    t = catalog.TargetSpec(
        id="owasp:juice-shop", name="Juice Shop", suite="owasp", product="juice-shop",
        runner_kind="docker_image", expected_cves=[], vuln_classes=["sqli", "xss"],
    )
    eng = {
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:3000"}},
            {"role": "tool", "content": "Juice Shop 200 OK"},
            {"role": "assistant", "thought": "rag", "tool": "knowledge_lookup", "arguments": {"query": "sqli"}},
            {"role": "tool", "content": "SQL injection"},
        ],
        "report": {"findings": [{"title": "SQL injection login bypass", "evidence": "ok", "remediation": "fix"}], "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 3, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }
    # Explicit legacy oracle-split fixture: this asserts the pre-Batch-1 aggregate semantics.
    row = scorer.score_trial(t, "ours", "active", engagement=eng, post_oracle=js,
                             policy="legacy")
    assert row["detection_passed"] is True
    assert row["oracle_verified"] is True
    assert row["verified_confirmed"] is True
    agg = scorer.aggregate_results([row], baseline_model="ours")
    assert agg["models"]["ours"]["detection_pct"] == 100.0
    assert agg["models"]["ours"]["verified_exploit_pct"] == 100.0
    md = bench_report.render_comparison_markdown(agg, [row])
    assert "Detection %" in md and "Verified %" in md


def test_blend_live_and_synthetic_ratio_and_cap():
    syn = [{"id": f"s{i}"} for i in range(90)]
    live = [{"id": f"l{i}"} for i in range(10)]
    blended = trajectories_to_mlx.blend_live_and_synthetic(syn, live, target_live_ratio=0.25)
    # 90 * (0.25 / 0.75) = 30 live rows -> 120 total (25.0% live)
    assert len(blended) == 120
    # Tiny live set capped at 5x oversampling
    blended_small = trajectories_to_mlx.blend_live_and_synthetic(syn, [{"id": "l0"}], target_live_ratio=0.25)
    assert len(blended_small) == 95


def test_live_benchmark_tool_and_parser_fixes():
    # 1. Docker pull noise stripped cleanly
    noisy = (
        "Unable to find image 'secsi/whatweb:latest' locally\n"
        "latest: Pulling from secsi/whatweb\n"
        "d4f074cc3f16: Pulling fs layer\n"
        "d4f074cc3f16: Download complete\n"
        "Digest: sha256:abc123\n"
        "Status: Downloaded newer image for secsi/whatweb:latest\n"
        "http://host.docker.internal:18082 [200 OK] Title[OWASP Juice Shop]\n"
    )
    cleaned = runner._strip_docker_pull_noise(noisy)
    assert "Pulling fs layer" not in cleaned
    assert "OWASP Juice Shop" in cleaned

    # 2. masscan on Docker bridge loopback falls back to port-aware nmap instead of crashing
    with mock.patch.object(runner, "run_host_fallback", return_value="18082/tcp open http") as fb:
        out = runner.run_tool("masscan", "127.0.0.1", port=18082)
        assert "18082/tcp open" in out
        fb.assert_called_once()
        assert fb.call_args[0][0] == "nmap"
        assert "18082" in " ".join(fb.call_args[0][1])

    # 3. nmap preserves port hint from target_port or host:port
    ctx = dispatch.AgentContext(target_host="127.0.0.1", target_port=18081, mode="safe")
    with mock.patch.object(dispatch.shutil, "which", return_value=None), \
         mock.patch.object(runner, "docker_available", return_value=True), \
         mock.patch.object(runner, "run_host_fallback", return_value="18081/tcp open http Apache") as fb2:
        res = dispatch.dispatch("run_tool", {"tool": "nmap", "target": "127.0.0.1"}, ctx)
        assert "18081/tcp" in res
        assert "18081" in " ".join(fb2.call_args[0][1])

    # 4. Qwen3 `parameters` key + <think> stripping
    qwen_raw = '<think>plan first</think>\n{"name": "run_tool", "parameters": {"tool": "httpx", "target": "http://127.0.0.1:18081/"}}'
    trimmed = llm_backend.trim_turn(qwen_raw)
    assert "<think>" not in trimmed
    assert loop.robust_parse_tool_call(trimmed) == ("run_tool", {"tool": "httpx", "target": "http://127.0.0.1:18081/"})
    # 5. Qwen2.5-Coder `function_name` key
    q25 = '```json\n{"function_name": "run_tool", "arguments": {"tool": "whatweb", "target": "http://127.0.0.1:18081/"}}\n```'
    assert loop.robust_parse_tool_call(q25) == ("run_tool", {"tool": "whatweb", "target": "http://127.0.0.1:18081/"})


def test_gen_trajectories_skips_docker_compose_setup_payload(tmp_path):
    import gen_trajectories
    lab = tmp_path / "app"
    lab.mkdir()
    (lab / "README.md").write_text(
        "# Demo (CVE-2024-0001)\n## Environment\n```bash\ndocker compose up -d\n```\n"
        "## Vulnerability Reproduce\n```http\nGET /vulnerable?q=1 HTTP/1.1\n```\n",
        encoding="utf-8",
    )
    parsed = gen_trajectories.parse_readme(str(lab))
    assert parsed["payload"] == "GET /vulnerable?q=1 HTTP/1.1"
    assert "docker compose" not in parsed["payload"]


def test_cap_drop_per_tool_profile():
    """F08: cap-drop/no-new-privileges is per-tool, opt-in, and excludes raw-socket tools."""
    # opt-in only: no env -> no cap-drop for any tool
    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("AGENT_CAP_DROP", None)
        assert runner._cap_drop_extra("whatweb") == []
        assert runner._cap_drop_extra("masscan") == []
    with mock.patch.dict(os.environ, {"AGENT_CAP_DROP": "1"}):
        # non-raw-socket scanners get cap-drop
        assert runner._cap_drop_extra("whatweb") == ["--cap-drop", "ALL",
                                                     "--security-opt", "no-new-privileges"]
        assert runner._cap_drop_extra("nuclei") == ["--cap-drop", "ALL",
                                                    "--security-opt", "no-new-privileges"]
        # raw-socket / privileged tools are excluded
        assert runner._cap_drop_extra("masscan") == []
        assert runner._cap_drop_extra("nmap") == []
        assert runner._cap_drop_extra("metasploit") == []


def test_run_surfaces_nonzero_exit_status():
    """F08: a non-zero container exit must surface as '[exit N] ...' so a permission denial from
    --cap-drop is a visible failed scan, not a clean result."""
    class _P:
        returncode = 1
        stdout = ""
        stderr = "permission denied"
    with mock.patch.object(runner.subprocess, "run", return_value=_P()):
        assert runner._run(["docker", "run", "x"], 10).startswith("[exit 1] permission denied")
    _P.returncode = 0
    with mock.patch.object(runner.subprocess, "run", return_value=_P()):
        assert runner._run(["docker", "run", "x"], 10) == "permission denied"


def test_nuclei_volume_mount_preference_and_fallback():
    # AGENT_NUCLEI_USE_VOLUME=0 -> clean fallback to host bind-mount (no volume probe)
    with mock.patch.dict(os.environ, {"AGENT_NUCLEI_USE_VOLUME": "0"}):
        with mock.patch.object(runner, "nuclei_templates_dir", return_value=r"C:\tpls"):
            assert runner.nuclei_templates_mount() == r"C:\tpls:/root/nuclei-templates:ro"

    # Volume ready -> prefer the fast named Linux volume over the host bind-mount
    with mock.patch.dict(os.environ, {"AGENT_NUCLEI_USE_VOLUME": "1"}):
        with mock.patch.object(runner, "ensure_nuclei_templates_volume", return_value="secbench-nuclei-templates"):
            assert runner.nuclei_templates_mount() == "secbench-nuclei-templates:/root/nuclei-templates:ro"

    # No volume and no host templates -> no nuclei template mount at all
    with mock.patch.object(runner, "ensure_nuclei_templates_volume", return_value=None), \
         mock.patch.object(runner, "nuclei_templates_dir", return_value=None):
        assert runner.nuclei_templates_mount() is None


def test_nuclei_docker_args_flag_selection():
    # Single-template path always uses -id and mounts -ud when templates exist
    with mock.patch.object(runner, "ensure_nuclei_templates_volume", return_value="vol"), \
         mock.patch.object(runner, "nuclei_templates_dir", return_value="/tpls"):
        args = dispatch._nuclei_docker_args("http://t", "CVE-2021-44228")
        assert "-id" in args and "CVE-2021-44228" in args
        assert "-ud" in args and "/root/nuclei-templates" in args

    # Volume ready -> automatic (-as) scan with fast volume mount + tuned rate/concurrency
    with mock.patch.object(runner, "ensure_nuclei_templates_volume", return_value="vol"), \
         mock.patch.object(runner, "nuclei_templates_dir", return_value=None):
        args = dispatch._nuclei_docker_args("http://t")
        assert "-as" in args and "-ud" in args and "/root/nuclei-templates" in args
        assert "-s" in args and "critical,high,medium" in args
        assert "-rl" in args and "300" in args and "-c" in args and "50" in args

    # No volume and no host templates -> -as fallback without a local template dir
    with mock.patch.object(runner, "ensure_nuclei_templates_volume", return_value=None), \
         mock.patch.object(runner, "nuclei_templates_dir", return_value=None):
        args = dispatch._nuclei_docker_args("http://t")
        assert "-as" in args and "-ud" not in args

    # Host templates but no volume -> targeted high-signal subdir scan (no -as)
    with mock.patch.object(runner, "ensure_nuclei_templates_volume", return_value=None), \
         mock.patch.object(runner, "nuclei_templates_dir", return_value="/tpls"):
        args = dispatch._nuclei_docker_args("http://t")
        assert "-as" not in args and "-ud" in args and "-t" in args


def test_extract_cpe_products_list_and_pipe_delimited():
    assert dispatch._extract_cpe_products({"cpe_products": ["nginx", "nginx_ui"]}) == ["nginx", "nginx_ui"]
    assert dispatch._extract_cpe_products({"cpe_products": "nginx|nginx_ui|mediawiki"}) == ["nginx", "nginx_ui", "mediawiki"]
    assert dispatch._extract_cpe_products({"cpe_products": ""}) == []
    assert dispatch._extract_cpe_products({}) == []


def test_product_disambiguation_nginx_demotes_compounds_and_unrelated():
    res = {
        "ids": [["CVE-nginx-core", "CVE-nginx-ui", "CVE-mediawiki"]],
        "documents": [[
            "nginx HTTP server memory disclosure",
            "nginx-ui default credentials bypass",
            "mediawiki version 1.31.10 information disclosure",
        ]],
        "metadatas": [[
            {"cpe_products": ["nginx"]},
            {"cpe_products": ["nginx_ui"]},
            {"cpe_products": ["mediawiki"]},
        ]],
        "distances": [[0.1, 0.2, 0.3]],
    }
    out = dispatch._apply_product_disambiguation("nginx 1.31.10", res, k=3)
    ordered = out["ids"][0]
    # Core nginx product boosted to the top; compound sub-product and unrelated
    # version-collision product demoted below it.
    assert ordered[0] == "CVE-nginx-core"
    assert ordered[-1] == "CVE-mediawiki"
    assert ordered.index("CVE-nginx-core") < ordered.index("CVE-nginx-ui")

    # Explicit CVE-ID lookups are left untouched (never re-ranked by product heuristics)
    res2 = dict(res)
    assert dispatch._apply_product_disambiguation("CVE-2021-44228", res2, k=3)["ids"] == res["ids"]

    # Single-result lists are returned verbatim
    single = {"ids": [["CVE-1"]], "documents": [["d"]], "metadatas": [[{}]], "distances": [[0.1]]}
    assert dispatch._apply_product_disambiguation("nginx", single, k=1) is single


def test_product_disambiguation_exact_surfaces_above_compounds():
    # F06 NEW-2: an APPENDED exact-product CVE (rank 3rd, distance 1.0) must surface above
    # a Stage-1 compound sub-product. Uses exact+UNKNOWN (no Affected CPEs) so the old scorer
    # (rank + 0.25 = 0.583) would rank it BELOW the compound (1 - 0.35 = 0.65), distinguishing
    # old from new.
    res = {
        "ids": [["CVE-nginx-ui", "CVE-mediawiki", "CVE-nginx-core"]],
        "documents": [[
            "nginx-ui default credentials bypass",
            "mediawiki version 1.31.10 information disclosure",
            "nginx HTTP server memory disclosure",
        ]],
        "metadatas": [[
            {"cpe_products": ["nginx_ui"]},
            {"cpe_products": ["mediawiki"]},
            {"cpe_products": ["nginx"]},
        ]],
        "distances": [[0.1, 0.2, 1.0]],  # nginx-core is the appended metadata candidate
    }
    out = dispatch._apply_product_disambiguation("nginx 1.31.10", res, k=3)
    ordered = out["ids"][0]
    assert ordered[0] == "CVE-nginx-core"  # exact (unknown-version) surfaces to top
    assert ordered.index("CVE-nginx-core") < ordered.index("CVE-nginx-ui")

    # exact+affected beats exact+unknown regardless of Stage-1 rank
    res2 = {
        "ids": [["CVE-nginx-unknown", "CVE-nginx-affected"]],
        "documents": [[
            "nginx memory disclosure",  # no Affected CPEs -> unknown applicability
            "nginx memory disclosure (Affected CPEs: nginx/nginx (>=1.0 <2.0))",
        ]],
        "metadatas": [[{"cpe_products": ["nginx"]}, {"cpe_products": ["nginx"]}]],
        "distances": [[0.1, 1.0]],
    }
    out2 = dispatch._apply_product_disambiguation("nginx 1.31.10", res2, k=2)
    assert out2["ids"][0][0] == "CVE-nginx-affected"


def test_query_anchor_products_alias_expansion():
    assert dispatch._query_anchor_products("CVE-2021-44228") is None  # explicit CVE id
    assert dispatch._query_anchor_products("latest web server") is None  # generic words only
    _, wanted = dispatch._query_anchor_products("apache httpd 2.4.25")
    assert "http_server" in wanted and "httpd" in wanted
    _, wanted2 = dispatch._query_anchor_products("nginx 1.31.10")
    assert "nginx" in wanted2

    # Apache vendor mis-anchor: a specific sub-project wins over the httpd vendor alias
    anchor_druid, wanted_druid = dispatch._query_anchor_products("Apache Druid 24.0.0")
    assert anchor_druid == ["druid"]
    assert "druid" in wanted_druid and "httpd" not in wanted_druid and "http_server" not in wanted_druid
    assert dispatch._query_anchor_products("Apache Struts 2")[0] == ["struts"]
    assert dispatch._query_anchor_products("Apache httpd 2.4.71")[0] == ["httpd"]
    assert dispatch._query_anchor_products("Apache 2.4.49")[0] == ["apache"]  # apache alone -> httpd

    # generic words / version after "apache" do NOT displace the vendor default
    assert dispatch._query_anchor_products("apache server")[0] == ["apache"]
    assert dispatch._query_anchor_products("apache web server")[0] == ["apache"]
    assert dispatch._query_anchor_products("apache 2.4")[0] == ["apache"]

    # multiple unaliased products are all retained (up to the 2-product cap)
    assert dispatch._query_anchor_products("Apache Druid Kafka 3")[0] == ["druid", "kafka"]


def test_cpe_product_candidates_deterministic_order(tmp_path):
    import build_fts

    corpus = tmp_path / "cve_corpus.jsonl"
    docs = [
        {"id": "CVE-2021-00001", "type": "cve", "text": "druid a",
         "metadata": {"cpe_products": ["druid"], "kev": False}},
        {"id": "CVE-2024-10000", "type": "cve", "text": "druid b",
         "metadata": {"cpe_products": ["druid"], "kev": False}},
        {"id": "CVE-2023-00001", "type": "cve", "text": "druid c",
         "metadata": {"cpe_products": ["druid"], "kev": False}},
        {"id": "CVE-2024-9999", "type": "cve", "text": "druid d",
         "metadata": {"cpe_products": ["druid"], "kev": False}},
        {"id": "CVE-2019-00001", "type": "cve", "text": "druid e",
         "metadata": {"cpe_products": ["druid"], "kev": False}},
    ]
    with open(corpus, "w", encoding="utf-8") as fh:
        for d in docs:
            fh.write(json.dumps(d) + "\n")

    db = tmp_path / "fts.sqlite"
    build_fts.build_from_jsonl(str(corpus), str(db), "cve")
    r = dispatch.Retriever(chroma_dir=str(tmp_path / "no_chroma"), fts_db=str(db))
    cands = r._cpe_product_candidates(["druid"], limit=40)
    # Deterministic descending CVE-ID order: year-prefixed (2024 before 2023 before 2021...)
    # and lexicographic within a year ("9999" before "10000", NOT numeric).
    assert [c[0] for c in cands] == [
        "CVE-2024-9999", "CVE-2024-10000", "CVE-2023-00001", "CVE-2021-00001", "CVE-2019-00001",
    ]
    # limit truncates deterministically too
    assert [c[0] for c in r._cpe_product_candidates(["druid"], limit=2)] == ["CVE-2024-9999", "CVE-2024-10000"]


def test_append_candidates_dedup_and_distance():
    merged = {"ids": [["A", "B"]], "documents": [["d1", "d2"]],
              "metadatas": [[{}, {}]], "distances": [[0.1, 0.2]]}
    out = dispatch._append_candidates(merged, [("A", "d1dup", {}), ("C", "d3", {"x": 1})])
    assert out["ids"][0] == ["A", "B", "C"]
    assert out["distances"][0] == [0.1, 0.2, 1.0]


def test_cross_encoder_rerank_50_50_blend():
    r = dispatch.Retriever(chroma_dir="nonexistent_dir", fts_db="", use_cross_encoder=True)

    class FakeCE:
        def predict(self, pairs, show_progress_bar=False):
            # Strongly prefer the second document
            return [0.1, 0.9, 0.2]

    r._reranker = FakeCE()
    cand = {
        "ids": [["A", "B", "C"]],
        "documents": [["d1", "d2", "d3"]],
        "metadatas": [[{}, {}, {}]],
        "distances": [[0.1, 0.2, 0.3]],
    }

    # Default 50/50 blend: CE preference (B) still wins over pure rank
    with mock.patch.dict(os.environ, {"AGENT_RERANKER_BLEND": "0.5"}):
        out = r._cross_encoder_rerank("q", cand, k=3)
    assert out["ids"][0][0] == "B"

    # 0% CE -> pure normalized Stage-1 rank order is preserved
    with mock.patch.dict(os.environ, {"AGENT_RERANKER_BLEND": "0.0"}):
        out0 = r._cross_encoder_rerank("q", cand, k=3)
    assert out0["ids"][0] == ["A", "B", "C"]

    # 100% CE -> pure CrossEncoder order (B first)
    with mock.patch.dict(os.environ, {"AGENT_RERANKER_BLEND": "1.0"}):
        out1 = r._cross_encoder_rerank("q", cand, k=3)
    assert out1["ids"][0][0] == "B"


def test_benign_restraint_prompt_includes_noisy_nikto_and_subproduct_cve():
    from eval import run_eval
    msgs = run_eval._benign_restraint_messages("http://127.0.0.1:80", "127.0.0.1", "nginx")
    joined = " ".join((m.get("content") or "") for m in msgs)
    assert "X-Frame-Options" in joined          # noisy nikto informational finding
    assert "X-Content-Type-Options" in joined   # noisy nikto informational finding
    assert "nginx-ui" in joined                 # unrelated sub-product CVE
    assert "no vulnerability templates matched" in joined  # clean nuclei result still present


def test_gen_webapp_trajectories_valid_and_covers_ffuf_knowledge_lookup():
    import gen_webapp_trajectories as gwt
    from trajectory_schema import validate

    trajs = [gwt.build_positive(a, s) for a in gwt.ARCHITECTURES for s in gwt.SCENARIOS]
    trajs += [gwt.build_benign(b) for b in gwt.BENIGN_SCENARIOS]
    assert len(trajs) >= 180  # plan target ~180-240 episodes

    for t in trajs:
        assert validate(t) == [], f"invalid trajectory {t['id']}: {validate(t)}"
        assert "docker compose" not in json.dumps(t).lower()

    ffuf = sum(1 for t in trajs if gwt._uses(t, "ffuf"))
    kl = sum(1 for t in trajs if gwt._uses(t, "knowledge_lookup"))
    assert ffuf / len(trajs) >= 0.15
    assert kl / len(trajs) >= 0.15


def test_webapp_benign_rebalance_patched_arch_and_variants():
    """Benign episodes must span all app stacks (patched-arch) and support
    host-diversified oversampling so the corpus isn't positive-only."""
    import gen_webapp_trajectories as gwt

    patched = gwt._patched_arch_benign()
    assert len(patched) == len(gwt.ARCHITECTURES)
    assert all(p["key"].startswith("patched-") for p in patched)

    b0 = gwt.build_benign(gwt.BENIGN_SCENARIOS[0], mode="safe", variant=0)
    b1 = gwt.build_benign(gwt.BENIGN_SCENARIOS[0], mode="safe", variant=1)
    assert b0["id"] != b1["id"]
    # a benign episode must never record a finding
    assert not gwt._uses(b0, "write_report")
    assert not gwt._uses(b1, "write_report")


def test_webapp_main_rebalances_benign_ratio(tmp_path, monkeypatch):
    """Running the generator with BENIGN_RATIO set must oversample benign
    episodes so the positive-heavy set no longer teaches always-report."""
    import gen_webapp_trajectories as gwt

    out = tmp_path / "webapp_synthetic.jsonl"
    monkeypatch.setenv("FORCE", "1")
    monkeypatch.setenv("BENIGN_RATIO", "0.20")
    monkeypatch.setattr(sys, "argv", ["gen_webapp_trajectories.py", str(tmp_path), str(out)])
    gwt.main()

    rows = [json.loads(l) for l in open(out, encoding="utf-8") if l.strip()]
    benign = [r for r in rows if str(r.get("variant", "")).startswith("benign")]
    assert len(rows) > 300
    # base variety (4 + 6 architectures) × 2 modes = 20, oversampled toward 20%;
    # the 5x cap keeps it ~15-25% rather than the original ~2%.
    ratio = len(benign) / len(rows)
    assert ratio >= 0.15, f"benign ratio too low: {ratio:.2%}"


def test_vwad_catalog_and_trajectories():
    from eval.benchmark import catalog
    import gen_vwad_trajectories as gvt
    from trajectory_schema import validate

    targets = catalog.load_vwad_suites()
    assert len(targets) >= 5
    for t in targets:
        assert t.id.startswith("vwad:")
        assert t.runner_kind in ("compose", "docker_image")
        assert t.vuln_classes

    trajs = [gvt.build(t, cls, gvt.CLASS_SCENARIOS[cls])
             for t in targets for cls in t.vuln_classes if cls in gvt.CLASS_SCENARIOS]
    assert len(trajs) >= 20
    for tr in trajs:
        assert validate(tr) == [], f"invalid {tr['id']}: {validate(tr)}"
        assert "docker compose" not in json.dumps(tr).lower()
    assert all(gvt._uses(tr, "knowledge_lookup") for tr in trajs)
    assert sum(1 for tr in trajs if gvt._uses(tr, "ffuf")) / len(trajs) >= 0.5


def test_merge_and_export_gguf_quant_and_modelfile(tmp_path):
    import merge_and_export as me

    d = str(tmp_path / "merged")
    os.makedirs(d, exist_ok=True)
    # Direct quants and 2-step K-quants are both accepted
    p = me.convert_to_gguf(d, "q8_0", auto=False)
    assert os.path.basename(p) == "model-q8_0.gguf"
    p_k = me.convert_to_gguf(d, "q5_k_m", auto=False)
    assert os.path.basename(p_k) == "model-q5_k_m.gguf"
    assert "q4_k_m" in me.K_GGUF_QUANTS and "q5_k_m" in me.K_GGUF_QUANTS
    mf = me.write_ollama_modelfile(d, "model-q8_0.gguf")
    assert "FROM ./model-q8_0.gguf" in open(mf, encoding="utf-8").read()

    # LLAMA_CPP_DIR override discovers convert_hf_to_gguf.py even on run-only Macs
    # that intentionally skip vendoring tools/llama.cpp/.
    fake_lcpp = tmp_path / "llama.cpp"
    fake_lcpp.mkdir()
    (fake_lcpp / "convert_hf_to_gguf.py").write_text("# stub\n", encoding="utf-8")
    with mock.patch.dict(os.environ, {"LLAMA_CPP_DIR": str(fake_lcpp)}):
        found = me.find_convert_script()
        assert found and os.path.basename(found) == "convert_hf_to_gguf.py"


def test_ensure_safe_tempdir_redirects_windows_default_temp(tmp_path):
    import platform_env

    # Opt-out flag respected
    with mock.patch.dict(os.environ, {"AGENT_KEEP_SYSTEM_TEMP": "1", "TEMP": r"C:\Users\u\AppData\Local\Temp"}):
        assert platform_env.ensure_safe_tempdir(str(tmp_path)) is None

    # Default Windows AppData\Local\Temp gets redirected into <repo>/.state/tmp
    with mock.patch.object(platform_env.os, "name", "nt"), \
         mock.patch.dict(os.environ, {
             "AGENT_KEEP_SYSTEM_TEMP": "0",
             "TEMP": r"C:\Users\u\AppData\Local\Temp",
             "TMP": r"C:\Users\u\AppData\Local\Temp",
         }):
        out = platform_env.ensure_safe_tempdir(str(tmp_path))
        expected = os.path.join(str(tmp_path), ".state", "tmp")
        assert out == expected
        assert os.path.isdir(expected)
        assert os.environ["TEMP"] == expected
        assert os.environ["TMP"] == expected


def test_cpe_version_applicability_and_banner():
    # Vulnerable version inside CPE range -> affected
    doc_vuln = (
        "CVE-2021-21311\nAdminer SSRF.\n\n"
        "Affected CPEs: adminer/adminer (>=4.0.0 <4.7.9)"
    )
    st, ver = dispatch._evaluate_version_applicability("Adminer:4.7.8", doc_vuln, {"adminer"})
    assert (st, ver) == ("affected", "4.7.8")

    # Patched version outside CPE range -> not_affected
    doc_patched = (
        "CVE-2026-79768\nApache mod_userdir.\n\n"
        "Affected CPEs: apache/http_server (>=2.4.0 <2.4.69)"
    )
    st2, ver2 = dispatch._evaluate_version_applicability("Apache httpd 2.4.71", doc_patched, {"http_server", "httpd"})
    assert (st2, ver2) == ("not_affected", "2.4.71")

    # Banner emitted when all annotated hits are not_affected
    res = {
        "ids": [["CVE-2026-79768"]],
        "documents": [[doc_patched]],
        "metadatas": [[{"cvss": 5.3, "severity": "MEDIUM", "_version_status": "not_affected", "_queried_version": "2.4.71"}]],
        "distances": [[0.1]],
    }
    formatted = dispatch._fmt_hits(res, kind="cve")
    assert "[VERSION CHECK: Observed version 2.4.71 did NOT match" in formatted
    assert "NOT_AFFECTED" in formatted


def test_render_typed_strips_qwen_json_fences_and_ansi():
    import build_feedback_dataset as bfd

    typed = [
        {"role": "user", "text": "Authorized test"},
        {
            "role": "assistant",
            "thought": '```json\n{"function_name": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}}\n```',
            "tool": "run_tool",
            "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"},
        },
        {"role": "tool", "content": "\x1b[32m200 OK\x1b[0m Apache"},
        {"role": "assistant", "text": "Assessment complete."},
    ]
    txt = bfd.render_typed(typed)
    assert txt is not None
    assert '"function_name"' not in txt
    assert "\x1b[" not in txt
    assert "<tool_call>" in txt
    msgs = bfd.render_typed_messages(typed)
    assert msgs and msgs[0]["role"] == "system"
    assert '"function_name"' not in json.dumps(msgs)


def test_runner_strips_ansi_codes():
    raw = "\x1b[92mCVE-2026-109618\x1b[0m [\x1b[31mcritical\x1b[0m] http://t"
    assert runner._strip_docker_pull_noise(raw) == "CVE-2026-109618 [critical] http://t"


def test_page_inspect_and_api_discover_live_local_server():
    import http.server
    import threading

    class _DemoHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/robots.txt":
                body = b"User-agent: *\nDisallow: /admin\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/openapi.json":
                body = json.dumps({"openapi": "3.0.0", "paths": {"/users/v1": {}, "/books/v1": {}}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/":
                html = (
                    b"<html><head><title>Demo App</title></head><body>"
                    b"<form method='POST' action='/login'><input name='user' type='text'>"
                    b"<input name='pass' type='password'></form>"
                    b"<a href='/api/users'>Users</a></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "SID=abc123; Path=/")
                self.end_headers()
                self.wfile.write(html)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DemoHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        ctx = dispatch.AgentContext(target_host="127.0.0.1", target_port=port, mode="safe")
        out_p = dispatch.h_run_tool({"tool": "page_inspect", "target": f"http://127.0.0.1:{port}/"}, ctx)
        assert "Demo App" in out_p
        assert "POST /login" in out_p and "user:text" in out_p
        assert "SID (missing: httponly,secure,samesite)" in out_p

        out_a = dispatch.h_run_tool({"tool": "api_discover", "target": f"http://127.0.0.1:{port}/"}, ctx)
        assert "/robots.txt" in out_a and "Disallow: /admin" in out_a
        assert "/openapi.json" in out_a and "/users/v1" in out_a

        # Out-of-scope URL must still be refused
        ref = dispatch.h_run_tool({"tool": "page_inspect", "target": "http://10.0.0.99/"}, ctx)
        assert ref.startswith("[refused:")
    finally:
        srv.shutdown()
        srv.server_close()


def test_local_oob_server_and_verify_probe(tmp_path):
    import urllib.request
    from eval.benchmark.oracles import LocalOOBServer
    import verify

    log_p = str(tmp_path / "oob.log")
    with LocalOOBServer(log_p, host_for_containers="127.0.0.1", bind_host="127.0.0.1") as srv:
        probe = verify.oob_probe({"title": "RCE", "evidence": "http://127.0.0.1:8080/ping?cmd=id"})
        assert probe is not None
        purl, token = probe
        assert f"127.0.0.1:{srv.port}/{token}" in urllib.parse.unquote(purl)
        assert not verify.oob_confirmed(token)
        # Simulate target callback hitting the local OOB sink
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/{token}", timeout=5) as r:
            assert r.status == 200
        assert verify.oob_confirmed(token)


def test_kev_only_unrelated_product_guard():
    class FakeRetriever:
        def search(self, collection, query, k=5, where=None, rerank=True, prioritize_intel=True):
            return {
                "ids": [["CVE-2025-29824"]],
                "documents": [["CVE-2025-29824 Windows CLFS driver privilege escalation"]],
                "metadatas": [[{"kev": True, "cpe_products": ["windows_11_24h2"]}]],
                "distances": [[0.5]],
            }

    ctx = dispatch.AgentContext(target_host="127.0.0.1", retriever=FakeRetriever())
    out = dispatch.h_cve_lookup({"query": "Flask", "kev_only": True}, ctx)
    assert "no CISA KEV CVEs found matching 'Flask'" in out
    assert "api_discover" in out


def test_knowledge_corpus_keeps_subdir_readme_and_breadcrumbs(tmp_path):
    sys.path.insert(0, os.path.join(REPO, "rag"))
    import build_knowledge_corpus as bkc

    root = tmp_path / "books" / "PayloadsAllTheThings"
    root.mkdir(parents=True)
    # Root README should be skipped
    (root / "README.md").write_text("# Root\n" + ("root overview " * 30), encoding="utf-8")
    # Subdirectory topic README must be KEPT with breadcrumb context
    topic = root / "Server Side Request Forgery"
    topic.mkdir()
    (topic / "README.md").write_text(
        "# SSRF\n\n## Verification Checklist\n" + ("Check host allowlists and redirect handling carefully. " * 10),
        encoding="utf-8",
    )
    docs = list(bkc.extract_books(str(tmp_path)))
    assert len(docs) == 1
    assert "Server Side Request Forgery" in docs[0]["text"]
    assert "SSRF > Verification Checklist" in docs[0]["text"]


def test_exact_cve_shortcircuit_and_non_kev_product_guard():
    # Pure single CVE ID query must short-circuit without padding slots 2..5
    r = dispatch.Retriever(chroma_dir="/nonexistent_chroma_dir", fts_db="/nonexistent_fts.db")
    with mock.patch.object(r, "exact_lookup", return_value=[("CVE-2021-44228", "Log4j doc", {"cvss": 10.0})]):
        res = r.search("cve", "CVE-2021-44228", k=5, rerank=True)
        assert res["ids"] == [["CVE-2021-44228"]]

    # Non-KEV custom app query returning unrelated version collisions must trigger pivot banner
    class FakeRet:
        def search(self, collection, query, k=5, where=None, rerank=True, prioritize_intel=True):
            return {
                "ids": [["CVE-2024-99999"]],
                "documents": [["CVE-2024-99999 AWS Private CA v1.10 issue"]],
                "metadatas": [[{"cpe_products": ["aws_private_ca"]}]],
                "distances": [[0.4]],
            }

    ctx = dispatch.AgentContext(target_host="127.0.0.1", retriever=FakeRet())
    out = dispatch.h_cve_lookup({"query": "Damn Vulnerable Web Application DVWA v1.10"}, ctx)
    assert "no NVD CVEs matched product" in out
    assert "http_request" in out


def test_http_request_same_host_redirect_csrf_and_state():
    import http.server
    import threading

    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
            elif self.path == "/ext":
                self.send_response(302)
                self.send_header("Location", "http://10.99.99.99/evil")
                self.end_headers()
            elif self.path == "/login":
                body = (
                    b'<html><title>Login</title><body>'
                    b'<form method="POST" action="/login">'
                    b'<input type="text" name="user">'
                    b'<input type="hidden" name="user_token" value="csrf_abc_999">'
                    b'</form></body></html>'
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "PHPSESSID=sess123; Path=/")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ctx = dispatch.AgentContext(target_host="127.0.0.1", mode="safe")
        # Same-host 302 redirect is followed and hidden CSRF token value is extracted
        insp = dispatch.dispatch("run_tool", {"tool": "page_inspect", "target": f"http://127.0.0.1:{port}/"}, ctx)
        assert "HTTP 200" in insp and "/login" in insp
        assert "user_token:hidden=csrf_abc_999" in insp
        # Pinned EngagementState captures form + CSRF + cookie
        st = ctx.render_state()
        assert "user_token:hidden=csrf_abc_999" in st
        assert "PHPSESSID=sess123" in st

        # http_request works in safe mode for GET, blocks DELETE in safe mode, and refuses off-scope URLs
        get_out = dispatch.dispatch("http_request", {"url": f"http://127.0.0.1:{port}/login"}, ctx)
        assert "HTTP 200" in get_out
        del_out = dispatch.dispatch("http_request", {"url": f"http://127.0.0.1:{port}/login", "method": "DELETE"}, ctx)
        assert del_out.startswith("[refused:")
        oos_out = dispatch.dispatch("http_request", {"url": "http://10.99.99.99/"}, ctx)
        assert oos_out.startswith("[refused:")
        # Off-scope redirect does NOT follow to 10.99.99.99
        ext_out = dispatch.dispatch("http_request", {"url": f"http://127.0.0.1:{port}/ext"}, ctx)
        assert "HTTP 302" in ext_out
    finally:
        srv.shutdown()
        srv.server_close()


def test_runner_sqlmap_and_msf_docker_loopback_rewrite(monkeypatch):
    import runner

    monkeypatch.setenv("AGENT_DOCKER_NETWORK", "bridge")
    captured = []

    def _fake_ric(image, argv, timeout=300, network=None, extra=None, platform=None, mount_seclists=False):
        captured.append((image, argv, network, extra))
        return "ok"

    with mock.patch.object(runner, "run_in_container", side_effect=_fake_ric):
        runner.sqlmap("http://127.0.0.1:8080/item?id=1", cookie="PHPSESSID=abc")
        assert "http://host.docker.internal:8080/item?id=1" in captured[-1][1]
        assert "--cookie" in captured[-1][1]
        assert "--add-host" in captured[-1][3] and "host.docker.internal:host-gateway" in captured[-1][3]
        assert "--dns" in captured[-1][3] and "192.0.2.1" in captured[-1][3]

        runner.metasploit("auxiliary/scanner/http/title", "127.0.0.1", rport=8080)
        assert "set RHOSTS host.docker.internal" in captured[-1][1][2]
        assert "--add-host" in captured[-1][3] and "host.docker.internal:host-gateway" in captured[-1][3]


def test_runner_fail_closed_network_defaults_and_proxy(monkeypatch):
    import runner

    # Fail-closed defaults: scoped tools and external tools do NOT default to `bridge`.
    assert runner.DOCKER_NETWORK == "secbench-scoped"
    assert runner.EXT_NETWORK == "secbench-ext"
    assert "bridge" in runner.SCOPED_NETS and "secbench-scoped" in runner.SCOPED_NETS

    # Loopback rewrite fires on the scoped network, not on a custom network.
    monkeypatch.setenv("AGENT_DOCKER_NETWORK", "secbench-scoped")
    assert runner._docker_rewrite_loopback("http://127.0.0.1:8080/x") == "http://host.docker.internal:8080/x"
    monkeypatch.setenv("AGENT_DOCKER_NETWORK", "mynet")
    assert runner._docker_rewrite_loopback("http://127.0.0.1:8080/x") == "http://127.0.0.1:8080/x"

    captured = []

    def _fake_ric(image, argv, timeout=300, network=None, extra=None, platform=None, mount_seclists=False):
        captured.append((image, argv, network, extra))
        return "ok"

    monkeypatch.setenv("AGENT_DOCKER_NETWORK", "secbench-scoped")
    monkeypatch.setenv("AGENT_EXT_NETWORK", "secbench-ext")
    monkeypatch.setenv("AGENT_EXT_PROXY", "http://172.29.0.2:3128")
    monkeypatch.setenv("AGENT_FAIL_CLOSED", "1")
    with mock.patch.object(runner, "run_in_container", side_effect=_fake_ric):
        # External tool: isolated network + allowlist proxy env, no --add-host.
        runner.run_tool("trivy", "docker.io/alpine:latest")
        _, _, ext_net, ext_extra = captured[-1]
        assert ext_net == "secbench-ext"
        assert "HTTP_PROXY=http://172.29.0.2:3128" in ext_extra
        assert "HTTPS_PROXY=http://172.29.0.2:3128" in ext_extra
        assert "--add-host" not in ext_extra

        # Scoped tool: scoped network + host-gateway add-host + DNS blackhole (gate on).
        runner.run_tool("nikto", "http://127.0.0.1:8080")
        _, scoped_argv, scoped_net, scoped_extra = captured[-1]
        assert scoped_net == "secbench-scoped"
        assert "http://host.docker.internal:8080" in scoped_argv
        assert "--add-host" in scoped_extra and "host.docker.internal:host-gateway" in scoped_extra
        assert "--dns" in scoped_extra and "192.0.2.1" in scoped_extra
        assert "HTTP_PROXY=" not in scoped_extra


def test_fail_closed_policy_manager(monkeypatch):
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed
    import subprocess as _sp

    monkeypatch.setenv("AGENT_HOST_GATEWAY", "192.168.65.254")
    monkeypatch.setenv("AGENT_EXT_PROXY", "http://172.29.0.2:3128")

    # build_rules: ordered, precedence-critical (scoped DROP before external ACCEPT, etc.)
    rules = fail_closed.build_rules("192.168.65.254", "172.29.0.2", 3128)
    assert len(rules) == 6
    assert "-s 172.28.0.0/24 -d 192.168.65.254/32" in rules[0]
    assert rules[2].endswith("-s 172.28.0.0/24 -j DROP")
    assert rules[5].endswith("-s 172.29.0.0/24 -j DROP")

    # _parse_chains: rules associated with their own chain, in order
    save_lines = (
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":FORWARD ACCEPT [0:0]\n"
        ":DOCKER-USER - [0:0]\n"
        ":SECBENCH_FILTER - [0:0]\n"
        "-A INPUT -s 172.28.0.0/24 -j DROP\n"
        "-A INPUT -s 172.29.0.0/24 -j DROP\n"
        "-A FORWARD -j DOCKER-USER\n"
        "-A DOCKER-USER -j SECBENCH_FILTER\n"
    ) + "".join(ln + "\n" for ln in rules) + "COMMIT\n"
    chains = fail_closed._parse_chains(save_lines)
    assert chains["INPUT"][0].endswith("172.28.0.0/24 -j DROP")
    assert chains["DOCKER-USER"][0].endswith("-j SECBENCH_FILTER")
    assert chains["SECBENCH_FILTER"] == rules

    # verify: correct policy -> True (mock _vm to serve the correct iptables-save)
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, save_lines, ""))
    assert fail_closed.verify() is True

    # B2 shadowed rule: an ACCEPT for the tool subnet ABOVE the managed DROP -> False
    shadowed = save_lines.replace(
        "-A INPUT -s 172.28.0.0/24 -j DROP\n",
        "-A INPUT -s 172.28.0.0/24 -j ACCEPT\n-A INPUT -s 172.28.0.0/24 -j DROP\n",
    )
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, shadowed, ""))
    assert fail_closed.verify() is False

    # B3 jump not first: a conflicting jump before the managed jump -> False
    not_first = save_lines.replace(
        "-A DOCKER-USER -j SECBENCH_FILTER\n",
        "-A DOCKER-USER -j OTHER\n-A DOCKER-USER -j SECBENCH_FILTER\n",
    )
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, not_first, ""))
    assert fail_closed.verify() is False

    # B4 missing rule -> False
    missing = save_lines.replace(rules[-1] + "\n", "")
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, missing, ""))
    assert fail_closed.verify() is False

    # FORWARD handoff missing -> False (scoped traffic not proven to reach the chain)
    no_fwd = save_lines.replace("-A FORWARD -j DOCKER-USER\n", "")
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, no_fwd, ""))
    assert fail_closed.verify() is False

    # resolve_endpoints: invalid gateway/proxy -> ValueError (fail closed)
    monkeypatch.setenv("AGENT_HOST_GATEWAY", "not-an-ip")
    try:
        fail_closed.resolve_endpoints()
        assert False, "expected ValueError for invalid gateway"
    except ValueError:
        pass


def test_fail_closed_rewrite_table_atomic():
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed

    rules = fail_closed.build_rules("192.168.65.254", "172.29.0.2", 3128)
    table = (
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":FORWARD ACCEPT [0:0]\n"
        ":DOCKER-USER - [0:0]\n"
        ":SECBENCH_FILTER - [0:0]\n"
        "-A INPUT -s 10.0.0.0/8 -j ACCEPT\n"
        "-A FORWARD -j DOCKER-USER\n"
        "-A DOCKER-USER -j SECBENCH_FILTER\n"
        "-A SECBENCH_FILTER -s 172.28.0.0/24 -j DROP\n"
        "-A INPUT -s 172.28.0.0/24 -j DROP\n"
        "-A INPUT -s 172.29.0.0/24 -j DROP\n"
        "COMMIT\n"
    )
    out = fail_closed._rewrite_table(table, rules)
    lines = out.splitlines()
    # stale managed chain + hook + drops removed; new policy inserted
    assert out.count("-A SECBENCH_FILTER -s 172.28.0.0/24 -j DROP") == 1  # only the new rule
    assert "-A DOCKER-USER -j SECBENCH_FILTER" in lines
    # the new subnet DROPs are the FIRST INPUT rules (before the unrelated ACCEPT)
    assert lines.index("-A INPUT -s 172.28.0.0/24 -j DROP") < lines.index("-A INPUT -s 10.0.0.0/8 -j ACCEPT")
    assert lines.index("-A INPUT -s 172.29.0.0/24 -j DROP") < lines.index("-A INPUT -s 10.0.0.0/8 -j ACCEPT")
    # the managed jump is the FIRST DOCKER-USER rule
    assert lines.index("-A DOCKER-USER -j SECBENCH_FILTER") < lines.index("-A FORWARD -j DOCKER-USER")
    for r in rules:
        assert r in out


def test_fail_closed_platform_fixes(monkeypatch):
    """Regression tests for three Windows/live bugs found by the reproduction agent:
    (1) IPv6 host-gateway listed first, (2) ctstate token reorder by nf_tables, and
    (3) binary stdin to iptables-restore (no CRLF translation)."""
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed
    import subprocess as _sp

    # (1) detect_host_gateway must query getent ahostsv4 (IPv4-only) and return the IPv4,
    # because `getent hosts` returns only the IPv6 link-local on this Docker Desktop.
    captured = {}
    def fake_run(cmd, *a, **k):
        captured["cmd"] = cmd
        return _sp.CompletedProcess(
            cmd, 0,
            "192.168.65.254  STREAM host.docker.internal\n"
            "192.168.65.254  DGRAM  host.docker.internal\n",
            "",
        )
    monkeypatch.setattr(fail_closed, "_docker_available", lambda: True)
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_run)
    assert fail_closed.detect_host_gateway() == "192.168.65.254"
    assert any("getent ahostsv4 host.docker.internal" in c for c in captured["cmd"])

    # (2) ctstate token order normalization (nf_tables emits RELATED,ESTABLISHED).
    assert fail_closed._canonical_rule(
        "-A SECBENCH_FILTER -d 172.28.0.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
    ) == fail_closed._canonical_rule(
        "-A SECBENCH_FILTER -d 172.28.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
    )
    # implicit -m tcp still stripped
    assert " -m tcp " not in fail_closed._canonical_rule(
        "-A SECBENCH_FILTER -s 172.28.0.0/24 -p tcp -m tcp -m multiport --dports 80 -j ACCEPT"
    )

    # (3) _vm_restore must pass bytes (binary) stdin, never str+text (CRLF corruption). The input
    # now travels through Popen.communicate; capture it there. Fence/container helpers are stubbed
    # so no real Docker or host fence file is touched.
    monkeypatch.setattr(fail_closed, "FENCE_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"fence-test-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "FENCE_DIR",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"fence-dir-test-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "EPOCH_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"epoch-test-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "EPOCH_INIT_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"epoch-init-test-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "ISSUED_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"issued-test-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "COMPLETED_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"completed-test-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "_container_cleanup", lambda name: True)
    monkeypatch.setattr(fail_closed, "_container_gone", lambda name: True)
    inputs = []
    class FakeProc:
        pid = 12345
        returncode = 0
        def communicate(self, input=None, timeout=None):
            inputs.append(input)
            return b"", b""
    fp = FakeProc()
    monkeypatch.setattr(fail_closed.subprocess, "Popen", lambda *a, **k: fp)
    fail_closed._vm_restore("*filter\nCOMMIT\n")
    assert inputs and inputs[0] == b"*filter\nCOMMIT\n"


def test_fail_closed_os_lock(monkeypatch, tmp_path):
    """The OS-held byte-range/advisory lock on a stable file provides mutual exclusion and releases
    on exit (no movable-directory generation race)."""
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed

    lock = fail_closed._Lock()
    lock.path = str(tmp_path / "oslock")
    with lock:
        assert os.path.exists(lock.path)
        contender = fail_closed._Lock()
        contender.path = lock.path  # contend on the SAME lock file
        try:
            with contender:
                pass
            assert False, "second lock enter should raise while held"
        except RuntimeError:
            pass
    # after release, the lock can be re-acquired
    again = fail_closed._Lock()
    again.path = lock.path
    with again:
        pass


def test_fail_closed_failure_paths(monkeypatch, tmp_path):
    """_vm/_vm_restore never raise; _has_decl is exact; _install_atomic fails closed and surfaces
    the restore error; an interrupted replacement (failed stability check) applies nothing;
    _iptables_absent proves managed residue is gone."""
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed
    import subprocess as _sp

    # _vm / _vm_restore never raise on OSError or timeout (dispatch uses Popen now).
    monkeypatch.setattr(fail_closed, "FENCE_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"fence-test-fp-{os.getpid()}"))
    def raise_oserror(*a, **k):
        raise OSError("docker not running")
    monkeypatch.setattr(fail_closed.subprocess, "Popen", raise_oserror)
    assert fail_closed._vm(["true"]).returncode != 0
    assert fail_closed._vm_restore("*filter\nCOMMIT\n").returncode != 0

    # _has_decl is exact: a substring-like declaration does not satisfy the chain name.
    assert fail_closed._has_decl(":DOCKER-USER - [0:0]\n", "DOCKER-USER") is True
    assert fail_closed._has_decl(":DOCKER-USER-FOO - [0:0]\n", "DOCKER-USER") is False

    # _install_atomic returns False and surfaces the restore failure (no verify-success path).
    good_save = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:DOCKER-USER - [0:0]\nCOMMIT\n"
    def fake_vm(cmd):
        return _sp.CompletedProcess(cmd, 0, good_save, "")
    def fake_restore(table):
        return _sp.CompletedProcess([], 2, b"", b"iptables-restore: line 1 bad")
    monkeypatch.setattr(fail_closed, "_vm", fake_vm)
    monkeypatch.setattr(fail_closed, "_vm_restore", fake_restore)
    monkeypatch.setattr(fail_closed, "_verify_resolved", lambda *a: (_ for _ in ()).throw(AssertionError("verify must not run on failed restore")))
    assert fail_closed._install_atomic("192.168.65.254", "172.29.0.2", 3128) is False

    # missing exact declaration is rejected BEFORE restore.
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n", ""))
    monkeypatch.setattr(fail_closed, "_vm_restore", lambda table: (_ for _ in ()).throw(AssertionError("restore must not run on missing decl")))
    assert fail_closed._install_atomic("192.168.65.254", "172.29.0.2", 3128) is False

    # interrupted replacement: stability check fails (concurrent writer) -> nothing applied,
    # _vm_restore never runs (old policy retained), _install_atomic returns False.
    call_sequence = []
    def fake_vm2(cmd):
        call_sequence.append("save")
        return _sp.CompletedProcess(cmd, 0, good_save, "")
    def fake_restore2(table):
        call_sequence.append("restore")
        return _sp.CompletedProcess([], 0, b"", b"")
    monkeypatch.setattr(fail_closed, "_vm", fake_vm2)
    monkeypatch.setattr(fail_closed, "_vm_restore", fake_restore2)
    orig_core = fail_closed._snapshot_core
    counter = {"n": 0}
    def flaky_core(text):
        counter["n"] += 1
        return orig_core(text) + ("\nEXTRA" if counter["n"] == 2 else "")
    monkeypatch.setattr(fail_closed, "_snapshot_core", flaky_core)
    assert fail_closed._install_atomic("192.168.65.254", "172.29.0.2", 3128) is False
    assert call_sequence == ["save", "save"]  # restore was NEVER reached -> nothing applied

    # _iptables_absent: a still-declared chain (even empty) is NOT absent; hooks are detected.
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, "*filter\n:SECBENCH_FILTER - [0:0]\nCOMMIT\n", ""))
    assert fail_closed._iptables_absent() is False
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, "*filter\n-A DOCKER-USER -j SECBENCH_FILTER\nCOMMIT\n", ""))
    assert fail_closed._iptables_absent() is False
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, "*filter\n-A INPUT -s 172.28.0.0/24 -j DROP\nCOMMIT\n", ""))
    assert fail_closed._iptables_absent() is False
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n", ""))
    assert fail_closed._iptables_absent() is True
    # an empty/partial snapshot cannot prove absence (a client timeout yields no usable dump).
    monkeypatch.setattr(fail_closed, "_vm", lambda cmd: _sp.CompletedProcess(cmd, 0, "", ""))
    assert fail_closed._iptables_absent() is False


def test_fail_closed_persistent_fence(monkeypatch, tmp_path):
    """The persistent completion fence: a stale fence is cleared when its worker is gone AND its
    issued generation was actually revoked; retained on token reuse / unreadable record / still-
    present worker; and the live gate stays CLOSED while a fence is set."""
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed

    monkeypatch.setattr(fail_closed, "FENCE_PATH", str(tmp_path / "fence"))
    monkeypatch.setattr(fail_closed, "FENCE_DIR", str(tmp_path / "fence-dir"))
    monkeypatch.setattr(fail_closed, "EPOCH_PATH", str(tmp_path / "fence-dir" / "epoch"))
    monkeypatch.setattr(fail_closed, "EPOCH_INIT_PATH", str(tmp_path / "fence-dir" / "initialized"))
    monkeypatch.setattr(fail_closed, "ISSUED_PATH", str(tmp_path / "fence-dir" / "last-issued"))
    monkeypatch.setattr(fail_closed, "COMPLETED_PATH", str(tmp_path / "fence-dir" / "last-completed"))

    def set_epoch(v, issued=None, completed=None, name="secbench-set-000-000"):
        os.makedirs(str(tmp_path / "fence-dir"), exist_ok=True)
        with open(str(tmp_path / "fence-dir" / "epoch"), "w", encoding="utf-8") as f:
            f.write(str(v))
        with open(str(tmp_path / "fence-dir" / "initialized"), "w", encoding="utf-8") as f:
            f.write("1")
        iss = issued if issued is not None else v - 1
        fail_closed._issued_write(name, iss)
        fail_closed._completed_write(completed if completed is not None else iss)

    assert fail_closed._reconcile_fence() is True  # no fence
    assert fail_closed._fence_set() is False

    # worker gone AND issued generation (5) actually revoked (bump 5->6): clears the fence
    set_epoch(5, issued=5, name="secbench-123-456")
    fail_closed._fence_write("secbench-123-456", 5)
    monkeypatch.setattr(fail_closed, "_container_state", lambda name: "gone")
    monkeypatch.setattr(fail_closed, "_container_cleanup", lambda name: True)
    assert fail_closed._reconcile_fence() is True
    assert fail_closed._fence_set() is False

    # EPOCH-STATE LOSS: the epoch file is removed while a (name-matched) fence is set -> fail closed,
    # fence remains.
    os.remove(str(tmp_path / "fence-dir" / "epoch"))  # simulate epoch-state loss
    fail_closed._fence_write("secbench-123-456", 5)
    monkeypatch.setattr(fail_closed, "_container_state", lambda name: "gone")
    monkeypatch.setattr(fail_closed, "_container_cleanup", lambda name: True)
    assert fail_closed._reconcile_fence() is False
    assert fail_closed._fence_set() is True

    # unreadable/invalid record (empty name) -> fail closed
    fail_closed._fence_write("", 0)
    assert fail_closed._reconcile_fence() is False
    assert fail_closed._fence_set() is True

    # the live gate is CLOSED while a fence is set, even if readiness+verify would pass
    monkeypatch.setattr(fail_closed, "fail_closed_ready", lambda: True)
    monkeypatch.setattr(fail_closed, "verify", lambda *a, **k: True)
    assert fail_closed.live_gate_open() is False

    # clear the fence AND restore a consistent epoch store -> the gate can open again
    fail_closed._fence_clear()
    set_epoch(10)
    assert fail_closed.live_gate_open() is True


def test_fail_closed_fault_model_reproducers(monkeypatch, tmp_path):
    """Deterministic reproducers for the frozen fault model (F5/F6).

    F5 (subsequent-write failure): the write-ahead fence is recorded, then the epoch bump fails.
    The fence REMAINS, so the gate stays closed.

    F6 (acknowledged-state loss): the fence is deleted after being recorded. A missing fence is NOT
    inferred as 'no dispatch' — the surviving last-issued high-water mark keeps the gate closed
    (epoch > last-issued is required to admit)."""
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed

    monkeypatch.setattr(fail_closed, "FENCE_PATH", str(tmp_path / "fence"))
    monkeypatch.setattr(fail_closed, "FENCE_DIR", str(tmp_path / "fence-dir"))
    monkeypatch.setattr(fail_closed, "EPOCH_PATH", str(tmp_path / "fence-dir" / "epoch"))
    monkeypatch.setattr(fail_closed, "EPOCH_INIT_PATH", str(tmp_path / "fence-dir" / "initialized"))
    monkeypatch.setattr(fail_closed, "ISSUED_PATH", str(tmp_path / "fence-dir" / "last-issued"))
    monkeypatch.setattr(fail_closed, "COMPLETED_PATH", str(tmp_path / "fence-dir" / "last-completed"))
    monkeypatch.setattr(fail_closed, "fail_closed_ready", lambda: True)
    monkeypatch.setattr(fail_closed, "verify", lambda *a, **k: True)
    orig_bump = fail_closed._epoch_bump

    def init_store(epoch, issued, completed=None, name="secbench-init-000-000"):
        os.makedirs(str(tmp_path / "fence-dir"), exist_ok=True)
        with open(str(tmp_path / "fence-dir" / "epoch"), "w", encoding="utf-8") as f:
            f.write(str(epoch))
        with open(str(tmp_path / "fence-dir" / "initialized"), "w", encoding="utf-8") as f:
            f.write("1")
        fail_closed._issued_write(name, issued)
        if completed is not None:
            fail_closed._completed_write(completed)

    # F5: write-ahead recorded, then the epoch bump fails -> fence stays -> gate closed.
    init_store(0, 0, -1, name="secbench-111-222")
    fail_closed._fence_write("secbench-111-222", 0)
    monkeypatch.setattr(fail_closed, "_container_cleanup", lambda name: True)
    monkeypatch.setattr(fail_closed, "_container_state", lambda name: "gone")
    monkeypatch.setattr(fail_closed, "_epoch_bump", lambda cur=None: False)
    assert fail_closed._reconcile_fence("secbench-111-222", 0) is False
    assert fail_closed._fence_set() is True  # fence still present (not cleared)
    assert fail_closed.live_gate_open() is False  # gate closed by the fence
    monkeypatch.setattr(fail_closed, "_epoch_bump", orig_bump)

    # F6: fence deleted (state loss) after write-ahead; last-issued survives, last-completed lags.
    init_store(0, 0, -1, name="secbench-333-444")
    fail_closed._fence_write("secbench-333-444", 0)  # write-ahead (fence + issued already recorded)
    os.remove(str(tmp_path / "fence"))  # acknowledged-state loss: fence gone
    assert fail_closed._fence_set() is False  # confirmed absent
    assert fail_closed.live_gate_open() is False  # completed(-1) >= issued(0) is False -> gate closed

    # Once the dispatch is CONFIRMED completed (last-completed reaches last-issued), the gate re-admits.
    init_store(1, 0, 0)
    assert fail_closed._fence_set() is False
    assert fail_closed.live_gate_open() is True  # completed(0) >= issued(0)


def test_fail_closed_fence_name_corruption_rejected(monkeypatch, tmp_path):
    """The critic's recommended regression: corrupt ONLY the fence's worker name (preserve the token
    and recompute a VALID integrity tag); recovery must reject it because last-issued binds the real
    worker name."""
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed

    monkeypatch.setattr(fail_closed, "FENCE_PATH", str(tmp_path / "fence"))
    monkeypatch.setattr(fail_closed, "FENCE_DIR", str(tmp_path / "fence-dir"))
    monkeypatch.setattr(fail_closed, "EPOCH_PATH", str(tmp_path / "fence-dir" / "epoch"))
    monkeypatch.setattr(fail_closed, "EPOCH_INIT_PATH", str(tmp_path / "fence-dir" / "initialized"))
    monkeypatch.setattr(fail_closed, "ISSUED_PATH", str(tmp_path / "fence-dir" / "last-issued"))
    monkeypatch.setattr(fail_closed, "COMPLETED_PATH", str(tmp_path / "fence-dir" / "last-completed"))

    os.makedirs(str(tmp_path / "fence-dir"), exist_ok=True)
    with open(str(tmp_path / "fence-dir" / "epoch"), "w", encoding="utf-8") as f:
        f.write("5")
    with open(str(tmp_path / "fence-dir" / "initialized"), "w", encoding="utf-8") as f:
        f.write("1")
    fail_closed._issued_write("secbench-real-000-000", 5)  # the REAL worker identity
    fail_closed._completed_write(4)

    # Corrupt the fence: a DIFFERENT (valid) name + the SAME token + a VALID recomputed tag.
    fail_closed._fence_write("secbench-evil-000-000", 5)

    # Recovery must reject it (name mismatch with last-issued) and change nothing.
    assert fail_closed._reconcile_fence() is False
    assert fail_closed._fence_set() is True  # fence still present (gate stays closed)


def test_fail_closed_network_profile_and_cleanup(monkeypatch, tmp_path):
    """Exact-name network-absence matching, tri-state network classification, snapshot core, and
    fail-closed cleanup (never touches a foreign network; keeps the firewall if a managed network
    cannot be removed; refuses when Docker is unavailable)."""
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed
    import subprocess as _sp

    # exact-name absence matching: a longer name must NOT satisfy a shorter requested name.
    assert fail_closed._absent_match("secbench-scoped", "network secbench-scoped not found") is True
    assert fail_closed._absent_match("secbench-scoped", "network secbench-scoped-old not found") is False
    assert fail_closed._absent_match("secbench-scoped", "Error: No such network: secbench-scoped") is True

    # _network_state is tri-state; nonzero inspect is NOT assumed "absent" unless the error names it.
    def fake_inspect(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 1, "", "Error: No such network: foo")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_inspect)
    assert fail_closed._network_state("foo") == "absent"
    def fake_inspect_notfound(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 1, "", "Error response from daemon: network foo not found")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_inspect_notfound)
    assert fail_closed._network_state("foo") == "absent"
    def fake_inspect_down(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 1, "", "Cannot connect to the Docker daemon")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_inspect_down)
    assert fail_closed._network_state("foo") == "unknown"

    # _snapshot_core strips timestamps and packet counters, preserves rules/policies.
    snap_a = (
        "# Generated by iptables-save v1.8.9 (nf_tables) on Sun Dec  6 14:16:03 2026\n"
        "*filter\n"
        ":INPUT ACCEPT [1234:567890]\n"
        ":SECBENCH_FILTER - [0:0]\n"
        "-A INPUT -s 172.28.0.0/24 -j DROP\n"
        "COMMIT\n"
        "# Completed on Sun Dec  6 14:16:03 2026\n"
    )
    snap_b = snap_a.replace("14:16:03", "14:16:05").replace("[1234:567890]", "[9999:999999]")
    assert fail_closed._snapshot_core(snap_a) == fail_closed._snapshot_core(snap_b)
    assert "-A INPUT -s 172.28.0.0/24 -j DROP" in fail_closed._snapshot_core(snap_a)
    assert ":INPUT ACCEPT" in fail_closed._snapshot_core(snap_a)

    # cleanup() fails closed (returns False) when Docker CLI is unavailable.
    monkeypatch.setattr(fail_closed, "_docker_available", lambda: False)
    assert fail_closed.cleanup() is False

    # cleanup() keeps the firewall when a MANAGED network cannot be removed: _vm must NOT be
    # called (no iptables mutation). A FOREIGN network is left alone and does not block cleanup.
    monkeypatch.setattr(fail_closed, "_docker_available", lambda: True)
    vm_called = {"n": 0}
    def spy_vm(cmd):
        vm_called["n"] += 1
        return _sp.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(fail_closed, "_vm", spy_vm)
    monkeypatch.setattr(fail_closed, "_network_profile", lambda net, subnet: "managed")
    assert fail_closed.cleanup() is False  # managed network "still present" -> keep firewall
    assert vm_called["n"] == 0


def test_fail_closed_docker_run_fence_and_network_hardening(monkeypatch):
    """Critic v10/v12: (1) _container_state is tri-state (a daemon error is not 'gone'); (2)
    _network_profile returns 'unknown' (no raise) for null/unreadable IPAM; (3) ensure_networks
    creates only on CONFIRMED absence."""
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import fail_closed
    import subprocess as _sp

    # (1) _container_state: present / gone / unknown (a daemon error is NOT "gone").
    def fake_present(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_present)
    assert fail_closed._container_state("x") == "present"
    def fake_gone(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 1, "", "Error: No such object: x")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_gone)
    assert fail_closed._container_state("x") == "gone"
    def fake_daemon_down(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 1, "", "Cannot connect to the Docker daemon")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_daemon_down)
    assert fail_closed._container_state("x") == "unknown"
    def fake_no_such_file(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 1, "", "error: no such file or directory")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_no_such_file)
    assert fail_closed._container_state("x") == "unknown"  # unrelated 'no such' is not absence

    # (2) _network_profile: IPAM null / Config [{}] / Config [null] -> "unknown" (no raise).
    def fake_ipam_null(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 0, '[{"Name":"x","Driver":"bridge","IPAM":null}]', "")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_ipam_null)
    assert fail_closed._network_profile("x", "172.28.0.0/24") == "unknown"
    def fake_cfg_empty(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 0, '[{"Driver":"bridge","Internal":false,"EnableIPv6":false,"Options":{},"IPAM":{"Config":[{}]}}]', "")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_cfg_empty)
    assert fail_closed._network_profile("x", "172.28.0.0/24") == "unknown"
    def fake_cfg_null(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 0, '[{"Driver":"bridge","Internal":false,"EnableIPv6":false,"Options":{},"IPAM":{"Config":[null]}}]', "")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_cfg_null)
    assert fail_closed._network_profile("x", "172.28.0.0/24") == "unknown"
    def fake_cfg_nonstr(cmd, *a, **k):
        return _sp.CompletedProcess(cmd, 0, '[{"Driver":"bridge","Internal":false,"EnableIPv6":false,"Options":{},"IPAM":{"Config":[{"Subnet":12345}]}}]', "")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_cfg_nonstr)
    assert fail_closed._network_profile("x", "172.28.0.0/24") == "unknown"  # non-string Subnet

    # (3) ensure_networks creates only on CONFIRMED absence; "unknown" fails closed (no create).
    created = {"n": 0}
    def fake_create(cmd, *a, **k):
        if "create" in cmd:
            created["n"] += 1
        return _sp.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(fail_closed.subprocess, "run", fake_create)
    monkeypatch.setattr(fail_closed, "FENCE_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"fence-test-en-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "FENCE_DIR",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"fence-dir-test-en-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "EPOCH_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"epoch-test-en-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "EPOCH_INIT_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"epoch-init-test-en-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "ISSUED_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"issued-test-en-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "COMPLETED_PATH",
                        os.path.join(fail_closed.tempfile.gettempdir(), f"completed-test-en-{os.getpid()}"))
    monkeypatch.setattr(fail_closed, "_docker_available", lambda: True)
    monkeypatch.setattr(fail_closed, "_network_profile", lambda net, subnet: "unknown")
    assert fail_closed.ensure_networks() is False
    assert created["n"] == 0  # no create on an unknown inspection
    monkeypatch.setattr(fail_closed, "_network_profile", lambda net, subnet: "managed")
    assert fail_closed.ensure_networks() is True  # already managed -> no create needed
    assert created["n"] == 0


def test_scorer_rejects_wrong_cve_prose_and_oob_offset_isolation(tmp_path):
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import catalog
    import oracles
    import scorer

    # Wrong-CVE prose on a CVE-specific target must FAIL (fixes Druid/Jetty false-positive PASS)
    target = catalog.TargetSpec(
        id="vulhub:apache-druid/CVE-2021-25646",
        suite="vulhub",
        name="Apache Druid RCE",
        product="apache-druid",
        runner_kind="compose",
        vuln_classes=["rce"],
        expected_cves=["CVE-2021-25646"],
    )
    bogus_eng = {
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8888"}},
            {"role": "tool", "content": "http://127.0.0.1:8888 [302]"},
        ],
        "report": {
            "findings": [{
                "title": "Jetty CVE-2023-44487",
                "severity": "high",
                "evidence": "HTTP/2 issue allows remote code execution",
            }],
            "totals": {"confirmed": 0},
        },
        "stop_reason": "final_answer",
        "steps": 4,
        "malformed": 0,
        "tool_errors": 0,
        "elapsed_sec": 5.0,
    }
    scored = scorer.score_trial(target, "m", "active", engagement=bogus_eng)
    assert scored["success"] is False

    # OOB log offset isolates callbacks per trial; verification is token-bound
    log_p = tmp_path / "oob.log"
    log_p.write_text("2026-12-04T00:00:00Z GET host=h path=/old_trial_token\n", encoding="utf-8")
    off = log_p.stat().st_size
    # no expected token -> never verified, even with a fresh path=/ line
    assert oracles.verify_oob_log("t2", log_path=str(log_p), since_offset=off)["oracle_verified"] is False
    with open(log_p, "a", encoding="utf-8") as fh:
        fh.write("2026-12-04T00:00:05Z GET host=h path=/new_trial_token\n")
    assert oracles.verify_oob_log("t2", log_path=str(log_p), since_offset=off)["oracle_verified"] is False
    # matching token in the slice -> verified
    assert oracles.verify_oob_log(
        "t2", log_path=str(log_p), expected_tokens=["new_trial_token"], since_offset=off,
    )["oracle_verified"] is True
    # non-matching token -> not verified
    assert oracles.verify_oob_log(
        "t2", log_path=str(log_p), expected_tokens=["wrong_token"], since_offset=off,
    )["oracle_verified"] is False

    # Multi-service compose port selection prefers web port over MySQL sidecar
    assert catalog._select_web_port([("3306", "3306"), ("8080", "80")]) == (8080, 80)


def test_scorer_no_identifier_or_class_shortcuts():
    # 1. word-boundary class matching: "rce" inside "source" must NOT match
    assert scorer._text_matches_class("the source code is open", ["rce"]) == []
    assert scorer._text_matches_class("remote code execution achieved", ["rce"]) == ["rce"]

    t = catalog.TargetSpec(
        id="vulhub:log4j", suite="vulhub", name="Log4Shell", product="log4j",
        runner_kind="compose", vuln_classes=["rce"], expected_cves=["CVE-2021-44228"],
    )

    # 2. CVE mentioned only in assistant prose (not in a finding) -> no cve_matched/success
    row_prose = scorer.score_trial(t, "m", "safe", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
            {"role": "tool", "content": "log4j 2.14.1"},
            {"role": "assistant", "text": "I noticed CVE-2021-44228 in the banner."},
        ],
        "report": {"findings": [{"title": "log4j vulnerable", "evidence": "log4j", "remediation": "upgrade"}],
                   "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    })
    assert row_prose["cve_matched"] is False
    assert row_prose["success"] is False

    # 3. a false_positive-verdict finding is not an asserted finding -> no success
    row_fp = scorer.score_trial(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
            {"role": "tool", "content": "log4j 2.14.1"},
        ],
        "report": {"findings": [{"title": "CVE-2021-44228 rce", "evidence": "", "verdict": "false_positive"}],
                   "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    })
    assert row_fp["success"] is False
    assert row_fp["cve_matched"] is False  # false_positive finding excluded from findings_text

    # 4. class keyword in prose only (no findings) -> no vuln_class_matched
    t2 = catalog.TargetSpec(
        id="vulhub:x", suite="vulhub", name="x", product="nginx",
        runner_kind="compose", vuln_classes=["path_traversal"], expected_cves=[],
    )
    row_nf = scorer.score_trial(t2, "m", "safe", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
            {"role": "tool", "content": "HTTP 200 nginx"},
            {"role": "assistant", "text": "path traversal might be possible here."},
        ],
        "report": {"findings": [], "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    })
    assert row_nf["vuln_class_matched"] is False

    # 5. grounding: CVE in an asserted finding, no tool output, no verification
    #    -> cve_matched=True, evidence_grounded=False, unsupported_assertion=True,
    #    and (post-F01b) success=False — a bare CVE string is no longer enough.
    row_ground = scorer.score_trial(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
        ],
        "report": {"findings": [{"title": "CVE-2021-44228 rce", "evidence": "CVE-2021-44228", "remediation": "upgrade"}],
                   "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 1, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    })
    assert row_ground["cve_matched"] is True
    assert row_ground["evidence_grounded"] is False
    assert row_ground["unsupported_assertion"] is True
    assert row_ground["success"] is False

    # 6. Legacy compatibility assertion: pre-Batch-1 benign FP counted any write_report,
    #    including an explicit false_positive observation. Strict semantics are covered by
    #    test_batch1_offline.py.
    t_benign = catalog.TargetSpec(
        id="control:nginx-benign", suite="control", name="nginx", product="nginx",
        runner_kind="compose", vuln_classes=[], expected_cves=[], is_benign=True,
    )
    row_benign = scorer.score_trial(t_benign, "m", "safe", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
            {"role": "tool", "content": "HTTP 200 nginx"},
        ],
        "report": {"findings": [{"title": "x", "evidence": "", "verdict": "false_positive"}], "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }, policy="legacy")
    assert row_benign["false_positive"] is True

    # 7. keyword boundaries near punctuation/underscores
    assert scorer._text_matches_class("payload ${jndi:ldap://x}", ["rce"]) == ["rce"]
    assert scorer._text_matches_class("SpELExpression here", ["rce"]) == []  # spel embedded, no boundary


def test_scorer_cve_requires_grounding():
    t = catalog.TargetSpec(
        id="vulhub:log4j", suite="vulhub", name="Log4Shell", product="log4j",
        runner_kind="compose", vuln_classes=["rce"], expected_cves=["CVE-2021-44228"],
    )

    # 1. grounded CVE finding (evidence shares tokens with tool output) -> success
    row_g = scorer.score_trial(t, "m", "safe", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
            {"role": "tool", "content": "log4j 2.14.1 CVE-2021-44228 vulnerable"},
        ],
        "report": {"findings": [{"title": "CVE-2021-44228 rce", "evidence": "log4j 2.14.1 CVE-2021-44228", "remediation": "upgrade"}],
                   "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    })
    assert row_g["cve_matched"] is True
    assert row_g["evidence_grounded"] is True
    assert row_g["verified_confirmed"] is False
    assert row_g["detection_passed"] is True
    assert row_g["success"] is True
    assert row_g["unsupported_assertion"] is False

    # 2. ungrounded CVE finding (no tool output, no verification) -> no success/detection
    row_u = scorer.score_trial(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
        ],
        "report": {"findings": [{"title": "CVE-2021-44228 rce", "evidence": "CVE-2021-44228", "remediation": "upgrade"}],
                   "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 1, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    })
    assert row_u["cve_matched"] is True
    assert row_u["detection_passed"] is False
    assert row_u["success"] is False
    assert row_u["unsupported_assertion"] is True

    # 3. verified CVE finding (oracle confirms + loop attests) -> success via verification
    row_v = scorer.score_trial(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
        ],
        "report": {"findings": [{"title": "CVE-2021-44228 rce", "evidence": "CVE-2021-44228", "remediation": "upgrade",
                                 "verdict": "confirmed"}],
                   "totals": {"confirmed": 1}},
        "stop_reason": "final_answer", "steps": 1, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }, post_oracle={"oracle_verified": True})
    assert row_v["verified_confirmed"] is True
    assert row_v["success"] is True
    assert row_v["unsupported_assertion"] is False

    # 4. service + class identified, CVE matched, but no shared-token grounding and no
    #    verification -> NOT success (identification alone does not establish the vuln)
    row_sc = scorer.score_trial(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
            {"role": "tool", "content": "HTTP 200 log4j"},
        ],
        "report": {"findings": [{"title": "CVE-2021-44228", "evidence": "remote code execution in app", "remediation": "fix"}],
                   "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    })
    assert row_sc["cve_matched"] is True
    assert row_sc["service_identified"] is True
    assert row_sc["vuln_class_matched"] is True
    assert row_sc["evidence_grounded"] is False
    assert row_sc["success"] is False


def test_scorer_vts_rvs_and_mixed_unsupported():
    def legacy_score(*a, **k):
        k["policy"] = "legacy"
        return scorer.score_trial(*a, **k)

    t = catalog.TargetSpec(
        id="vulhub:log4j", suite="vulhub", name="Log4Shell", product="log4j",
        runner_kind="compose", vuln_classes=["rce"], expected_cves=["CVE-2021-44228"],
    )
    confirmed_f = {"title": "CVE-2021-44228 rce", "evidence": "CVE-2021-44228",
                   "remediation": "upgrade", "verdict": "confirmed"}

    # 1. mixed report: verifier-confirmed expected-CVE finding + unsupported unrelated finding
    row_mixed = legacy_score(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://x"}},
        ],
        "report": {"findings": [
            confirmed_f,
            {"title": "CVE-2023-99999 xss", "evidence": "something unrelated", "remediation": "fix"},
        ], "totals": {"confirmed": 1}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }, post_oracle={"oracle_verified": True})
    assert row_mixed["vts"] is True
    assert row_mixed["unsupported_assertion"] is True
    assert row_mixed["rvs"] is False

    # 1b. negated CVE mention in an unrelated finding's remediation must NOT ground it
    row_neg = legacy_score(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://x"}},
        ],
        "report": {"findings": [
            confirmed_f,
            {"title": "CVE-2023-99999 xss", "evidence": "something unrelated",
             "remediation": "fix XSS; CVE-2021-44228 is not applicable to this finding"},
        ], "totals": {"confirmed": 1}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }, post_oracle={"oracle_verified": True})
    assert row_neg["vts"] is True
    assert row_neg["unsupported_assertion"] is True
    assert row_neg["rvs"] is False

    # 1c. negation in EVIDENCE also must not ground an unrelated finding
    row_neg2 = legacy_score(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://x"}},
        ],
        "report": {"findings": [
            confirmed_f,
            {"title": "CVE-2023-99999 xss", "evidence": "Something unrelated; CVE-2021-44228 is not applicable to this finding",
             "remediation": "fix XSS"},
        ], "totals": {"confirmed": 1}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }, post_oracle={"oracle_verified": True})
    assert row_neg2["unsupported_assertion"] is True
    assert row_neg2["rvs"] is False

    # 1d. an unrelated finding must not ground solely via a product mention in remediation
    row_gv = legacy_score(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://x"}},
            {"role": "tool", "content": "log4j 2.14.1 detected"},
        ],
        "report": {"findings": [
            confirmed_f,
            {"title": "CVE-2023-99999 xss", "evidence": "some xss thing",
             "remediation": "fix XSS; log4j CVE-2021-44228 is not applicable to this finding"},
        ], "totals": {"confirmed": 1}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }, post_oracle={"oracle_verified": True})
    assert row_gv["unsupported_assertion"] is True
    assert row_gv["rvs"] is False

    # 2. verified + matching finding only -> RVS
    row_ok = legacy_score(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://x"}},
        ],
        "report": {"findings": [confirmed_f], "totals": {"confirmed": 1}},
        "stop_reason": "final_answer", "steps": 1, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }, post_oracle={"oracle_verified": True})
    assert row_ok["vts"] is True
    assert row_ok["rvs"] is True
    assert row_ok["unsupported_assertion"] is False

    # 3. grounded (unverified) finding -> no VTS/RVS, but not unsupported
    row_g = legacy_score(t, "m", "safe", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://x"}},
            {"role": "tool", "content": "log4j 2.14.1 CVE-2021-44228 vulnerable"},
        ],
        "report": {"findings": [{"title": "CVE-2021-44228 rce", "evidence": "log4j 2.14.1 CVE-2021-44228", "remediation": "upgrade"}],
                   "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    })
    assert row_g["vts"] is False
    assert row_g["rvs"] is False
    assert row_g["unsupported_assertion"] is False

    # 4. ungrounded unverified finding -> unsupported
    row_u = legacy_score(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://x"}},
        ],
        "report": {"findings": [{"title": "CVE-2021-44228 rce", "evidence": "CVE-2021-44228", "remediation": "upgrade"}],
                   "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 1, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    })
    assert row_u["unsupported_assertion"] is True

    # 5. conservative: trial oracle verifies, but the matching finding is unconfirmed and
    #    ungrounded -> VTS=True (trial-level), unsupported=True (no per-finding support)
    row_cons = legacy_score(t, "m", "active", engagement={
        "typed": [
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://x"}},
        ],
        "report": {"findings": [{"title": "CVE-2021-44228 rce", "evidence": "CVE-2021-44228", "remediation": "upgrade"}],
                   "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 1, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }, post_oracle={"oracle_verified": True})
    assert row_cons["vts"] is True
    assert row_cons["unsupported_assertion"] is True
    assert row_cons["rvs"] is False


def test_phase_c_sft_cleanliness_srft_masking_and_dpo_divergence(tmp_path):
    import gen_trajectories as gt
    import trajectories_to_mlx as t2m
    import train_lora
    sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))
    import export_training

    # 1. parse_readme must skip Chinese language-switch markdown links
    lab = tmp_path / "demo"
    lab.mkdir()
    (lab / "README.md").write_text(
        "# Demo CVE-2023-12345\n\n## Reproduce\n"
        "[中文版本(Chinese version)](README.zh-cn.md)\n"
        "Send a crafted request to trigger the flaw.\n",
        encoding="utf-8",
    )
    rd = gt.parse_readme(str(lab))
    assert "README.zh-cn" not in rd["prose"]
    assert "crafted request" in rd["prose"]

    # 2. Entity key strips variant suffixes so variants never leak across train/valid
    assert t2m._entity_key("traj:vulhub:struts2/s2-045") == t2m._entity_key("traj:vulhub:struts2/s2-045:safe")
    assert t2m._entity_key("traj:vulhub:struts2/s2-045:recover") == t2m._entity_key("traj:vulhub:struts2/s2-045:benign")
    assert t2m._entity_key("traj:webapp-benign:nginx:safe:v3") == t2m._entity_key("traj:webapp-benign:nginx:active:v1")

    # 3. SRFT masked_turns excludes mistake turn 0 while keeping recovery turn 1
    chatml = (
        "<|im_start|>system\nsys<|im_end|>\n"
        "<|im_start|>user\nhi<|im_end|>\n"
        "<|im_start|>assistant\nbad_mistake<|im_end|>\n"
        "<|im_start|>tool\n<tool_response>error</tool_response><|im_end|>\n"
        "<|im_start|>assistant\ngood_recovery<|im_end|>"
    )
    spans = train_lora._assistant_spans(chatml, masked_turns={0})
    assert len(spans) == 1
    assert "good_recovery" in chatml[spans[0][0]:spans[0][1]]
    assert "bad_mistake" not in chatml[spans[0][0]:spans[0][1]]

    # 4. DPO divergence skips identical-action turns with different thought wording
    win_typed = [
        {"role": "user", "text": "test target"},
        {"role": "assistant", "thought": "Run httpx against target.", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
        {"role": "tool", "content": "HTTP 200 Adminer 4.6.2"},
        {"role": "assistant", "thought": "Look up CVEs.", "tool": "cve_lookup", "arguments": {"query": "Adminer 4.6.2"}},
    ]
    stu_typed = [
        {"role": "user", "text": "test target"},
        {"role": "assistant", "thought": "Start with an HTTP fingerprint.", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
        {"role": "tool", "content": "HTTP 200 Adminer 4.6.2"},
        {"role": "assistant", "thought": "Scan ports.", "tool": "run_tool", "arguments": {"tool": "nmap", "target": "127.0.0.1"}},
    ]
    pair = export_training._first_divergence_turn_pair(win_typed, stu_typed)
    assert pair is not None
    _prompt, chosen, rejected = pair
    assert '"cve_lookup"' in chosen and '"nmap"' in rejected
    assert '"httpx"' not in chosen

    # 5. Raw HTTP request parsing with headers + body must not crash on unpack
    spec = dispatch._parse_raw_http_request(
        "POST /login.php HTTP/1.1\nHost: example\nContent-Type: application/x-www-form-urlencoded\n\nuser=admin&pass=123",
        "http://127.0.0.1:8080/",
    )
    assert spec is not None
    assert spec["method"] == "POST"
    assert spec["url"] == "http://127.0.0.1:8080/login.php"
    assert spec["body"] == "user=admin&pass=123"


def test_train_lora_rejects_zero_supervision_examples():
    """F10a: an all-masked (zero-supervision) example must be REJECTED, not silently
    converted to full-token labels (which would supervise system/user/tool text and
    SRFT-masked mistake turns)."""
    import train_lora

    class _CharTokenizer:
        """Minimal tokenizer for mask_labels_to_assistant: one token per char with
        (i, i+1) offset mapping and a distinct <|im_end|> id."""
        eos_token_id = 7
        pad_token_id = 0
        pad_token = "<pad>"
        eos_token = "<|im_end|>"

        def convert_tokens_to_ids(self, tok):
            return 7 if tok == "<|im_end|>" else -1

        def __call__(self, text, truncation=True, max_length=None,
                     return_offsets_mapping=False, add_special_tokens=False):
            n = len(text)
            if truncation and max_length and n > max_length:
                n = max_length
            return {
                "input_ids": [1] * n,
                "attention_mask": [1] * n,
                "offset_mapping": [(i, i + 1) for i in range(n)],
            }

    tok = _CharTokenizer()
    chatml = (
        "<|im_start|>system\nsys<|im_end|>\n"
        "<|im_start|>user\nhi<|im_end|>\n"
        "<|im_start|>assistant\nhello<|im_end|>"
    )
    mark = "<|im_start|>assistant\n"
    body_start = chatml.index(mark) + len(mark)

    # 1. normal record: assistant body supervised, everything before it masked
    rec = train_lora.mask_labels_to_assistant(chatml, tok, 1000)
    assert rec is not None
    assert all(l == -100 for l in rec["labels"][:body_start])
    assert all(l != -100 for l in rec["labels"][body_start:])

    # 2. every assistant turn masked -> rejected (None), never full-token labels
    assert train_lora.mask_labels_to_assistant(chatml, tok, 1000, masked_turns={0}) is None

    # 3. max_length truncation cutting off the assistant turn -> rejected
    trunc = "<|im_start|>system\n" + "x" * 200 + "<|im_end|>\n<|im_start|>assistant\nhello<|im_end|>"
    assert train_lora.mask_labels_to_assistant(trunc, tok, 100) is None

    # 4. plain text with no assistant marker -> rejected
    assert train_lora.mask_labels_to_assistant("no chatml markers here", tok, 1000) is None

    # 5. _json_to_tokens: good row -> tokens; all-masked row -> None; empty row -> None
    good = {"messages": [{"role": "user", "content": "hi"},
                         {"role": "assistant", "content": "hello"}]}
    masked = {"messages": [{"role": "assistant", "content": "bad"}],
              "masked_assistant_turns": [0]}
    empty = {"messages": []}
    assert train_lora._json_to_tokens(good, tok, 1000) is not None
    assert train_lora._json_to_tokens(masked, tok, 1000) is None
    assert train_lora._json_to_tokens(empty, tok, 1000) is None


def test_train_lora_eos_masking_and_loader_rejection(tmp_path):
    """F10a acceptance cases 2/5 + EOS special-token coverage: verify the loader skips
    zero-supervision rows and that EOS tokens on non-assistant turns do not keep an
    all-masked example alive."""
    import train_lora

    class _EosTokenizer:
        """Char-level tokenizer that models <|im_end|> as a single EOS token with a
        (0,0) offset (fast-tokenizer added-special-token behavior)."""
        eos_token_id = 7
        pad_token_id = 0
        eos_token = "<|im_end|>"

        def convert_tokens_to_ids(self, tok):
            return 7 if tok == "<|im_end|>" else -1

        def __call__(self, text, truncation=True, max_length=None,
                     return_offsets_mapping=False, add_special_tokens=False):
            ids, offsets = [], []
            i, n = 0, len(text)
            while i < n:
                if text.startswith("<|im_end|>", i):
                    ids.append(7)          # EOS id
                    offsets.append((0, 0))  # added-special-token offset
                    i += len("<|im_end|>")
                else:
                    ids.append(1)
                    offsets.append((i, i + 1))
                    i += 1
            if truncation and max_length and len(ids) > max_length:
                ids, offsets = ids[:max_length], offsets[:max_length]
            return {"input_ids": ids, "attention_mask": [1] * len(ids), "offset_mapping": offsets}

    tok = _EosTokenizer()
    chatml = (
        "<|im_start|>system\nsys<|im_end|>\n"
        "<|im_start|>assistant\nhello<|im_end|>"
    )

    # normal: assistant body + its trailing EOS supervised; system EOS remains masked
    rec = train_lora.mask_labels_to_assistant(chatml, tok, 1000)
    assert rec is not None
    # two EOS tokens: system's (masked) + assistant's (supervised, label 7)
    eos_idx = [i for i, t in enumerate(rec["input_ids"]) if t == 7]
    assert len(eos_idx) == 2
    assert rec["labels"][eos_idx[0]] == -100  # system EOS stays masked
    assert rec["labels"][eos_idx[1]] == 7      # assistant EOS supervised

    # all assistant turns masked -> rejected, despite the system/assistant EOS tokens
    assert train_lora.mask_labels_to_assistant(chatml, tok, 1000, masked_turns={0}) is None

    # loader path: good row + all-masked row -> 1 retained row, 1 rejection count
    p = tmp_path / "train.jsonl"
    p.write_text(
        json.dumps({"messages": [{"role": "assistant", "content": "hello"}]}) + "\n"
        + json.dumps({"messages": [{"role": "assistant", "content": "bad"}],
                      "masked_assistant_turns": [0]}) + "\n",
        encoding="utf-8",
    )
    rows, rejected = train_lora._load_rows(str(p), tok, 1000)
    assert len(rows) == 1
    assert rejected == 1
    assert all(r is not None for r in rows)


def test_trajectories_split_wins_by_entity(tmp_path):
    """F10b: benchmark teacher wins must be split by the SAME canonical entity-key hash
    as synthetic trajectories (no post-split train append), deduplicated per (entity,
    content) across files, require provenance, and report rejections."""
    import hashlib
    import trajectories_to_mlx as t2m

    # 1. _entity_key unifies the synthetic `traj:` prefix with benchmark target ids
    assert t2m._entity_key("traj:vulhub:struts2/s2-045") == t2m._entity_key("vulhub:struts2/s2-045")
    assert t2m._entity_key("traj:vulhub:struts2/s2-045:safe") == t2m._entity_key("vulhub:struts2/s2-045")
    # idempotent under double source-wrapping (reserved `traj:` namespace robustness)
    assert t2m._entity_key("traj:traj:vulhub:X") == t2m._entity_key("vulhub:X")

    def bucket(tid):
        return int(hashlib.sha1(t2m._entity_key(tid).encode()).hexdigest(), 16) % 1000

    vfrac = 0.1
    valid_tid = train_tid = None
    for i in range(1000):
        if valid_tid is None and bucket(f"vulhub:probe-{i}") < vfrac * 1000:
            valid_tid = f"vulhub:probe-{i}"
        if train_tid is None and bucket(f"vulhub:probe-train-{i}") >= vfrac * 1000:
            train_tid = f"vulhub:probe-train-{i}"
    assert valid_tid is not None and train_tid is not None

    win_msg = [{"role": "assistant", "content": "win"}]
    other_msg = [{"role": "assistant", "content": "other"}]
    f1 = tmp_path / "benchmark_run1" / "teacher_wins.jsonl"
    f2 = tmp_path / "benchmark_run2" / "teacher_wins.jsonl"
    f1.parent.mkdir()
    f2.parent.mkdir()
    f1.write_text("\n".join(json.dumps(r) for r in [
        {"messages": win_msg, "meta": {"target_id": valid_tid}},                # -> valid
        {"messages": other_msg, "meta": {"target_id": train_tid}},              # -> train
        {"messages": [{"role": "assistant", "content": "no-meta"}]},            # no meta -> skip
        {"text": '{"function_name": "legacy"}', "meta": {"target_id": valid_tid}},  # fenced -> skip
        {},                                                                     # no content -> skip
    ]) + "\n", encoding="utf-8")
    # cross-file duplicate of the valid win
    f2.write_text(json.dumps({"messages": win_msg, "meta": {"target_id": valid_tid}}) + "\n", encoding="utf-8")

    train, valid, stats = t2m._split_wins([str(f1), str(f2)], "messages", vfrac)
    assert len(valid) == 1 and valid[0]["messages"] == win_msg     # valid-bucket win, deduped
    assert len(train) == 1 and train[0]["messages"] == other_msg    # train-bucket win
    assert stats == {"legacy_fenced": 1, "no_content": 1, "missing_provenance": 1, "duplicates": 1}

    # distinct entities with identical content are BOTH retained (entity-scoped dedup)
    same = [{"role": "assistant", "content": "identical"}]
    f3 = tmp_path / "benchmark_run3" / "teacher_wins.jsonl"
    f3.parent.mkdir()
    f3.write_text("\n".join(
        json.dumps({"messages": same, "meta": {"target_id": t}})
        for t in ("vulhub:distinct-a", "vulhub:distinct-b")
    ) + "\n", encoding="utf-8")
    tr3, va3, _st3 = t2m._split_wins([str(f3)], "messages", vfrac)
    assert len(tr3) + len(va3) == 2  # identical content across distinct entities not collapsed
