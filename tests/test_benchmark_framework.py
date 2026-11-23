"""End-to-end tests for the multi-model benchmark framework (catalog, scorer,
struggle taxonomy, replay runner, resume, Markdown comparison report, and
sanitized training-data exporter)."""
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "agent"))
sys.path.insert(0, os.path.join(REPO, "eval", "benchmark"))

import catalog
import export_training
import llm_backend
import report
import run_benchmark
import scorer


def test_catalog_loads_owasp_controls_and_vulhub(tmp_path):
    # Create a mini Vulhub lab tree
    lab = tmp_path / "struts2" / "s2-045"
    lab.mkdir(parents=True)
    (lab / "docker-compose.yml").write_text(
        "services:\n  web:\n    ports:\n      - '8080:8080'\n", encoding="utf-8"
    )
    (lab / "README.md").write_text(
        "# Struts2 S2-045 Remote Code Execution (CVE-2017-5638)\nOGNL injection RCE.",
        encoding="utf-8",
    )

    all_t = catalog.load_catalog(vulhub_dir=str(tmp_path))
    ids = {t.id for t in all_t}
    assert "owasp:dvwa" in ids
    assert "owasp:juice-shop" in ids
    assert "owasp:webgoat" in ids
    assert "owasp:vampi" in ids
    assert "control:nginx-benign" in ids
    assert "vulhub:struts2/s2-045" in ids

    vh = next(t for t in all_t if t.id == "vulhub:struts2/s2-045")
    assert "CVE-2017-5638" in vh.expected_cves
    assert "rce" in vh.vuln_classes

    # Filtering by suite & tag
    controls = catalog.load_catalog(suites=["control"], vulhub_dir=str(tmp_path))
    assert controls and all(t.is_benign for t in controls)
    quick = catalog.load_catalog(tags=["quick"], vulhub_dir=str(tmp_path))
    assert any(t.id == "owasp:dvwa" for t in quick)


def test_model_spec_parsing_and_openai_chatml():
    specs = run_benchmark.load_model_specs(
        cli_models=["base", "ours", "ollama:qwen3:14b", "openai:gpt-4o-mini@http://localhost:1234/v1"]
    )
    assert len(specs) == 4
    assert specs[0]["is_baseline"] is True
    assert specs[1]["adapter"] == "CURRENT"
    assert specs[2]["backend"] == "ollama" and specs[2]["model"] == "qwen3:14b"
    assert specs[3]["backend"] == "openai_compat" and specs[3]["base_url"] == "http://localhost:1234/v1"

    msgs = llm_backend.chatml_to_messages(
        "<|im_start|>system\nsys<|im_end|>\n<|im_start|>user\nhi<|im_end|>\n"
        "<|im_start|>tool\n<tool_response>ok</tool_response><|im_end|>"
    )
    assert [m["role"] for m in msgs] == ["system", "user", "user"]


def test_scorer_struggle_taxonomy():
    target = catalog.TargetSpec(
        id="vulhub:log4j/cve-2021-44228",
        suite="vulhub",
        name="Log4Shell",
        product="log4j",
        runner_kind="compose",
        vuln_classes=["rce"],
        expected_cves=["CVE-2021-44228"],
    )
    # Trial with loop stall + rag_miss + missed_detection
    eng_fail = {
        "typed": [
            {"role": "user", "text": "test"},
            {"role": "assistant", "thought": "scan", "tool": "run_tool", "arguments": {"tool": "httpx", "target": "http://127.0.0.1:8080"}},
            {"role": "tool", "content": "HTTP 200 log4j"},
            {"role": "assistant", "thought": "rag", "tool": "cve_lookup", "arguments": {"query": "log4j"}},
            {"role": "tool", "content": "1. CVE-2019-00001 unrelated"},
        ],
        "report": {"findings": [], "totals": {"confirmed": 0}},
        "stop_reason": "repeated_identical_call",
        "steps": 3,
        "malformed": 1,
        "tool_errors": 0,
        "elapsed_sec": 2.5,
    }
    scored = scorer.score_trial(target, "baseline", "safe", engagement=eng_fail)
    assert scored["success"] is False
    assert "loop_stall" in scored["struggles"]
    assert "malformed_tool_call" in scored["struggles"]
    assert "rag_miss" in scored["struggles"]
    assert "missed_detection" in scored["struggles"]

    # Infra error excluded from success denominator
    scored_infra = scorer.score_trial(target, "baseline", "safe", infra_error="docker compose failed")
    assert scored_infra["success"] is None
    assert scored_infra["struggles"] == ["infra_error"]


def test_replay_benchmark_resume_report_and_training_export(tmp_path):
    targets = catalog.load_catalog(suites=["owasp", "control"], limit=5, vulhub_dir=str(tmp_path / "empty"))
    models = run_benchmark.load_model_specs(cli_models=["base", "ours", "ollama:extra-teacher"])

    out_root = str(tmp_path / "bench_runs")
    res = run_benchmark.run_benchmark(
        targets=targets,
        models=models,
        mode="safe",
        max_steps=6,
        run_mode="replay",
        run_id="test-run-01",
        out_root=out_root,
    )
    run_dir = res["run_dir"]
    assert os.path.exists(os.path.join(run_dir, "manifest.json"))
    assert os.path.exists(os.path.join(run_dir, "results.jsonl"))
    assert os.path.exists(os.path.join(run_dir, "summary.json"))
    assert os.path.exists(os.path.join(run_dir, "COMPARISON_REPORT.md"))

    md = open(os.path.join(run_dir, "COMPARISON_REPORT.md"), encoding="utf-8").read()
    assert "## 1. Overall Scoreboard" in md
    assert "## 5. Where Each Model Struggled" in md
    assert "baseline-base" in md and "ours-current" in md

    # Verify resume skips already-completed trials cleanly (no duplicate lines)
    n_before = len(open(os.path.join(run_dir, "results.jsonl"), encoding="utf-8").read().splitlines())
    run_benchmark.run_benchmark(
        targets=targets,
        models=models,
        mode="safe",
        max_steps=6,
        run_mode="replay",
        run_id="test-run-01",
        out_root=out_root,
    )
    n_after = len(open(os.path.join(run_dir, "results.jsonl"), encoding="utf-8").read().splitlines())
    assert n_before == n_after == len(targets) * len(models)

    # Export training data treating baseline-base as student (since baseline had scripted struggles)
    exp_out = str(tmp_path / "exported_train")
    exp = export_training.export_benchmark_training(
        run_dir, student="baseline-base", out_dir=exp_out
    )
    assert exp["hard_cases"] >= 1
    assert exp["teacher_wins"] >= 1
    assert exp["preference_pairs"] >= 1

    # Verify teacher_wins.jsonl has valid sanitized ChatML records
    win_rows = [json.loads(l) for l in open(exp["files"]["teacher_wins"], encoding="utf-8") if l.strip()]
    assert win_rows and "<|im_start|>system" in win_rows[0]["text"]
    pref_rows = [json.loads(l) for l in open(exp["files"]["preference_pairs"], encoding="utf-8") if l.strip()]
    assert pref_rows and pref_rows[0]["chosen"] != pref_rows[0]["rejected"]
