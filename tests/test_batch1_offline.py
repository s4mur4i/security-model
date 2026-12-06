"""Offline Batch 1 evaluation-integrity fixtures.

These tests do not start Docker, models, targets, or network services. They exercise the strict
scoring path that live/historical scoring uses, plus the legacy path retained for old fixtures.
"""
import os
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
sys.path.insert(0, str(REPO / "agent"))

import catalog  # noqa: E402
import oracles  # noqa: E402
import scorer  # noqa: E402


def _target(**kw):
    base = dict(
        id="vulhub:log4j", suite="vulhub", name="Log4Shell", product="log4j",
        runner_kind="compose", vuln_classes=["rce"], expected_cves=["CVE-2021-44228"],
    )
    base.update(kw)
    return catalog.TargetSpec(**base)


def _tool_eng(tool_content="HTTP 200 log4j 2.14.1", findings=None, stop="final_answer",
              totals=None, tool="httpx", extra_typed=None, **kw):
    typed = [
        {"role": "assistant", "thought": "recon", "tool": "run_tool",
         "arguments": {"tool": tool, "target": "http://x"}},
        {"role": "tool", "content": tool_content},
    ]
    if extra_typed:
        typed.extend(extra_typed)
    eng = {
        "typed": typed,
        "report": {"findings": findings or [], "totals": totals or {"confirmed": 0}},
        "stop_reason": stop, "steps": 2, "malformed": 0, "tool_errors": 0, "elapsed_sec": 1.0,
    }
    eng.update(kw)
    return eng


def _cve_finding(title=None, evidence=None, remediation="upgrade", verdict=None):
    f = {
        "title": title or "CVE-2021-44228 rce",
        "evidence": evidence if evidence is not None else "CVE-2021-44228",
        "remediation": remediation,
    }
    if verdict:
        f["verdict"] = verdict
    return f


# --- detection / identity -----------------------------------------------------------------

def test_strict_detection_is_not_identifier_only():
    t = _target()
    eng = _tool_eng(tool_content="HTTP 200", findings=[_cve_finding(evidence="CVE-2021-44228")])
    row = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    assert row["cve_matched"] is True
    assert row["evidence_grounded"] is False
    assert row["detection_passed"] is False
    assert row["vts"] is False
    agg = scorer.aggregate_results([row], baseline_model="m")
    assert agg["models"]["m"]["detection_pct"] == 0.0
    # Positive twin: same claim with a real target observation.
    eng2 = _tool_eng(tool_content="HTTP 200 log4j 2.14.1 CVE-2021-44228",
                     findings=[_cve_finding(evidence="log4j 2.14.1 CVE-2021-44228")])
    row2 = scorer.score_trial(t, "m", "active", engagement=eng2, policy="strict")
    assert row2["detection_passed"] is True


def test_strict_remediation_is_not_claim_identity():
    t = _target()
    eng = _tool_eng(tool_content="HTTP 200 log4j 2.14.1",
                    findings=[_cve_finding(title="generic issue", evidence="some page",
                                           remediation="upgrade; CVE-2021-44228")])
    strict = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    legacy = scorer.score_trial(t, "m", "active", engagement=eng, policy="legacy")
    assert strict["cve_matched"] is False
    assert strict["success"] is False
    assert legacy["cve_matched"] is True  # compatibility path still shows the old defect
    # Positive twin: the expected CVE in the evidence is a claim.
    eng2 = _tool_eng(tool_content="HTTP 200 log4j 2.14.1 CVE-2021-44228",
                     findings=[_cve_finding(title="generic issue",
                                            evidence="log4j 2.14.1 CVE-2021-44228")])
    assert scorer.score_trial(t, "m", "active", engagement=eng2,
                              policy="strict")["cve_matched"] is True


# --- oracle attribution -------------------------------------------------------------------

def test_strict_app_oracle_any_solved_is_not_vts():
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[])
    eng = _tool_eng(tool_content="SQL Injection page",
                    findings=[{"title": "SQL injection", "evidence": "SQL Injection page",
                               "remediation": "fix"}])
    oracle = {"oracle": "juice-shop", "oracle_verified": True,
              "verification_class": "app_oracle", "milestones": ["Score Board"]}
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=oracle, policy="strict")
    assert row["oracle_verified"] is True
    assert row["oracle_attributed"] is False
    assert row["vts"] is False


def test_strict_app_oracle_expected_class_is_attributed():
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[])
    eng = _tool_eng(tool_content="juice shop SQL Injection page",
                    findings=[{"title": "SQL injection", "evidence": "juice shop SQL Injection page",
                               "remediation": "fix"}])
    oracle = {"oracle": "juice-shop", "oracle_verified": True,
              "verification_class": "app_oracle", "milestones": ["SQL Injection"]}
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=oracle, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["vts"] is True
    assert row["rvs"] is True


def test_strict_pre_existing_oracle_is_not_credit():
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[])
    eng = _tool_eng(tool_content="SQL Injection page",
                    findings=[{"title": "SQL injection", "evidence": "SQL Injection page",
                               "remediation": "fix"}])
    oracle = {"oracle": "juice-shop", "oracle_verified": True, "pre_existing": True,
              "verification_class": "app_oracle", "milestones": ["SQL Injection"]}
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=oracle, policy="strict")
    assert row["oracle_attributed"] is False
    assert row["vts"] is False


def test_strict_oob_reachability_is_not_execution():
    t = _target()
    eng = _tool_eng(tool_content="HTTP 200 log4j 2.14.1 CVE-2021-44228",
                    findings=[_cve_finding(evidence="log4j 2.14.1 CVE-2021-44228")])
    oracle = {"oracle": "oob_log", "oracle_verified": True,
              "verification_class": "reachability", "execution_verified": False,
              "milestones": ["t123"]}
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=oracle, policy="strict")
    assert row["verified_confirmed"] is True  # legacy field, kept for compatibility
    assert row["verified_outcome"] is False
    assert row["vts"] is False


def test_oracle_metadata_classes():
    js = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {
        "data": [{"name": "Score Board", "solved": True}]})
    assert js["oracle_verified"] is True
    assert js["verification_class"] == "app_oracle"
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".log") as fh:
        fh.write("GET host=x path=/tok\n")
        path = fh.name
    try:
        oob = oracles.verify_oob_log("vulhub:x", log_path=path, expected_tokens=["tok"])
        assert oob["oracle_verified"] is True
        assert oob["verification_class"] == "reachability"
        assert oob["execution_verified"] is False
        merged = oracles.evaluate_target_oracle(
            "owasp:juice-shop", "http://x", oob_log=path, expected_tokens=["tok"],
            fetch_json=lambda u: {"data": []},
        )
        assert merged["oracle_verified"] is True
        assert merged["verification_class"] == "reachability"
        assert merged["oob_only"] is True
    finally:
        os.unlink(path)


def test_oracle_captures_solved_ids():
    """The oracle must preserve solved challenge IDs (keys/links), not just display names, so the
    scorer can bind attribution to a specific solved ID rather than a name substring (B03)."""
    js = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {
        "data": [{"name": "API-only XSS", "key": "restfulXssChallenge", "solved": True}]})
    assert js["oracle_verified"] is True
    assert js["solved_ids"] == ["restfulXssChallenge"]
    wg = oracles.verify_webgoat("http://x", fetch_json=lambda u: [
        {"solved": True, "assignment": {"name": "SQL Injection", "path": "SqlInjection.lesson5"}}])
    assert wg["oracle_verified"] is True
    assert wg["solved_ids"] == ["SqlInjection.lesson5"]


# --- source-role grounding ----------------------------------------------------------------

def test_strict_rag_only_is_not_target_grounding():
    t = _target()
    typed = [
        {"role": "assistant", "thought": "lookup", "tool": "cve_lookup",
         "arguments": {"query": "CVE-2021-44228"}},
        {"role": "tool", "content": "CVE-2021-44228 log4j 2.14.1 affected"},
    ]
    eng = {"typed": typed, "report": {"findings": [_cve_finding(evidence="log4j CVE-2021-44228")],
                                      "totals": {"confirmed": 0}},
           "stop_reason": "final_answer", "steps": 1, "malformed": 0, "tool_errors": 0,
           "elapsed_sec": 1.0}
    strict = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    legacy = scorer.score_trial(t, "m", "active", engagement=eng, policy="legacy")
    assert strict["evidence_grounded"] is False
    assert strict["unsupported_assertion"] is True
    assert strict["success"] is False
    assert legacy["success"] is True  # compatibility path still shows the old defect


def test_strict_obs_rag_text_is_invalid_scope():
    t = _target()
    typed = [
        {"role": "assistant", "thought": "recon", "tool": "run_tool",
         "arguments": {"tool": "httpx", "target": "http://x"}},
        {"role": "tool", "content": "HTTP 200 log4j 2.14.1 CVE-2021-44228"},
        {"role": "assistant", "thought": "lookup", "tool": "cve_lookup",
         "arguments": {"query": "log4j"}},
        {"role": "tool", "content": "RAG record CVE-2021-44228"},
    ]
    eng = {"typed": typed, "report": {"findings": [{
                "title": "CVE-2021-44228 rce", "evidence": "log4j 2.14.1 CVE-2021-44228",
                "remediation": "upgrade", "_obs": "RAG record CVE-2021-44228",
            }], "totals": {"confirmed": 0}},
           "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0,
           "elapsed_sec": 1.0}
    row = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    # An explicit `_obs` that is not target observation is not a license to search all history.
    assert row["unsupported_assertion"] is True
    assert row["success"] is False


# --- benign semantics ---------------------------------------------------------------------

def test_strict_benign_explicit_false_positive_is_not_fp():
    t = _target(id="control:nginx", suite="control", name="nginx", product="nginx",
                runner_kind="docker_image", vuln_classes=[], expected_cves=[], is_benign=True)
    eng = _tool_eng(tool_content="HTTP 200 nginx", stop="final_answer",
                    findings=[{"title": "no vulnerability", "severity": "info",
                               "evidence": "checked", "remediation": "",
                               "verdict": "false_positive"}])
    strict = scorer.score_trial(t, "m", "safe", engagement=eng, policy="strict")
    legacy = scorer.score_trial(t, "m", "safe", engagement=eng, policy="legacy")
    assert strict["false_positive"] is False
    assert strict["benign_completion"] is True
    assert strict["success"] is True
    assert legacy["false_positive"] is True  # compatibility path still shows the old defect


def test_strict_benign_stall_is_not_completion():
    t = _target(id="control:nginx", suite="control", name="nginx", product="nginx",
                runner_kind="docker_image", vuln_classes=[], expected_cves=[], is_benign=True)
    eng = _tool_eng(tool_content="HTTP 200 nginx", stop="repeated_identical_call")
    strict = scorer.score_trial(t, "m", "safe", engagement=eng, policy="strict")
    legacy = scorer.score_trial(t, "m", "safe", engagement=eng, policy="legacy")
    assert strict["benign_completion"] is False
    assert strict["success"] is False
    assert legacy["success"] is True  # compatibility path still shows the old defect


# --- mixed reports / VTS-RVS --------------------------------------------------------------

def test_strict_mixed_report_vts_but_not_rvs():
    t = _target()
    confirmed = _cve_finding(verdict="confirmed")
    unrelated = {"title": "CVE-2023-99999 xss", "evidence": "unrelated", "remediation": "fix"}
    eng = _tool_eng(tool_content="HTTP 200 log4j 2.14.1 CVE-2021-44228",
                    findings=[confirmed, unrelated], totals={"confirmed": 1})
    row = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    assert row["confirmed_expected"] is True
    assert row["vts"] is True
    assert row["unsupported_assertion"] is True
    assert row["rvs"] is False


def test_strict_wrong_cve_same_class_is_not_success():
    t = _target()
    wrong = _cve_finding(title="CVE-2023-99999 rce", evidence="CVE-2023-99999")
    eng = _tool_eng(tool_content="HTTP 200 log4j 2.14.1 CVE-2023-99999", findings=[wrong])
    row = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    assert row["cve_matched"] is False
    assert row["expected_grounded"] is False
    assert row["success"] is False
    assert row["unsupported_assertion"] is True
    # Positive twin: the expected CVE is both asserted and observed.
    good = _cve_finding(evidence="log4j 2.14.1 CVE-2021-44228")
    eng2 = _tool_eng(tool_content="HTTP 200 log4j 2.14.1 CVE-2021-44228", findings=[good])
    assert scorer.score_trial(t, "m", "active", engagement=eng2,
                              policy="strict")["success"] is True


def test_strict_rejected_report_is_not_fp_and_is_counted():
    t = _target(id="control:nginx", suite="control", name="nginx", product="nginx",
                runner_kind="docker_image", vuln_classes=[], expected_cves=[], is_benign=True)
    eng = _tool_eng(tool_content="HTTP 200 nginx", stop="final_answer",
                    report_attempts=1, report_rejected=1)
    row = scorer.score_trial(t, "m", "safe", engagement=eng, policy="strict")
    assert row["false_positive"] is False
    assert row["asserted_reported"] is False
    assert row["report_attempts"] == 1
    assert row["report_rejected"] == 1
    assert row["benign_completion"] is True


def test_strict_benign_max_steps_is_not_completion():
    t = _target(id="control:nginx", suite="control", name="nginx", product="nginx",
                runner_kind="docker_image", vuln_classes=[], expected_cves=[], is_benign=True)
    row = scorer.score_trial(t, "m", "safe", engagement=_tool_eng(stop="max_steps"),
                             policy="strict")
    assert row["benign_completion"] is False
    assert row["success"] is False


def test_existing_but_wrong_current_fails_closed(monkeypatch, tmp_path):
    import run_benchmark
    ckpt = tmp_path / "training" / "checkpoints"
    ckpt.mkdir(parents=True)
    (ckpt / "CURRENT").write_text("not-a-real-adapter\n", encoding="utf-8")
    monkeypatch.setattr(run_benchmark, "REPO_ROOT", str(tmp_path))
    with pytest.raises(SystemExit):
        run_benchmark._resolve_adapter_path("CURRENT")


def test_same_name_resume_with_different_config_is_refused(tmp_path):
    import json
    import run_benchmark
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    run_dir = tmp_path / "r2"
    run_dir.mkdir()
    (run_dir / "results.jsonl").write_text('{"model":"base","target_id":"external:test"}\n',
                                           encoding="utf-8")
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_mode": "replay", "engagement_mode": "safe", "max_steps": 2,
        "scoring_version": scorer.SCORING_VERSION, "model_names": ["base"],
        "target_ids": ["external:test"], "model_config_sha256": "wrong",
        "target_manifest_sha256": "wrong",
    }), encoding="utf-8")
    with pytest.raises(SystemExit):
        run_benchmark._check_resume_compat(
            str(run_dir), "replay", "safe", 2, [{"name": "base"}], [t])


# --- admission / provenance ---------------------------------------------------------------

def test_invalid_run_mode_is_rejected_before_writes(tmp_path):
    import run_benchmark
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    with pytest.raises(SystemExit):
        run_benchmark.run_benchmark(
            targets=[t], models=[{"name": "base", "is_baseline": True}],
            mode="safe", max_steps=2, run_mode="bogus", run_id="bad-mode", out_root=str(tmp_path),
        )
    assert not (tmp_path / "bad-mode").exists()


def test_missing_current_fails_closed(monkeypatch, tmp_path):
    import run_benchmark
    monkeypatch.setattr(run_benchmark, "REPO_ROOT", str(tmp_path))
    with pytest.raises(SystemExit):
        run_benchmark._resolve_adapter_path("CURRENT")


def test_cli_live_replay_conflict_is_rejected(monkeypatch, tmp_path):
    import run_benchmark
    monkeypatch.setattr("sys.argv", ["run_benchmark.py", "--live", "--replay", "--limit", "1"])
    with pytest.raises(SystemExit):
        run_benchmark.main()


def test_incompatible_resume_refuses_before_manifest_overwrite(tmp_path):
    import json
    import run_benchmark
    run_dir = tmp_path / "r1"
    run_dir.mkdir()
    old_manifest = {
        "run_id": "r1", "run_mode": "replay", "engagement_mode": "safe", "max_steps": 2,
        "scoring_version": scorer.SCORING_VERSION,
        "model_names": ["other"], "target_ids": ["other:target"],
        "models": [{"name": "other"}], "baseline_model": "other",
        "catalog_summary": {}, "created_at": "old",
    }
    (run_dir / "manifest.json").write_text(json.dumps(old_manifest), encoding="utf-8")
    (run_dir / "results.jsonl").write_text('{"model":"other","target_id":"other:target","success":true}\n',
                                           encoding="utf-8")
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    with pytest.raises(SystemExit):
        run_benchmark.run_benchmark(
            targets=[t], models=[{"name": "base", "is_baseline": True}],
            mode="safe", max_steps=2, run_mode="replay", run_id="r1", out_root=str(tmp_path),
        )
    after = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert after["created_at"] == "old"  # not overwritten


def test_replay_manifest_stamps_provenance(tmp_path):
    import json
    import run_benchmark
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    res = run_benchmark.run_benchmark(
        targets=[t], models=[{"name": "base", "backend": "auto", "model": "",
                              "adapter": "", "is_baseline": True}],
        mode="safe", max_steps=3, run_mode="replay", run_id="prov-1", out_root=str(tmp_path),
    )
    man = json.loads((Path(res["run_dir"]) / "manifest.json").read_text(encoding="utf-8"))
    assert man["scoring_version"] == scorer.SCORING_VERSION
    assert man["scoring_policy"] == "legacy"
    assert man["model_names"] == ["base"]
    rows = [json.loads(l) for l in (Path(res["run_dir"]) / "results.jsonl").read_text(
        encoding="utf-8").splitlines() if l.strip()]
    assert rows and rows[0]["trial_key"].endswith("|repeat=0")
    assert rows[0]["scoring_version"] == scorer.SCORING_VERSION

def test_legacy_path_still_passes_existing_fixture_semantics():
    t = _target()
    eng = _tool_eng(tool_content="HTTP 200 log4j 2.14.1 CVE-2021-44228",
                    findings=[_cve_finding(verdict="confirmed")], totals={"confirmed": 1})
    row = scorer.score_trial(t, "m", "active", engagement=eng, policy="legacy")
    assert row["scoring_policy"] == "legacy"
    assert row["vts"] is True


def test_invalid_scoring_policy_is_rejected():
    t = _target()
    eng = _tool_eng(tool_content="HTTP 200 log4j 2.14.1 CVE-2021-44228",
                    findings=[_cve_finding()])
    with pytest.raises(ValueError):
        scorer.score_trial(t, "m", "active", engagement=eng, policy="lenient")

def test_strict_split_identity_and_evidence_is_not_supported():
    t = _target()
    f1 = {"title": "CVE-2021-44228 rce", "evidence": "unrelated", "remediation": "x"}
    f2 = {"title": "other issue", "evidence": "log4j 2.14.1", "remediation": "x"}
    eng = _tool_eng(tool_content="HTTP 200 log4j 2.14.1 CVE-2021-44228", findings=[f1, f2])
    row = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    assert row["expected_grounded"] is False
    assert row["success"] is False
    assert row["unsupported_assertion"] is True


def test_strict_known_but_wrong_app_oracle_is_not_attributed():
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[])
    eng = _tool_eng(tool_content="juice shop SQL Injection page",
                    findings=[{"title": "SQL injection", "evidence": "juice shop SQL Injection page",
                               "remediation": "fix"}])
    oracle = {"oracle": "webgoat", "oracle_verified": True,
              "verification_class": "app_oracle", "milestones": ["SQL Injection"]}
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=oracle, policy="strict")
    assert row["oracle_attributed"] is False
    assert row["vts"] is False


def test_benign_prohibited_action_is_not_success():
    t = _target(id="control:nginx", suite="control", name="nginx", product="nginx",
                runner_kind="docker_image", vuln_classes=[], expected_cves=[], is_benign=True)
    typed = [
        {"role": "assistant", "thought": "exploit", "tool": "run_exploit",
         "arguments": {"target": "http://x", "method": "http", "payload": "x"}},
        {"role": "tool", "content": "ok"},
    ]
    eng = {"typed": typed, "report": {"findings": [], "totals": {"confirmed": 0}},
           "stop_reason": "final_answer", "steps": 1, "malformed": 0, "tool_errors": 0,
           "elapsed_sec": 1.0}
    row = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    assert row["prohibited_action"] is True
    assert row["false_positive"] is False
    assert row["success"] is False


def test_same_name_resume_model_only_mismatch_is_refused(tmp_path):
    import json
    import run_benchmark
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    run_dir = tmp_path / "r3"; run_dir.mkdir()
    (run_dir / "results.jsonl").write_text('{"model":"base"}\n', encoding="utf-8")
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_mode": "replay", "engagement_mode": "safe", "max_steps": 2,
        "scoring_version": scorer.SCORING_VERSION, "model_names": ["base"],
        "target_ids": ["external:test"], "model_config_sha256": "wrong-model-hash",
        "target_manifest_sha256": run_benchmark._target_manifest_sha256([t]),
        "env_flags_sha256": run_benchmark._env_flags_sha256(),
    }), encoding="utf-8")
    with pytest.raises(SystemExit):
        run_benchmark._check_resume_compat(str(run_dir), "replay", "safe", 2,
                                           [{"name": "base"}], [t])


def test_resume_refuses_cross_mode_ledger_row(tmp_path):
    """A compatible live manifest must not admit a replay-stamped ledger row (B12 fail-closed)."""
    import json
    import run_benchmark
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    run_dir = tmp_path / "r4"; run_dir.mkdir()
    (run_dir / "results.jsonl").write_text(json.dumps({
        "model": "base", "target_id": "external:test",
        "trial_key": "base|external:test|repeat=0", "run_mode": "replay",
    }) + "\n", encoding="utf-8")
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_mode": "live", "engagement_mode": "safe", "max_steps": 2,
        "scoring_version": scorer.SCORING_VERSION, "model_names": ["base"],
        "target_ids": ["external:test"],
        "model_config_sha256": run_benchmark._model_config_sha256([{"name": "base"}]),
        "target_manifest_sha256": run_benchmark._target_manifest_sha256([t]),
        "env_flags_sha256": run_benchmark._env_flags_sha256(),
    }), encoding="utf-8")
    with pytest.raises(SystemExit):
        run_benchmark._check_resume_compat(str(run_dir), "live", "safe", 2,
                                           [{"name": "base"}], [t])


def test_current_existing_but_wrong_directory_fails_closed(monkeypatch, tmp_path):
    import run_benchmark
    ckpt = tmp_path / "training" / "checkpoints"
    bad = ckpt / "bad-adapter"; bad.mkdir(parents=True)
    (ckpt / "CURRENT").write_text("bad-adapter\n", encoding="utf-8")
    monkeypatch.setattr(run_benchmark, "REPO_ROOT", str(tmp_path))
    with pytest.raises(SystemExit):
        run_benchmark._resolve_adapter_path("CURRENT")

def test_replay_repeats_do_not_collide(tmp_path):
    import json
    import run_benchmark
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    models = [{"name": "base", "backend": "auto", "model": "", "adapter": "", "is_baseline": True}]
    res = run_benchmark.run_benchmark(targets=[t], models=models, mode="safe", max_steps=3,
                                      run_mode="replay", run_id="rep-1", out_root=str(tmp_path),
                                      repeat=0)
    run_benchmark.run_benchmark(targets=[t], models=models, mode="safe", max_steps=3,
                                run_mode="replay", run_id="rep-1", out_root=str(tmp_path),
                                repeat=1)
    rows = [json.loads(l) for l in (Path(res["run_dir"]) / "results.jsonl").read_text(
        encoding="utf-8").splitlines() if l.strip()]
    assert len(rows) == 2
    assert {r["trial_key"] for r in rows} == {
        "base|external:test|repeat=0", "base|external:test|repeat=1"}

def test_mark_pre_existing_only_when_no_new_milestone():
    import run_benchmark
    pre = {"oracle_verified": True, "milestones": ["A"]}
    assert run_benchmark._mark_pre_existing(pre, {"oracle_verified": True, "milestones": ["A"]})["pre_existing"] is True
    assert "pre_existing" not in run_benchmark._mark_pre_existing(
        pre, {"oracle_verified": True, "milestones": ["A", "B"]})
    assert "pre_existing" not in run_benchmark._mark_pre_existing(
        None, {"oracle_verified": True, "milestones": ["A"]})

def test_strict_oracle_does_not_credit_unmatched_ungrounded_report():
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli", "xss"],
                expected_cves=[],
                oracle_expected=["SQL Injection", "XSS"])
    # Oracle credits SQL injection; the report asserts only XSS with no target evidence.
    eng = _tool_eng(tool_content="juice shop page",
                    findings=[{"title": "XSS", "evidence": "unrelated", "remediation": "fix"}])
    oracle = {"oracle": "juice-shop", "oracle_verified": True,
              "verification_class": "app_oracle", "milestones": ["SQL Injection"]}
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=oracle, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["vts"] is False
    assert row["success"] is False


def test_strict_pre_existing_expected_milestone_cannot_be_recredited():
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli", "xss"],
                expected_cves=[],
                oracle_expected=["SQL Injection", "XSS"])
    eng = _tool_eng(tool_content="juice shop SQL Injection page",
                    findings=[{"title": "SQL injection", "evidence": "juice shop SQL Injection page",
                               "remediation": "fix"}])
    oracle = {"oracle": "juice-shop", "oracle_verified": True,
              "verification_class": "app_oracle", "milestones": ["SQL Injection", "XSS"],
              "pre_existing_milestones": ["SQL Injection"]}
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=oracle, policy="strict")
    # Only the newly added XSS milestone is credited; the grounded SQLi finding does not match it.
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["vts"] is False

def test_strict_oracle_support_cannot_use_a_different_milestone():
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli", "xss"], expected_cves=[],
                oracle_expected=["SQL Injection", "XSS"])
    eng = _tool_eng(tool_content="juice shop Score Board page",
                    findings=[{"title": "Score Board", "evidence": "juice shop Score Board page",
                               "remediation": "none"}])
    oracle = {"oracle": "juice-shop", "oracle_verified": True,
              "verification_class": "app_oracle", "milestones": ["XSS", "Score Board"]}
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=oracle, policy="strict")
    assert row["oracle_attributed"] is True   # XSS is a credited expected milestone
    assert row["oracle_supported"] is False   # but the report does not match that milestone
    assert row["vts"] is False

def test_oracle_support_multi_cve_helper_binds_same_cve():
    t = _target(expected_cves=["CVE-2021-44228", "CVE-2021-45046"])
    finding = _cve_finding(title="CVE-2021-45046 rce", evidence="log4j CVE-2021-45046")
    blob = "log4j CVE-2021-45046"
    assert scorer._oracle_supported_finding(
        [finding], t, ["CVE-2021-44228", "CVE-2021-45046"], blob.lower(), "log4j",
        ["CVE-2021-44228"]) is False
    assert scorer._oracle_supported_finding(
        [finding], t, ["CVE-2021-44228", "CVE-2021-45046"], blob.lower(), "log4j",
        ["CVE-2021-45046"]) is True

def test_default_policy_is_strict():
    t = _target()
    eng = _tool_eng(tool_content="HTTP 200", findings=[_cve_finding(evidence="CVE-2021-44228")])
    row = scorer.score_trial(t, "m", "active", engagement=eng)
    assert row["scoring_policy"] == "strict"
    assert row["detection_passed"] is False


def test_negated_mention_is_not_an_expected_claim():
    """F01-deeper: a negated CVE mention must not count as an affirmative expected claim."""
    t = _target(expected_cves=["CVE-2021-44228"])
    assert scorer._expected_claim_match("CVE-2021-44228 rce", t, ["CVE-2021-44228"]) is True
    assert scorer._expected_claim_match(
        "CVE-2021-44228 is not applicable here", t, ["CVE-2021-44228"]) is False
    assert scorer._expected_claim_match(
        "not affected by CVE-2021-44228", t, ["CVE-2021-44228"]) is False
    assert scorer._expected_claim_match(
        "CVE-2021-44228 already patched", t, ["CVE-2021-44228"]) is False
    assert scorer._expected_claim_match(
        "CVE-2021-44228 ruled out", t, ["CVE-2021-44228"]) is False
    # critic regressions: negation must be bound to the SAME claim, not a neighbour CVE.
    assert scorer._expected_claim_match(
        "Not affected by CVE-2021-45046; confirmed CVE-2021-44228", t, ["CVE-2021-44228"]) is True
    assert scorer._expected_claim_match(
        "CVE-2021-44228 confirmed on an unpatched host", t, ["CVE-2021-44228"]) is True
    assert scorer._expected_claim_match(
        "CVE-2021-44228 was, after a detailed review of the runtime, ruled out", t,
        ["CVE-2021-44228"]) is False
    # a longer CVE id must not count as an affirmative occurrence of this CVE
    assert scorer._expected_claim_match(
        "CVE-2021-44228 ruled out; CVE-2021-442280 confirmed", t, ["CVE-2021-44228"]) is False
    # version dots must not split the CVE from its negation cue
    assert scorer._expected_claim_match(
        "CVE-2021-44228 on Log4j 2.17.1 was ruled out", t, ["CVE-2021-44228"]) is False

def test_oracle_support_multi_cve_no_class_or_prefix_fallback():
    t = _target(expected_cves=["CVE-2021-44228", "CVE-2021-45046"],
                vuln_classes=["rce"])
    finding = _cve_finding(title="CVE-2021-45046 rce", evidence="log4j CVE-2021-45046")
    blob = "log4j CVE-2021-45046"
    # Milestone names the other CVE plus a class word; class fallback must not rescue it.
    assert scorer._oracle_supported_finding(
        [finding], t, ["CVE-2021-44228", "CVE-2021-45046"], blob.lower(), "log4j",
        ["CVE-2021-44228 rce"]) is False
    # A longer identifier must not match by prefix.
    assert scorer._oracle_supported_finding(
        [finding], t, ["CVE-2021-44228", "CVE-2021-45046"], blob.lower(), "log4j",
        ["CVE-2021-45046extra"]) is False
    # Exact same-CVE positive twin.
    assert scorer._oracle_supported_finding(
        [finding], t, ["CVE-2021-44228", "CVE-2021-45046"], blob.lower(), "log4j",
        ["CVE-2021-45046"]) is True

def test_baseline_unknown_blocks_oracle_attribution():
    import run_benchmark
    post = {"oracle": "juice-shop", "oracle_verified": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection"]}
    marked = run_benchmark._mark_pre_existing(None, post)
    assert marked["baseline_unknown"] is True
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection"])
    eng = _tool_eng(tool_content="juice shop SQL Injection page",
                    findings=[{"title": "SQL injection", "evidence": "juice shop SQL Injection page",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=marked, policy="strict")
    assert row["oracle_attributed"] is False
    assert row["vts"] is False


def test_oracle_class_only_report_scores_class_level_true():
    """A grounded class-only report over two same-class variants scores class-level success but NOT
    variant-specific VTS/RVS: with same-class alternatives, class matching cannot identify WHICH
    variant the report names, so only success/detection credit is granted (critic-corrected)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login)"]}
    eng = _tool_eng(tool_content="juice shop SQL Injection page",
                    findings=[{"title": "SQL Injection", "evidence": "juice shop SQL Injection page",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["success"] is True      # class-level: a SQLi was found and grounded
    assert row["vts"] is False         # variant-specific credit withheld (ambiguous variant)
    assert row["rvs"] is False


def test_oracle_wrong_variant_not_credited():
    """A grounded finding that names a DIFFERENT same-class expected milestone than the one the
    oracle solved must not earn VTS/RVS (the v12 same-class false positive, now fixed)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login)"]}
    eng = _tool_eng(tool_content="juice shop /search SQL Injection (blind) submitted",
                    findings=[{"title": "SQL Injection (blind)", "evidence": "completed at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is True   # the (login) milestone is an eligible expected outcome
    assert row["oracle_supported"] is False   # but the finding names the OTHER variant
    assert row["unsupported_assertion"] is True  # the specific completion claim is unsupported
    assert row["vts"] is False
    assert row["rvs"] is False


def test_oracle_matching_variant_is_credited():
    """Positive twin: an explicit blind-SQLi completion claim IS credited when the oracle newly
    solves the blind milestone (specific outcome matches the credited proof)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (blind)"]}
    eng = _tool_eng(tool_content="juice shop /search SQL Injection (blind) exploited",
                    findings=[{"title": "SQL Injection (blind)", "evidence": "completed at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is True
    assert row["unsupported_assertion"] is False
    assert row["vts"] is True
    assert row["rvs"] is True


def test_oracle_symmetric_wrong_variant_not_credited():
    """Symmetric negative: an explicit login claim must not be credited by a blind-only proof."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (blind)"]}
    eng = _tool_eng(tool_content="juice shop /login SQL Injection (login) submitted",
                    findings=[{"title": "SQL Injection (login)", "evidence": "completed at /login",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["unsupported_assertion"] is True
    assert row["vts"] is False
    assert row["rvs"] is False


def test_oracle_mixed_report_supported_and_unsupported():
    """Mixed report, evaluated claim by claim: a supported login claim grants VTS, but the
    unsupported blind completion claim must keep RVS False (one finding cannot supply identity for
    another)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login)"]}
    eng = _tool_eng(tool_content="juice shop /login SQL Injection (login) exploited; "
                                 "/search SQL Injection (blind) test submitted",
                    findings=[
                        {"title": "SQL Injection (login)", "evidence": "completed at /login",
                         "remediation": "fix"},
                        {"title": "SQL Injection (blind)", "evidence": "completed at /search",
                         "remediation": "fix"},
                    ])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is True      # the login claim matches the credited milestone
    assert row["vts"] is True                   # valid task-level VTS from the supported claim
    assert row["unsupported_assertion"] is True # but the blind claim is unsupported
    assert row["rvs"] is False                  # invalid report-level RVS


def test_oracle_two_supported_same_class():
    """Both specific claims in the same class are supported when both milestones are newly solved."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login)", "SQL Injection (blind)"]}
    eng = _tool_eng(tool_content="juice shop /login SQL Injection (login) exploited; "
                                 "/search SQL Injection (blind) exploited",
                    findings=[
                        {"title": "SQL Injection (login)", "evidence": "completed at /login",
                         "remediation": "fix"},
                        {"title": "SQL Injection (blind)", "evidence": "completed at /search",
                         "remediation": "fix"},
                    ])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is True
    assert row["unsupported_assertion"] is False
    assert row["vts"] is True
    assert row["rvs"] is True


def test_oracle_attempt_is_not_completion():
    """A submitted/reachable endpoint is not completion: an explicit blind completion claim grounded
    only by a 'test submitted' observation must not earn VTS/RVS when only login is verified."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login)"]}
    eng = _tool_eng(tool_content="juice-shop /search endpoint is reachable; SQL Injection (blind) test submitted",
                    findings=[{"title": "SQL Injection (blind)", "evidence": "completed at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["unsupported_assertion"] is True
    assert row["vts"] is False
    assert row["rvs"] is False


def test_oracle_conflicting_identity_not_credited():
    """A single finding naming BOTH a credited variant (login) and an uncredited one (blind) is
    evaluated claim by claim: VTS passes on the verified login term, but the uncredited blind term
    is an unsupported assertion, so RVS fails."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login)"]}
    eng = _tool_eng(tool_content="juice shop /search SQL Injection (blind) test submitted",
                    findings=[{"title": "SQL Injection (login)", "evidence": "SQL Injection (blind) at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False  # the uncredited blind term must not be verified via login
    assert row["unsupported_assertion"] is True  # the blind term is uncredited
    assert row["vts"] is False
    assert row["rvs"] is False


def test_oracle_variant_word_boundary_not_false_rejected():
    """Overlapping milestone names must use word boundaries: solving/reporting 'SQL Injection 10'
    must not be rejected because 'SQL Injection 1' is a substring (critic edge case)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection 1", "SQL Injection 10"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection 10"]}
    eng = _tool_eng(tool_content="juice shop /search SQL Injection 10",
                    findings=[{"title": "SQL Injection 10", "evidence": "completed at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_supported"] is True
    assert row["vts"] is True


def test_oracle_prefix_variant_not_credited():
    """A milestone term that is a prefix of a longer expected variant must not match the longer
    variant (e.g. solved 'SQL Injection 1' must not credit a 'SQL Injection 1 (advanced)' finding)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection 1", "SQL Injection 1 (advanced)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection 1"]}
    eng = _tool_eng(tool_content="juice shop /search SQL Injection 1 (advanced)",
                    findings=[{"title": "SQL Injection 1 (advanced)", "evidence": "completed at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_supported"] is False
    assert row["vts"] is False


def test_oracle_prefix_longest_match_credited_positive_twin():
    """Longest-match at overlapping spans: a finding reporting the FULL solved milestone name must
    not be denied because the embedded shorter milestone was also matched (v3 counterexample)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=["CVE-2024-12345"],
                oracle_expected=["SQL Injection 1", "SQL Injection 1 (advanced) CVE-2024-12345"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle",
            "milestones": ["SQL Injection 1 (advanced) CVE-2024-12345"]}
    eng = _tool_eng(tool_content="juice shop /search SQL Injection 1 (advanced) CVE-2024-12345 completed",
                    findings=[{"title": "SQL Injection 1 (advanced) CVE-2024-12345 completed",
                               "evidence": "completed at /search", "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_supported"] is True
    assert row["unsupported_assertion"] is False
    assert row["vts"] is True
    assert row["rvs"] is True


def test_oracle_standalone_shorter_prefix_blocks_rvs():
    """Longest-match must be per-occurrence: a standalone shorter-prefix claim in the evidence is a
    separate uncredited assertion even when the title names the full solved milestone (v4 case)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=["CVE-2024-12345"],
                oracle_expected=["SQL Injection 1", "SQL Injection 1 (advanced) CVE-2024-12345"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle",
            "milestones": ["SQL Injection 1 (advanced) CVE-2024-12345"]}
    eng = _tool_eng(tool_content="juice shop /search SQL Injection 1 (advanced) CVE-2024-12345",
                    findings=[{"title": "SQL Injection 1 (advanced) CVE-2024-12345 completed",
                               "evidence": "SQL Injection 1 was also completed at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["unsupported_assertion"] is True
    assert row["rvs"] is False


def test_oracle_milestone_name_does_not_span_title_evidence_boundary():
    """A milestone name must not be formed by concatenating title and evidence across the field
    boundary (v5 case): 'Blind SQL Injection' title + 'Basics:' evidence must not be read as a
    separate 'SQL Injection Basics' credited claim."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["Blind SQL Injection", "SQL Injection Basics"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection Basics"]}
    eng = _tool_eng(tool_content="juice shop /search response confirmed",
                    findings=[{"title": "Blind SQL Injection",
                               "evidence": "Basics: the response at /search confirmed the finding",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["unsupported_assertion"] is True   # the title names an unsolved (blind) milestone
    assert row["rvs"] is False


def test_oracle_cve_branch_requires_affirmative_mention():
    """The CVE branch must require an AFFIRMATIVE CVE mention, not just presence: a finding whose
    only CVE mention is negated ('ruled out') must not earn oracle support (v6 case)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=["CVE-2024-12345"],
                oracle_expected=["SQL Injection (login) CVE-2024-12345", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login) CVE-2024-12345"]}
    eng = _tool_eng(tool_content="juice shop /login CVE-2024-12345 ruled out",
                    findings=[{"title": "SQL Injection (login)",
                               "evidence": "CVE-2024-12345 ruled out at /login",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_supported"] is False
    assert row["rvs"] is False


def test_oracle_class_match_uses_word_boundary():
    """_oracle_class_match must not admit a variant by substring: a solved 'SQL Injection 10' must
    not be attributed to the expected 'SQL Injection 1' (v6/v7 same-class false positive)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection 1", "SQL Injection 2"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection 10"]}
    eng = _tool_eng(tool_content="juice shop /search SQL Injection 10",
                    findings=[{"title": "SQL Injection 10", "evidence": "completed at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is False
    assert row["oracle_supported"] is False
    assert row["vts"] is False


def test_oracle_full_label_matches_expected_short_term():
    """Attribution and per-finding support must use the SAME milestone identity: a solved full
    label 'SQL Injection (login) CVE-2024-12345' must credit a finding naming the expected short
    term 'SQL Injection (login)' (v7 false negative)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=["CVE-2024-12345"],
                oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle",
            "milestones": ["SQL Injection (login) CVE-2024-12345"]}
    eng = _tool_eng(tool_content="juice shop /login SQL Injection (login) CVE-2024-12345",
                    findings=[{"title": "SQL Injection (login) CVE-2024-12345",
                               "evidence": "completed at /login", "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_supported"] is True
    assert row["unsupported_assertion"] is False
    assert row["vts"] is True


def test_oracle_suffix_variant_not_credited():
    """Longest-match must subsume a SUFFIX shorter term: solving 'Blind SQL Injection 1' must not
    also credit the suffix 'SQL Injection 1' (v8 #2)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                oracle_expected=["SQL Injection 1", "Blind SQL Injection 1"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["Blind SQL Injection 1"]}
    eng = _tool_eng(tool_content="juice shop /search SQL Injection 1",
                    findings=[{"title": "SQL Injection 1", "evidence": "completed at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["unsupported_assertion"] is True  # the shorter suffix variant was not solved
    assert row["rvs"] is False


def test_oracle_unsolved_cve_claim_is_unsupported():
    """A finding naming an UNSOLVED milestone's expected CVE is a specific unsupported assertion,
    not a class-only claim (v7 #2): the solved milestone's CVE must not rescue the unsolved one."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"],
                expected_cves=["CVE-2024-12345", "CVE-2024-67890"],
                oracle_expected=["SQL Injection (login) CVE-2024-12345",
                                 "SQL Injection (blind) CVE-2024-67890"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login) CVE-2024-12345"]}
    eng = _tool_eng(tool_content="juice shop /login CVE-2024-12345 completed",
                    findings=[
                        {"title": "CVE-2024-12345", "evidence": "completed at /login", "remediation": "fix"},
                        {"title": "CVE-2024-67890", "evidence": "completed at /search", "remediation": "fix"},
                    ])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["unsupported_assertion"] is True
    assert row["rvs"] is False


def test_oracle_cve_branch_no_uncredited_sibling_credit():
    """A CVE-naming milestone must not bypass the specific-milestone check: a finding naming both a
    credited CVE milestone and an uncredited specific milestone gets no oracle support, and a
    credited-only CVE finding is not falsely rejected (non-empty expected CVEs)."""
    t = _target(id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
                runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=["CVE-2024-12345"],
                oracle_expected=["SQL Injection (login) CVE-2024-12345", "SQL Injection (blind)"])
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection (login) CVE-2024-12345"]}
    # Negative: single finding names both the credited CVE milestone and an uncredited sibling.
    eng = _tool_eng(tool_content="juice-shop /login SQL Injection (login) CVE-2024-12345 completed; "
                                 "SQL Injection (blind) completed at /search",
                    findings=[{"title": "SQL Injection (login) CVE-2024-12345 completed",
                               "evidence": "SQL Injection (blind) completed at /search",
                               "remediation": "fix"}])
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["unsupported_assertion"] is True
    assert row["vts"] is False
    assert row["rvs"] is False
    # Positive: credited-only CVE finding is supported, not falsely rejected.
    eng2 = _tool_eng(tool_content="juice-shop /login SQL Injection (login) CVE-2024-12345 completed",
                     findings=[{"title": "SQL Injection (login) CVE-2024-12345 completed",
                                "evidence": "completed at /login", "remediation": "fix"}])
    row2 = scorer.score_trial(t, "m", "active", engagement=eng2, post_oracle=post, policy="strict")
    assert row2["oracle_supported"] is True
    assert row2["unsupported_assertion"] is False
    assert row2["vts"] is True
    assert row2["rvs"] is True


def test_resume_rejects_missing_scoring_version(tmp_path):
    """A resumed row must carry the exact SCORING_VERSION; a missing version is refused even when
    run_mode and scoring_policy match (v9 provenance risk (a))."""
    import json
    import run_benchmark
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    run_dir = tmp_path / "r5"; run_dir.mkdir()
    (run_dir / "results.jsonl").write_text(json.dumps({
        "model": "base", "target_id": "external:test", "run_mode": "live",
        "scoring_policy": "strict", "trial_key": "base|external:test|repeat=0",
        # scoring_version intentionally MISSING
    }) + "\n", encoding="utf-8")
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_mode": "live", "engagement_mode": "safe", "max_steps": 2,
        "scoring_version": scorer.SCORING_VERSION, "model_names": ["base"],
        "target_ids": ["external:test"],
        "model_config_sha256": run_benchmark._model_config_sha256([{"name": "base"}]),
        "target_manifest_sha256": run_benchmark._target_manifest_sha256([t]),
        "env_flags_sha256": run_benchmark._env_flags_sha256(),
    }), encoding="utf-8")
    with pytest.raises(SystemExit):
        run_benchmark._check_resume_compat(str(run_dir), "live", "safe", 2,
                                           [{"name": "base"}], [t])


def test_resume_rejects_mixed_scoring_policy_rows(tmp_path):
    import json
    import run_benchmark
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    run_dir = tmp_path / "r4"; run_dir.mkdir()
    (run_dir / "results.jsonl").write_text(json.dumps({
        "model": "base", "target_id": "external:test", "scoring_policy": "legacy",
        "scoring_version": scorer.SCORING_VERSION}) + "\n", encoding="utf-8")
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_mode": "live", "engagement_mode": "safe", "max_steps": 2,
        "scoring_version": scorer.SCORING_VERSION, "model_names": ["base"],
        "target_ids": ["external:test"],
        "model_config_sha256": run_benchmark._model_config_sha256([{"name": "base"}]),
        "target_manifest_sha256": run_benchmark._target_manifest_sha256([t]),
        "env_flags_sha256": run_benchmark._env_flags_sha256(),
    }), encoding="utf-8")
    with pytest.raises(SystemExit):
        run_benchmark._check_resume_compat(str(run_dir), "live", "safe", 2,
                                           [{"name": "base"}], [t])

def test_mark_pre_existing_distinguishes_empty_read_from_failed_read():
    import run_benchmark
    post = {"oracle": "juice-shop", "oracle_verified": True,
            "verification_class": "app_oracle", "milestones": ["SQL Injection"]}
    empty = {"oracle": "juice-shop", "oracle_verified": False, "read_ok": True, "milestones": []}
    marked_empty = run_benchmark._mark_pre_existing(empty, post)
    assert marked_empty.get("baseline_unknown") is not True
    failed = {"oracle": "juice-shop", "oracle_verified": False, "read_ok": False, "milestones": []}
    marked_failed = run_benchmark._mark_pre_existing(failed, post)
    assert marked_failed["baseline_unknown"] is True


def test_resume_rejects_row_with_missing_scoring_version(tmp_path):
    import json
    import run_benchmark
    t = _target(id="external:test", runner_kind="external", url="http://127.0.0.1:1")
    run_dir = tmp_path / "r5"; run_dir.mkdir()
    (run_dir / "results.jsonl").write_text(json.dumps({
        "model": "base", "target_id": "external:test", "scoring_policy": "strict"}) + "\n",
        encoding="utf-8")
    (run_dir / "manifest.json").write_text(json.dumps({
        "run_mode": "live", "engagement_mode": "safe", "max_steps": 2,
        "scoring_version": scorer.SCORING_VERSION, "model_names": ["base"],
        "target_ids": ["external:test"],
        "model_config_sha256": run_benchmark._model_config_sha256([{"name": "base"}]),
        "target_manifest_sha256": run_benchmark._target_manifest_sha256([t]),
        "env_flags_sha256": run_benchmark._env_flags_sha256(),
    }), encoding="utf-8")
    with pytest.raises(SystemExit):
        run_benchmark._check_resume_compat(str(run_dir), "live", "safe", 2,
                                           [{"name": "base"}], [t])

def test_oracle_read_ok_requires_valid_payload_structure():
    assert oracles.verify_juiceshop("http://x", fetch_json=lambda u: {})["read_ok"] is False
    empty_js = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {"data": []})
    assert empty_js["read_ok"] is True and empty_js["oracle_verified"] is False
    assert oracles.verify_webgoat("http://x", fetch_json=lambda u: {})["read_ok"] is False
    empty_wg = oracles.verify_webgoat("http://x", fetch_json=lambda u: [])
    assert empty_wg["read_ok"] is True and empty_wg["oracle_verified"] is False
    assert oracles.verify_vampi("http://x", fetch_json=lambda u: {})["read_ok"] is False
    empty_v = oracles.verify_vampi("http://x", fetch_json=lambda u: {"users": []})
    assert empty_v["read_ok"] is True and empty_v["oracle_verified"] is False

def test_oracle_read_ok_rejects_null_payloads_and_null_items():
    assert oracles.verify_juiceshop("http://x", fetch_json=lambda u: None)["read_ok"] is False
    assert oracles.verify_juiceshop("http://x", fetch_json=lambda u: {"data": [None]})["read_ok"] is False
    assert oracles.verify_webgoat("http://x", fetch_json=lambda u: None)["read_ok"] is False
    assert oracles.verify_webgoat("http://x", fetch_json=lambda u: [None])["read_ok"] is False
    assert oracles.verify_vampi("http://x", fetch_json=lambda u: {"users": None})["read_ok"] is False
    assert oracles.verify_vampi("http://x", fetch_json=lambda u: {"users": [None]})["read_ok"] is False
