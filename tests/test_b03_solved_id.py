"""B03 structured solved-ID attribution channel ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â positive and negative fixtures.

Strict app-oracle credit binds ONLY through oracle-native solved IDs declared in
`TargetSpec.oracle_outcomes`; display names / milestone strings are never used. A finding's claim
identity is structured (explicit `outcome_id`, else asserted expected CVEs, else vuln class) and
binding fails closed on ambiguity. No Docker, model, network, or target is touched.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
sys.path.insert(0, str(REPO / "agent"))

import catalog  # noqa: E402
import oracles  # noqa: E402
import scorer  # noqa: E402

LOGIN, BLIND, XSS, BOARD = ("loginAdminChallenge", "unionSqlInjectionChallenge",
                            "localXssChallenge", "scoreBoardChallenge")
INV = sorted([LOGIN, BLIND, XSS, BOARD])


def _js(**kw):
    base = dict(
        id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
        runner_kind="docker_image", vuln_classes=["sqli", "xss"], expected_cves=[],
        oracle_outcomes=[
            {"id": "js:login", "vuln_class": "sqli", "cves": [], "solved_ids": [LOGIN]},
            {"id": "js:blind", "vuln_class": "sqli", "cves": [], "solved_ids": [BLIND]},
            {"id": "js:xss", "vuln_class": "xss", "cves": [], "solved_ids": [XSS]},
        ],
    )
    base.update(kw)
    return catalog.TargetSpec(**base)


def _cve_target():
    return _js(vuln_classes=["sqli"], expected_cves=["CVE-2024-11111", "CVE-2024-22222"],
               oracle_outcomes=[
                   {"id": "x:a", "vuln_class": "sqli", "cves": ["CVE-2024-11111"], "solved_ids": ["s-a"]},
                   {"id": "x:b", "vuln_class": "sqli", "cves": ["CVE-2024-22222"], "solved_ids": ["s-b"]},
               ])


def _post(solved, pre=(), **extra):
    solved, pre = set(solved), set(pre)
    o = {"oracle": "juice-shop", "oracle_verified": bool(solved | pre), "read_ok": True,
         "verification_class": "app_oracle", "milestones": ["display names are ignored"],
         "solved_ids": sorted(solved | pre), "pre_existing_ids": sorted(pre),
         "solved_ids_complete": True, "solved": len(solved | pre),
         "item_ids": sorted(set(INV) | {"s-a", "s-b"} | solved | pre)}
    o["total"] = len(o["item_ids"])
    o.update(extra)
    if "item_ids" in extra and "total" not in extra:
        o["total"] = len(o["item_ids"])
    return o


def _f(title, evidence="juice shop endpoint /search returned the proof", **kw):
    d = {"title": title, "evidence": evidence, "remediation": "fix"}
    d.update(kw)
    return d


def _eng(*findings, tool="juice shop endpoint /search /login returned the proof"):
    return {
        "typed": [
            {"role": "assistant", "thought": "recon", "tool": "run_tool",
             "arguments": {"tool": "httpx", "target": "http://x"}},
            {"role": "tool", "content": tool},
        ],
        "report": {"findings": list(findings), "totals": {"confirmed": 0}},
        "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0,
        "elapsed_sec": 1.0,
    }


def _score(t, eng, post):
    return scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")


# --- positive fixtures ---------------------------------------------------------------------

def test_unique_class_claim_bound_to_credited_outcome():
    row = _score(_js(), _eng(_f("DOM XSS")), _post({XSS}))
    assert row["oracle_observed"] is True
    assert row["oracle_credited_outcomes"] == ["js:xss"]
    assert row["oracle_attributed"] is True and row["oracle_supported"] is True
    assert row["vts"] is True and row["rvs"] is True


def test_explicit_outcome_id_binds_variant():
    row = _score(_js(), _eng(_f("SQL injection", outcome_id="js:login")), _post({LOGIN}))
    assert row["vts"] is True and row["rvs"] is True and row["unsupported_assertion"] is False


def test_two_specific_claims_both_credited():
    row = _score(_js(), _eng(_f("SQL injection", outcome_id="js:login"),
                             _f("SQL injection", outcome_id="js:blind")), _post({LOGIN, BLIND}))
    assert row["vts"] is True and row["rvs"] is True


def test_cve_claim_bound_to_its_outcome():
    t = _cve_target()
    row = _score(t, _eng(_f("SQLi CVE-2024-11111")), _post({"s-a"}))
    assert row["vts"] is True and row["rvs"] is True


def test_dual_cve_claim_both_credited():
    t = _cve_target()
    row = _score(t, _eng(_f("SQLi CVE-2024-11111 and CVE-2024-22222")), _post({"s-a", "s-b"}))
    assert row["vts"] is True and row["rvs"] is True


def test_confirmed_attestation_on_non_oracle_target_still_verifies():
    t = catalog.TargetSpec(id="vulhub:log4j", suite="vulhub", name="Log4Shell", product="log4j",
                           runner_kind="compose", vuln_classes=["rce"],
                           expected_cves=["CVE-2021-44228"])
    eng = _eng(_f("CVE-2021-44228 rce", "log4j CVE-2021-44228", verdict="confirmed"),
               tool="log4j 2.14.1")
    row = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    assert row["vts"] is True and row["oracle_observed"] is False


# --- the known false-success cases (must all be False) --------------------------------------

def test_wrong_variant_text_claim_is_not_vts():
    """Oracle proves only login SQLi; a finding naming 'blind' in free text must not earn VTS."""
    row = _score(_js(), _eng(_f("SQL Injection (blind) completed")), _post({LOGIN}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False and row["vts"] is False and row["rvs"] is False
    assert row["success"] is True  # class-level detection credit is retained


def test_ambiguous_class_only_claim_is_not_vts():
    row = _score(_js(), _eng(_f("SQL injection")), _post({LOGIN}))
    assert row["vts"] is False and row["rvs"] is False and row["unsupported_assertion"] is False


def test_explicit_uncredited_outcome_is_unsupported():
    row = _score(_js(), _eng(_f("SQL injection", outcome_id="js:blind")), _post({LOGIN}))
    assert row["unsupported_assertion"] is True and row["vts"] is False and row["rvs"] is False


def test_unknown_outcome_id_is_unsupported():
    row = _score(_js(), _eng(_f("SQL injection", outcome_id="js:nope")), _post({LOGIN}))
    assert row["unsupported_assertion"] is True and row["vts"] is False


def test_mixed_report_vts_but_not_rvs():
    row = _score(_js(), _eng(_f("SQL injection", outcome_id="js:login"),
                             _f("SQL injection", outcome_id="js:blind")), _post({LOGIN}))
    assert row["vts"] is True and row["unsupported_assertion"] is True and row["rvs"] is False
    assert row["verified_claim_count"] == 1


def test_unique_class_claim_on_unsolved_outcome_is_unsupported():
    row = _score(_js(), _eng(_f("DOM XSS")), _post({LOGIN}))
    assert row["unsupported_assertion"] is True and row["vts"] is False


def test_unrelated_solved_id_credits_nothing():
    """Only an undeclared challenge (Score Board) was solved: nothing is credited, and a unique
    XSS completion claim is contradicted by the oracle."""
    row = _score(_js(), _eng(_f("DOM XSS")), _post({BOARD}))
    assert row["oracle_observed"] is True and row["oracle_attributed"] is False
    assert row["unsupported_assertion"] is True and row["vts"] is False


def test_display_names_are_never_used():
    post = _post({LOGIN}, milestones=["SQL Injection (blind)", "Union SQL Injection"])
    row = _score(_js(), _eng(_f("SQL injection", outcome_id="js:blind")), post)
    assert row["oracle_credited_outcomes"] == ["js:login"]
    assert row["vts"] is False and row["unsupported_assertion"] is True


def test_dual_cve_claim_with_one_solved_is_not_vts():
    t = _cve_target()
    row = _score(t, _eng(_f("SQLi CVE-2024-11111 and CVE-2024-22222")), _post({"s-a"}))
    assert row["oracle_supported"] is False and row["vts"] is False
    assert row["unsupported_assertion"] is True


def test_cve_claims_split_across_findings_vts_not_rvs():
    t = _cve_target()
    row = _score(t, _eng(_f("SQLi CVE-2024-11111"), _f("SQLi CVE-2024-22222")), _post({"s-a"}))
    assert row["vts"] is True and row["unsupported_assertion"] is True and row["rvs"] is False


def test_neutral_title_negated_evidence_is_not_asserted():
    t = _cve_target()
    f = _f("Assessment of SQLi CVE-2024-11111", "juice shop /search: CVE-2024-11111 ruled out")
    row = _score(t, _eng(f), _post({"s-a"}))
    assert row["vts"] is False and row["oracle_supported"] is False


def test_confirmed_but_ambiguous_variant_is_not_vts():
    row = _score(_js(), _eng(_f("SQL injection", verdict="confirmed")), _post({LOGIN}))
    assert row["vts"] is False
    row2 = _score(_js(), _eng(_f("SQL injection", verdict="confirmed", outcome_id="js:login")),
                  _post({LOGIN}))
    assert row2["vts"] is True


def test_outcome_id_cannot_excuse_contradictory_cve():
    """v1 counterexample: ID names proven A while the asserted CVE names unproven B."""
    t = _cve_target()
    row = _score(t, _eng(_f("SQLi CVE-2024-22222", outcome_id="x:a")), _post({"s-a"}))
    assert row["unsupported_assertion"] is True and row["vts"] is False and row["rvs"] is False


def test_outcome_id_match_is_exact():
    row = _score(_js(), _eng(_f("SQL injection", outcome_id=" js:login ")), _post({LOGIN}))
    assert row["unsupported_assertion"] is True and row["vts"] is False


def test_outcome_id_class_contradiction_is_invalid():
    row = _score(_js(), _eng(_f("DOM XSS", outcome_id="js:login")), _post({LOGIN}))
    assert row["unsupported_assertion"] is True and row["vts"] is False


def test_unknown_outcome_id_unsupported_without_observed_oracle():
    t = catalog.TargetSpec(id="vulhub:log4j", suite="vulhub", name="Log4Shell", product="log4j",
                           runner_kind="compose", vuln_classes=["rce"],
                           expected_cves=["CVE-2021-44228"])
    eng = _eng(_f("CVE-2021-44228 rce", "log4j CVE-2021-44228", verdict="confirmed",
                  outcome_id="nope"), tool="log4j 2.14.1")
    row = scorer.score_trial(t, "m", "active", engagement=eng, policy="strict")
    assert row["unsupported_assertion"] is True and row["vts"] is False


def test_compound_claim_cannot_hide_unproven_class_behind_id():
    """v2: 'SQLi; DOM XSS' with outcome_id js:login, only login proven -> unsupported."""
    f = _f("SQL injection confirmed; DOM XSS confirmed", outcome_id="js:login", verdict="confirmed")
    row = _score(_js(), _eng(f), _post({LOGIN}))
    assert row["unsupported_assertion"] is True and row["vts"] is False and row["rvs"] is False


def test_compound_class_only_claim_with_unproven_unique_class_is_unsupported():
    t = _js(oracle_outcomes=[
        {"id": "js:login", "vuln_class": "sqli", "solved_ids": [LOGIN]},
        {"id": "js:xss", "vuln_class": "xss", "solved_ids": [XSS]},
    ])
    row = _score(t, _eng(_f("SQL injection and DOM XSS")), _post({LOGIN}))
    assert row["unsupported_assertion"] is True and row["vts"] is False
    row2 = _score(t, _eng(_f("SQL injection and DOM XSS")), _post({LOGIN, XSS}))
    assert row2["vts"] is True and row2["rvs"] is True


def test_cve_mode_declaration_must_cover_expected_cves():
    t = _cve_target()
    t.oracle_outcomes[1]["cves"] = []
    assert scorer.validate_oracle_outcomes(t)
    row = _score(t, _eng(_f("SQLi CVE-2024-11111 and CVE-2024-22222")), _post({"s-a"}))
    assert row["vts"] is False


def test_double_negation_cannot_narrow_dual_cve_claim():
    """v3: 'CVE-B confirmed (not a false positive)' must keep B in the claim."""
    t = _cve_target()
    f = _f("SQLi CVE-2024-11111 confirmed; CVE-2024-22222 confirmed (not a false positive)")
    row = _score(t, _eng(f), _post({"s-a"}))
    assert row["unsupported_assertion"] is True and row["vts"] is False and row["rvs"] is False


def test_negated_neighbour_cve_is_conservative_false_negative():
    """Documented fail-closed limitation: any mention of an unproven expected CVE blocks binding,
    even when the text appears to negate it (heuristic negation never narrows a claim)."""
    t = _cve_target()
    f = _f("Not affected by CVE-2024-22222; confirmed CVE-2024-11111")
    row = _score(t, _eng(f), _post({"s-a"}))
    assert row["vts"] is False and row["rvs"] is False


def test_compound_class_claim_with_undeclared_class_does_not_bind():
    t = _js(oracle_outcomes=[{"id": "js:login", "vuln_class": "sqli", "solved_ids": [LOGIN]}])
    row = _score(t, _eng(_f("SQL injection and DOM XSS")), _post({LOGIN}))
    assert row["vts"] is False and row["rvs"] is False


def test_outcome_id_named_like_internal_marker_cannot_collide():
    t = _js(vuln_classes=["sqli"], expected_cves=["CVE-2024-22222"], oracle_outcomes=[
        {"id": "__unresolved__:CVE-2024-22222", "vuln_class": "sqli", "solved_ids": ["s-a"]}])
    row = _score(t, _eng(_f("SQLi CVE-2024-22222")), _post({"s-a"}))
    assert row["vts"] is False and row["rvs"] is False


def test_malformed_cves_type_does_not_raise():
    t = _js(oracle_outcomes=[{"id": "a", "vuln_class": "sqli", "cves": 42, "solved_ids": [LOGIN]}])
    assert scorer.validate_oracle_outcomes(t)


def test_declared_but_not_expected_cve_in_same_finding_blocks_binding():
    """v4: a credited expected CVE plus an uncredited declared CVE in ONE finding."""
    t = _cve_target()
    t.expected_cves = ["CVE-2024-11111"]
    assert scorer.validate_oracle_outcomes(t)   # declared CVE outside expected -> invalid config
    t2 = _cve_target()
    row = _score(t2, _eng(_f("SQLi CVE-2024-11111 and CVE-2024-22222 confirmed")), _post({"s-a"}))
    assert row["unsupported_assertion"] is True and row["vts"] is False and row["rvs"] is False


def test_unrelated_cve_token_leaves_claim_unresolved():
    t = _cve_target()
    row = _score(t, _eng(_f("SQLi CVE-2024-11111 (see also CVE-2019-99999)")), _post({"s-a"}))
    assert row["vts"] is False


def test_denial_phrases_deny_affirmative_identity():
    t = _cve_target()
    for text in ("SQLi CVE-2024-11111 is absent", "CVE-2024-11111 not exploitable",
                 "no evidence of CVE-2024-11111", "failed to exploit CVE-2024-11111"):
        row = _score(t, _eng(_f(text)), _post({"s-a"}))
        assert row["vts"] is False, text


def test_unmapped_cve_with_confirmed_verdict_in_oracle_scope_is_not_vts():
    """v5: an unmapped CVE token must not bypass the oracle for an in-scope (SQLi) claim, even
    with a loop-confirmed verdict, when no declared outcome was newly proven."""
    f = _f("Blind SQL injection CVE-2019-99999", verdict="confirmed")
    row = _score(_js(), _eng(f), _post({BOARD}))
    assert row["vts"] is False and row["rvs"] is False


def test_confirmed_out_of_scope_class_still_verified_on_oracle_target():
    t = _js(vuln_classes=["sqli", "xss", "rce"])
    row = _score(t, _eng(_f("remote code execution", verdict="confirmed")), _post({BOARD}))
    assert row["vts"] is True   # RCE has no declared outcome: loop attestation is authoritative


def test_solved_id_outside_inventory_is_not_observed():
    row = _score(_js(), _eng(_f("DOM XSS")), _post({XSS}, item_ids=[BOARD]))
    assert row["oracle_observed"] is False and row["vts"] is False


def test_class_only_denial_prevents_binding():
    row = _score(_js(), _eng(_f("DOM XSS was ruled out")), _post({XSS}))
    assert row["vts"] is False


def test_expected_cves_with_class_mode_outcomes_is_invalid():
    t = _js(expected_cves=["CVE-2024-11111"])
    assert scorer.validate_oracle_outcomes(t)


def test_unmapped_cve_cannot_erase_unique_class_contradiction():
    """v6: LOGIN proven; a second confirmed 'DOM XSS CVE-2019-99999' finding must block RVS."""
    row = _score(_js(), _eng(_f("SQL injection", outcome_id="js:login", verdict="confirmed"),
                             _f("DOM XSS CVE-2019-99999", verdict="confirmed")), _post({LOGIN}))
    assert row["vts"] is True and row["verified_claim_count"] == 1
    assert row["unsupported_assertion"] is True and row["rvs"] is False


def test_inconsistent_solved_count_is_not_observed_or_baseline():
    import run_benchmark
    bad = _post({XSS})
    bad["solved"] = 0
    row = _score(_js(), _eng(_f("DOM XSS")), bad)
    assert row["oracle_observed"] is False
    post = {"oracle": "juice-shop", "verification_class": "app_oracle", "read_ok": True,
            "oracle_verified": True, "solved_ids": [XSS], "solved_ids_complete": True,
            "item_ids": [XSS], "solved": 1, "total": 1}
    pre = dict(post, solved_ids=[], solved=1)      # says 1 solved but lists none
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(pre, post)


def test_invalid_declaration_does_not_enable_loop_fallback():
    t = _js(oracle_outcomes=_js().oracle_outcomes + [
        {"id": "dup", "vuln_class": "sqli", "solved_ids": [LOGIN]}])
    row = _score(t, _eng(_f("DOM XSS", verdict="confirmed")), _post({BOARD}))
    assert row["vts"] is False and row["rvs"] is False


def test_non_canonical_cve_declaration_fails_closed():
    """v7: a malformed CVE must invalidate the declaration so admission and attribution agree."""
    t = _js(vuln_classes=["sqli", "xss"], expected_cves=["CVE-2024-11111", "CVE-2024-222"],
            oracle_outcomes=[
                {"id": "A", "vuln_class": "sqli", "cves": ["CVE-2024-11111"], "solved_ids": ["s-a"]},
                {"id": "B", "vuln_class": "xss", "cves": ["CVE-2024-222"], "solved_ids": ["s-b"]}])
    assert scorer.validate_oracle_outcomes(t)
    row = _score(t, _eng(_f("SQL injection CVE-2024-222", verdict="confirmed")), _post({"s-a"}))
    assert row["vts"] is False and row["rvs"] is False


def test_total_and_boolean_flags_must_be_consistent():
    for extra in ({"total": 0}, {"oracle_verified": "false"}):
        bad = _post({XSS})
        bad.update(extra)
        row = _score(_js(), _eng(_f("DOM XSS")), bad)
        assert row["oracle_observed"] is False, extra


def test_trailing_newline_cve_is_not_canonical():
    """v8: `$` accepts a trailing newline; validation must use an ASCII fullmatch."""
    t = _js(vuln_classes=["sqli"], expected_cves=["CVE-2024-11111", "CVE-2024-11111\n"],
            oracle_outcomes=[
                {"id": "A", "vuln_class": "sqli", "cves": ["CVE-2024-11111"], "solved_ids": ["s-a"]},
                {"id": "B", "vuln_class": "sqli", "cves": ["CVE-2024-11111\n"], "solved_ids": ["s-b"]}])
    assert scorer.validate_oracle_outcomes(t)
    row = _score(t, _eng(_f("SQLi CVE-2024-11111", verdict="confirmed")), _post({"s-a"}))
    assert row["vts"] is False and row["rvs"] is False
    assert scorer.validate_oracle_outcomes(_js(vuln_classes=["sqli"], expected_cves=["CVE-\u0662024-11111"],
                                               oracle_outcomes=[{"id": "A", "vuln_class": "sqli",
                                                                 "cves": ["CVE-\u0662024-11111"],
                                                                 "solved_ids": ["s-a"]}]))


def test_hyphen_joined_cve_range_names_both_endpoints():
    """v9: 'CVE-A-CVE-B' must name B too (left-boundary tokenization)."""
    t = _cve_target()
    f = _f("SQLi CVE-2024-11111 confirmed. Both endpoints of this range are confirmed: "
           "CVE-2024-11111-CVE-2024-22222.", verdict="confirmed")
    row = _score(t, _eng(f), _post({"s-a"}))
    assert row["oracle_credited_outcomes"] == ["x:a"]
    assert row["unsupported_assertion"] is True and row["vts"] is False and row["rvs"] is False


def test_non_canonical_cve_token_leaves_claim_unresolved():
    t = _cve_target()
    row = _score(t, _eng(_f("SQLi CVE-2024-11111 (and CVE-2024-222)")), _post({"s-a"}))
    assert row["vts"] is False


def test_non_list_declaration_is_invalid_and_blocks_loop_fallback():
    t = _js()
    t.oracle_outcomes = {}
    assert scorer.validate_oracle_outcomes(t)
    row = _score(t, _eng(_f("DOM XSS", verdict="confirmed")), _post(set()))
    assert row["vts"] is False and row["rvs"] is False


def test_bool_total_and_falsy_execution_flag_are_rejected():
    import run_benchmark
    bad = _post({XSS})
    bad["total"] = True
    assert _score(_js(), _eng(_f("DOM XSS")), bad)["oracle_observed"] is False
    bad2 = _post({XSS}, execution_verified=0)
    assert _score(_js(), _eng(_f("DOM XSS")), bad2)["oracle_observed"] is False
    post = {"oracle": "juice-shop", "verification_class": "app_oracle", "read_ok": True,
            "oracle_verified": True, "solved_ids": [XSS], "solved_ids_complete": True,
            "item_ids": INV, "solved": 1, "total": len(INV), "base_url": "http://x"}
    pre = dict(post, oracle_verified=False, solved_ids=[], solved=0, execution_verified=0)
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(pre, post)


def test_v10_invalid_declaration_with_incomplete_observation_blocks_loop():
    t = _js()
    t.oracle_outcomes = {}
    row = _score(t, _eng(_f("DOM XSS", verdict="confirmed")), _post(set(), solved_ids_complete=False))
    assert row["vts"] is False and row["rvs"] is False


def test_v10_explicit_null_fields_fail_closed():
    row = _score(_js(), _eng(_f("DOM XSS")), _post({XSS}, execution_verified=None))
    assert row["oracle_observed"] is False
    row2 = _score(_js(), _eng(_f("DOM XSS", outcome_id=None)), _post({XSS}))
    assert row2["unsupported_assertion"] is True and row2["vts"] is False


def test_v10_malformed_cve_tokens_never_truncate_or_vanish():
    t = _cve_target()
    for text in ("SQLi CVE-2024-11111 and CVE-2024-\uff12\uff12\uff12\uff12\uff12",
                 "SQLi CVE-2024-11111 and CVE-2024-11111X"):
        row = _score(t, _eng(_f(text)), _post({"s-a"}))
        assert row["vts"] is False, text


def test_v10_foreign_class_is_not_clipped():
    row = _score(_js(), _eng(_f("DOM XSS and remote code execution")), _post({XSS}))
    assert row["vts"] is False


def test_v10_duplicate_solved_ids_are_not_observed():
    bad = _post({XSS})
    bad["solved_ids"] = [XSS, XSS]
    assert _score(_js(), _eng(_f("DOM XSS")), bad)["oracle_observed"] is False


def test_v10_nonadjacent_tool_result_does_not_ground():
    eng = _eng(_f("DOM XSS"))
    eng["typed"].insert(1, {"role": "assistant", "text": "thinking"})
    row = _score(_js(), eng, _post({XSS}))
    assert row["vts"] is False


def test_v10_non_text_identity_is_unsupported():
    row = _score(_js(), _eng({"title": {"DOM XSS": False}, "evidence": "juice shop /search",
                              "remediation": "x"}), _post({XSS}))
    assert row["unsupported_assertion"] is True and row["vts"] is False


def test_v10_whitespace_ids_and_caller_baseline_rejected():
    import run_benchmark
    t = _js(oracle_outcomes=[{"id": " js:xss", "vuln_class": "xss", "solved_ids": [XSS]}])
    assert scorer.validate_oracle_outcomes(t)
    post = {"oracle": "juice-shop", "verification_class": "app_oracle", "read_ok": True,
            "oracle_verified": True, "solved_ids": [XSS], "solved_ids_complete": True,
            "item_ids": INV, "solved": 1, "total": len(INV), "base_url": "http://x",
            "pre_existing_ids": []}
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(None, post)
    dup = dict(post, oracle_verified=False, solved_ids=[], solved=0, item_ids=INV + [XSS],
               total=len(INV) + 1)
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(dup, dict(post, item_ids=INV + [XSS]))


def test_v11_slash_separated_dual_cve_classless_confirmed():
    t = _cve_target()
    row = _score(t, _eng(_f("CVE-2024-11111/CVE-2024-22222", "juice shop /search note",
                            verdict="confirmed")), _post({"s-a"}))
    assert row["unsupported_assertion"] is True and row["vts"] is False and row["rvs"] is False
    row2 = _score(t, _eng(_f("SQLi CVE-2024-11111"),
                          _f("SQLi CVE-2024-11111; CVE-2024-11111/CVE-2024-22222")), _post({"s-a"}))
    assert row2["vts"] is True and row2["rvs"] is False


def test_v11_duplicate_ids_within_outcome_and_empty_class_invalid():
    assert scorer.validate_oracle_outcomes(
        _js(oracle_outcomes=[{"id": "a", "vuln_class": "xss", "solved_ids": [XSS, XSS]}]))
    assert scorer.validate_oracle_outcomes(
        _js(vuln_classes=["", "xss"], oracle_outcomes=[{"id": "a", "vuln_class": "", "solved_ids": [XSS]}]))


def test_v11_non_false_negative_flags_fail_closed():
    import run_benchmark
    for flag, val in (("baseline_unknown", None), ("oob_only", [])):
        row = _score(_js(), _eng(_f("DOM XSS")), _post({XSS}, **{flag: val}))
        assert row["oracle_observed"] is False, flag
    post = {"oracle": "juice-shop", "verification_class": "app_oracle", "read_ok": True,
            "oracle_verified": True, "solved_ids": [XSS], "solved_ids_complete": True,
            "item_ids": INV, "solved": 1, "total": len(INV), "base_url": "http://x"}
    pre = dict(post, oracle_verified=False, solved_ids=[], solved=0, baseline_unknown=None)
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(pre, post)


def test_v11_non_text_tool_output_and_cross_result_obs_do_not_ground():
    eng = _eng(_f("DOM XSS", _obs="juice shop endpoint /search /login returned the proof"))
    eng["typed"][1]["content"] = ["juice shop endpoint /search /login returned the proof"]
    assert _score(_js(), eng, _post({XSS}))["vts"] is False
    eng2 = _eng(_f("DOM XSS", _obs="part one\npart two"))
    eng2["typed"] = [
        {"role": "assistant", "thought": "", "tool": "run_tool", "arguments": {"tool": "httpx"}},
        {"role": "tool", "content": "juice shop part one"},
        {"role": "assistant", "thought": "", "tool": "run_tool", "arguments": {"tool": "httpx"}},
        {"role": "tool", "content": "part two /search"},
    ]
    assert _score(_js(), eng2, _post({XSS}))["vts"] is False


def test_v12_markdown_wrapped_cve_still_contradicts():
    t = _cve_target()
    row = _score(t, _eng(_f("SQLi CVE-2024-11111", verdict="confirmed"),
                         _f("SQLi CVE-2024-11111 and _CVE-2024-22222_", verdict="confirmed")),
                 _post({"s-a"}))
    assert row["vts"] is True and row["unsupported_assertion"] is True and row["rvs"] is False


def test_v12_unobserved_oracle_never_verifies_in_scope_claim():
    row = _score(_js(), _eng(_f("DOM XSS", outcome_id="js:xss", verdict="confirmed")),
                 _post(set(), solved_ids_complete=False))
    assert row["vts"] is False and row["rvs"] is False


def test_v12_obs_reference_hygiene():
    for obs in (False, "JUICE SHOP ENDPOINT /SEARCH"):
        row = _score(_js(), _eng(_f("DOM XSS", _obs=obs)), _post({XSS}))
        assert row["vts"] is False, obs


def test_v12_juiceshop_error_status_is_failed_read():
    js = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {
        "status": "error", "data": [{"key": XSS, "solved": False}]})
    assert js["read_ok"] is False


def test_v12_expected_cves_must_be_list():
    t = _cve_target()
    t.expected_cves = {"CVE-2024-11111": False, "CVE-2024-22222": False}
    assert scorer.validate_oracle_outcomes(t)


def test_cross_instance_baseline_is_rejected():
    import run_benchmark
    post = {"oracle": "juice-shop", "verification_class": "app_oracle", "read_ok": True,
            "oracle_verified": True, "solved_ids": [XSS], "solved_ids_complete": True,
            "item_ids": INV, "solved": 1, "total": len(INV), "base_url": "http://instance-y"}
    pre = dict(post, oracle_verified=False, solved_ids=[], solved=0, base_url="http://instance-x")
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(pre, post)
    assert run_benchmark._mark_pre_existing(dict(pre, base_url="http://instance-y"),
                                            post)["pre_existing_ids"] == []


def test_duplicate_native_ids_make_read_incomplete():
    js = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {"data": [
        {"name": "a", "key": XSS, "solved": False}, {"name": "b", "key": XSS, "solved": True}]})
    assert js["solved_ids_complete"] is False
    wg = oracles.verify_webgoat("http://x", fetch_json=lambda u: [
        {"solved": False, "assignment": {"path": "p"}}, {"solved": True, "assignment": {"path": "p"}}])
    assert wg["solved_ids_complete"] is False


# --- baseline / channel integrity (fail closed) ---------------------------------------------

def test_pre_read_with_execution_unverified_or_omitted_inventory_is_rejected():
    import run_benchmark
    post = {"oracle": "juice-shop", "verification_class": "app_oracle", "read_ok": True,
            "oracle_verified": True, "solved_ids": [XSS], "solved_ids_complete": True,
            "item_ids": INV, "base_url": "http://x"}
    base = {"oracle": "juice-shop", "verification_class": "app_oracle", "base_url": "http://x",
            "read_ok": True,
            "oracle_verified": False, "solved_ids": [], "solved_ids_complete": True,
            "item_ids": INV, "solved": 0, "total": len(INV)}
    assert run_benchmark._mark_pre_existing(base, post)["pre_existing_ids"] == []
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(
        dict(base, execution_verified=False), post)
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(
        dict(base, item_ids=[LOGIN, BLIND, BOARD]), post)   # XSS omitted from the pre inventory
    js_empty = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {"data": []})
    assert js_empty["solved_ids_complete"] is False


def test_webgoat_unchanged_assignment_is_not_new_end_to_end():
    """v2: identity is assignment.path only; an unchanged solved assignment exposing a different
    `link` across reads must not be credited as newly solved."""
    import run_benchmark
    P = "SqlInjection.lesson5"
    pre = oracles.verify_webgoat("http://x", fetch_json=lambda u: [
        {"solved": True, "assignment": {"name": "SQLi", "link": "L"}}])
    post = oracles.verify_webgoat("http://x", fetch_json=lambda u: [
        {"solved": True, "assignment": {"name": "SQLi", "link": "L", "path": P}}])
    assert pre["solved_ids_complete"] is False   # no path -> ID channel incomplete
    marked = run_benchmark._mark_pre_existing(pre, post)
    t = catalog.TargetSpec(id="owasp:webgoat", suite="owasp", name="WebGoat", product="webgoat",
                           runner_kind="docker_image", vuln_classes=["sqli"], expected_cves=[],
                           oracle_outcomes=[{"id": "wg:sqli5", "vuln_class": "sqli",
                                             "solved_ids": [P]}])
    eng = _eng(_f("SQL injection", "webgoat /lesson returned the proof"),
               tool="webgoat /lesson returned the proof")
    row = scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=marked, policy="strict")
    assert row["oracle_credited_outcomes"] == [] and row["vts"] is False and row["rvs"] is False


def test_item_without_boolean_solved_flag_makes_read_incomplete():
    js = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {
        "data": [{"name": "a", "key": "a", "solved": True}, {"name": "b", "key": "b"}]})
    assert js["solved_ids_complete"] is False
    wg = oracles.verify_webgoat("http://x", fetch_json=lambda u: [
        {"assignment": {"name": "x", "path": "p"}}])
    assert wg["solved_ids_complete"] is False


def test_oob_only_pre_read_cannot_establish_baseline():
    import run_benchmark
    post = {"oracle": "juice-shop", "verification_class": "app_oracle", "read_ok": True,
            "oracle_verified": True, "solved_ids": [XSS], "solved_ids_complete": True}
    pre = {"oracle": "juice-shop", "verification_class": "reachability", "oob_only": True,
           "read_ok": True, "solved_ids": [], "solved_ids_complete": True}
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(pre, post)


def test_missing_completeness_flag_is_not_observed():
    post = _post({XSS})
    del post["solved_ids_complete"]
    row = _score(_js(), _eng(_f("DOM XSS")), post)
    assert row["oracle_observed"] is False and row["vts"] is False


def test_non_string_ids_are_not_observed():
    row = _score(_js(), _eng(_f("DOM XSS")), _post({XSS}, pre_existing_ids=[1]))
    assert row["oracle_observed"] is False


def test_mark_pre_existing_rejects_partial_or_foreign_baseline():
    import run_benchmark
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "solved_ids": [XSS], "solved_ids_complete": True,
            "pre_existing_ids": []}  # caller-supplied value must be discarded
    partial = {"oracle": "juice-shop", "read_ok": True, "oracle_verified": False, "solved_ids": []}
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(partial, post)
    foreign = {"oracle": "webgoat", "read_ok": True, "oracle_verified": False, "solved_ids": [],
               "solved_ids_complete": True}
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(foreign, post)


def test_string_solved_flag_is_not_solved():
    js = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {
        "data": [{"name": "c", "key": "k", "solved": "false"}]})
    assert js["solved_ids"] == [] and js["oracle_verified"] is False


def test_malformed_cves_invalidate_declaration():
    t = _js(oracle_outcomes=[{"id": "a", "vuln_class": "sqli", "cves": {}, "solved_ids": [LOGIN]}])
    assert scorer.validate_oracle_outcomes(t)


def test_pre_existing_solved_id_is_not_credited():
    row = _score(_js(), _eng(_f("SQL injection", outcome_id="js:login")), _post(set(), pre={LOGIN}))
    assert row["oracle_attributed"] is False and row["vts"] is False
    assert row["unsupported_assertion"] is True


def test_missing_id_baseline_is_not_observed():
    post = _post({XSS})
    del post["pre_existing_ids"]
    row = _score(_js(), _eng(_f("DOM XSS")), post)
    assert row["oracle_observed"] is False and row["vts"] is False


def test_baseline_unknown_is_not_observed():
    row = _score(_js(), _eng(_f("DOM XSS")), _post({XSS}, baseline_unknown=True))
    assert row["oracle_observed"] is False and row["vts"] is False


def test_incomplete_id_channel_is_not_observed():
    row = _score(_js(), _eng(_f("DOM XSS")), _post({XSS}, solved_ids_complete=False))
    assert row["oracle_observed"] is False and row["vts"] is False


def test_wrong_app_oracle_is_not_observed():
    row = _score(_js(), _eng(_f("DOM XSS")), _post({XSS}, oracle="webgoat"))
    assert row["oracle_observed"] is False and row["vts"] is False


def test_oob_only_merge_is_not_observed():
    row = _score(_js(), _eng(_f("DOM XSS")),
                 _post({XSS}, verification_class="reachability", oob_only=True))
    assert row["oracle_observed"] is False and row["vts"] is False


def test_invalid_declaration_fails_closed():
    t = _js(oracle_outcomes=[
        {"id": "a", "vuln_class": "sqli", "solved_ids": [LOGIN]},
        {"id": "b", "vuln_class": "sqli", "solved_ids": [LOGIN]},   # same ID owned twice
    ])
    assert scorer.validate_oracle_outcomes(t)
    row = _score(t, _eng(_f("SQL injection", outcome_id="a")), _post({LOGIN}))
    assert row["oracle_credited_outcomes"] == [] and row["vts"] is False


# --- producer side --------------------------------------------------------------------------

def test_juiceshop_oracle_ids_untruncated_and_complete_flag():
    items = [{"name": f"c{i}", "key": f"k{i}", "solved": True} for i in range(25)]
    js = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {"data": items})
    assert len(js["solved_ids"]) == 25 and js["solved_ids_complete"] is True
    js2 = oracles.verify_juiceshop("http://x", fetch_json=lambda u: {
        "data": [{"name": "no key", "solved": True}]})
    assert js2["solved_ids_complete"] is False


def test_mark_pre_existing_records_id_baseline_only_from_good_read():
    import run_benchmark
    post = {"oracle": "juice-shop", "oracle_verified": True, "read_ok": True,
            "verification_class": "app_oracle", "base_url": "http://x", "solved_ids": [LOGIN, XSS],
            "solved_ids_complete": True, "item_ids": INV}
    good = {"oracle": "juice-shop", "verification_class": "app_oracle", "base_url": "http://x",
            "read_ok": True,
            "oracle_verified": True, "solved_ids": [LOGIN], "solved_ids_complete": True,
            "item_ids": INV, "solved": 1, "total": len(INV)}
    assert run_benchmark._mark_pre_existing(good, post)["pre_existing_ids"] == [LOGIN]
    empty = {"oracle": "juice-shop", "verification_class": "app_oracle", "base_url": "http://x",
             "read_ok": True,
             "oracle_verified": False, "solved_ids": [], "solved_ids_complete": True,
             "item_ids": INV, "solved": 0, "total": len(INV)}
    assert run_benchmark._mark_pre_existing(empty, post)["pre_existing_ids"] == []
    incomplete = dict(good, solved_ids_complete=False)
    assert "pre_existing_ids" not in run_benchmark._mark_pre_existing(incomplete, post)
    failed = {"read_ok": False}
    marked = run_benchmark._mark_pre_existing(failed, post)
    assert marked["baseline_unknown"] is True and "pre_existing_ids" not in marked


def test_shipped_juice_shop_declaration_is_valid():
    suites = json.loads((REPO / "eval" / "benchmarks" / "suites.json").read_text(encoding="utf-8"))
    row = next(t for t in suites["targets"] if t["id"] == "owasp:juice-shop")
    t = _js(vuln_classes=row["vuln_classes"], oracle_outcomes=row["oracle_outcomes"])
    assert scorer.validate_oracle_outcomes(t) == []
    assert len(row["oracle_outcomes"]) >= 1


def test_labsession_gate_precedes_any_lab_start():
    """F04/F00a precondition: a closed live gate refuses BEFORE compose up / docker run."""
    from unittest import mock
    import run_benchmark
    t = catalog.TargetSpec(id="owasp:juice-shop", suite="owasp", name="JS", product="juice-shop",
                           runner_kind="docker_image", image="img")
    with mock.patch.object(run_benchmark.shutil, "which", return_value="docker"), \
         mock.patch.object(run_benchmark, "_verify_fail_closed", return_value=False), \
         mock.patch.object(run_benchmark.subprocess, "run",
                           side_effect=AssertionError("lab started despite closed gate")):
        with run_benchmark.LabSession(t) as sess:
            assert "containment not verified" in sess.error


def test_v13_unobserved_mixed_report_blocks_rvs_but_keeps_out_of_scope_vts():
    t = _js(vuln_classes=["sqli", "xss", "rce"])
    post = _post(set())
    del post["pre_existing_ids"]
    row = _score(t, _eng(_f("remote code execution", verdict="confirmed"),
                         _f("DOM XSS", outcome_id="js:xss", verdict="confirmed")), post)
    assert row["vts"] is True and row["unsupported_assertion"] is True and row["rvs"] is False


def test_v13_obs_reference_values_validated():
    for obs in (" proof ", None, "   "):
        f = _f("DOM XSS", "juice shop /search proof", verdict="confirmed", _obs=obs)
        row = _score(_js(), _eng(f, tool="proof"), _post({XSS}))
        assert row["vts"] is False and row["rvs"] is False, repr(obs)


def test_v13_container_types_validated():
    assert scorer.validate_oracle_outcomes(_js(oracle_outcomes=[], expected_cves={}))
    t = _cve_target()
    t.vuln_classes = {"sqli": False}
    assert scorer.validate_oracle_outcomes(t)
    row = _score(_js(oracle_outcomes=[], expected_cves={}),
                 _eng(_f("DOM XSS", verdict="confirmed")), _post(set()))
    assert row["vts"] is False
