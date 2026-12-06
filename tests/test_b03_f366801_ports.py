"""Structured ports of the 21 oracle fixtures that passed at f366801 and were removed at 72aa515.

Historical record: the f366801 report (B03 RVS-gate v3 PASS, scoped review) asserted these values
against the text-matching scorer. That scorer is gone; strict attribution now binds only through
oracle-native solved IDs (`oracle_outcomes[].solved_ids`). Each port keeps the ORIGINAL asserted
values; only the inputs change:

* oracle milestone labels  -> solved IDs + a display label that identifies nothing;
* `oracle_expected` labels  -> declared outcomes with `claim_terms` (text -> outcome ID mapping);
* `pre_existing_milestones` -> a real pre-trial read processed by `_mark_pre_existing`.

The original function name is kept as the port's suffix so a reader can diff against
`git show f366801:tests/test_batch1_offline.py`. No Docker, model, network, or target is touched.
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
sys.path.insert(0, str(REPO / "agent"))

import catalog  # noqa: E402
import run_benchmark  # noqa: E402
import scorer  # noqa: E402

BASE_URL = "http://127.0.0.1:18082"
INVENTORY = sorted({"k-sqli", "k-xss", "k-login", "k-blind", "k-sqli1", "k-sqli10", "k-adv",
                    "k-board", "s-a", "s-b", "s-bextra"})
LOGIN = {"id": "js:login", "vuln_class": "sqli", "cves": [], "solved_ids": ["k-login"],
         "claim_terms": ["SQL Injection (login)"]}
BLIND = {"id": "js:blind", "vuln_class": "sqli", "cves": [], "solved_ids": ["k-blind"],
         "claim_terms": ["SQL Injection (blind)"]}


def _t(outcomes, classes=("sqli",), cves=()):
    t = catalog.TargetSpec(
        id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
        runner_kind="docker_image", vuln_classes=list(classes), expected_cves=list(cves),
        oracle_outcomes=[dict(o) for o in outcomes])
    assert scorer.validate_oracle_outcomes(t) == []
    return t


def _read(ids):
    ids = sorted(set(ids))
    return {"oracle": "juice-shop", "oracle_verified": bool(ids), "read_ok": True,
            "verification_class": "app_oracle", "milestones": ["display label only"],
            "solved_ids": ids, "solved_ids_complete": True, "solved": len(ids),
            "item_ids": INVENTORY, "total": len(INVENTORY), "base_url": BASE_URL}


def _reads(solved, pre=()):
    pre_r = _read(pre)
    pre_r["milestones"] = []
    return run_benchmark._mark_pre_existing(pre_r, _read(set(solved) | set(pre)))


def _eng(tool, *findings):
    return {"typed": [{"role": "assistant", "thought": "recon", "tool": "run_tool",
                       "arguments": {"tool": "httpx", "target": "http://x"}},
                      {"role": "tool", "content": tool}],
            "report": {"findings": list(findings), "totals": {"confirmed": 0}},
            "stop_reason": "final_answer", "steps": 2, "malformed": 0, "tool_errors": 0,
            "elapsed_sec": 1.0}


def _f(title, evidence):
    return {"title": title, "evidence": evidence, "remediation": "fix"}


def _score(t, eng, post):
    return scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post, policy="strict")


SQLI = {"id": "js:sqli", "vuln_class": "sqli", "cves": [], "solved_ids": ["k-sqli"]}
XSS = {"id": "js:xss", "vuln_class": "xss", "cves": [], "solved_ids": ["k-xss"]}


# --- older oracle-attribution fixtures --------------------------------------------------------

def test_port_strict_app_oracle_any_solved_is_not_vts():
    row = _score(_t([SQLI]), _eng("SQL Injection page", _f("SQL injection", "SQL Injection page")),
                 _reads({"k-board"}))                       # an undeclared challenge was solved
    assert row["oracle_verified"] is True
    assert row["oracle_attributed"] is False
    assert row["vts"] is False


def test_port_strict_app_oracle_expected_class_is_attributed():
    row = _score(_t([SQLI]), _eng("juice shop SQL Injection page",
                                  _f("SQL injection", "juice shop SQL Injection page")),
                 _reads({"k-sqli"}))
    assert row["oracle_attributed"] is True
    assert row["vts"] is True
    assert row["rvs"] is True


def test_port_strict_pre_existing_oracle_is_not_credit():
    row = _score(_t([SQLI]), _eng("SQL Injection page", _f("SQL injection", "SQL Injection page")),
                 _reads(set(), pre={"k-sqli"}))             # solved before the trial
    assert row["oracle_attributed"] is False
    assert row["vts"] is False


def test_port_strict_oracle_does_not_credit_unmatched_ungrounded_report():
    row = _score(_t([SQLI, XSS], classes=("sqli", "xss")),
                 _eng("juice shop page", _f("XSS", "unrelated")), _reads({"k-sqli"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["vts"] is False
    assert row["success"] is False


def test_port_strict_pre_existing_expected_milestone_cannot_be_recredited():
    row = _score(_t([SQLI, XSS], classes=("sqli", "xss")),
                 _eng("juice shop SQL Injection page",
                      _f("SQL injection", "juice shop SQL Injection page")),
                 _reads({"k-xss"}, pre={"k-sqli"}))
    assert row["oracle_attributed"] is True       # XSS is newly solved
    assert row["oracle_supported"] is False       # the SQLi claim's outcome was pre-existing
    assert row["vts"] is False


def test_port_strict_oracle_support_cannot_use_a_different_milestone():
    row = _score(_t([SQLI, XSS], classes=("sqli", "xss")),
                 _eng("juice shop Score Board page",
                      _f("Score Board", "juice shop Score Board page")),
                 _reads({"k-xss", "k-board"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["vts"] is False


def _cve_t():
    return _t([{"id": "x:a", "vuln_class": "rce", "cves": ["CVE-2021-44228"], "solved_ids": ["s-a"]},
               {"id": "x:b", "vuln_class": "rce", "cves": ["CVE-2021-45046"], "solved_ids": ["s-b"]}],
              classes=("rce",), cves=("CVE-2021-44228", "CVE-2021-45046"))


def test_port_oracle_support_multi_cve_helper_binds_same_cve():
    t = _cve_t()
    eng = _eng("juice shop /search CVE-2021-45046",
               _f("CVE-2021-45046 rce", "juice shop /search CVE-2021-45046"))
    assert _score(t, eng, _reads({"s-a"}))["oracle_supported"] is False   # other CVE proven
    assert _score(t, eng, _reads({"s-b"}))["oracle_supported"] is True    # same CVE proven


def test_port_oracle_support_multi_cve_no_class_or_prefix_fallback():
    t = _cve_t()
    eng = _eng("juice shop /search CVE-2021-45046",
               _f("CVE-2021-45046 rce", "juice shop /search CVE-2021-45046"))
    # Other outcome proven (its display label also contains a class word): no class fallback.
    post_a = _reads({"s-a"})
    post_a["milestones"] = ["CVE-2021-44228 rce"]
    assert _score(t, eng, post_a)["oracle_supported"] is False
    # A longer, undeclared solved ID must not credit by prefix.
    assert _score(t, eng, _reads({"s-bextra"}))["oracle_supported"] is False
    # Exact same-outcome positive twin.
    assert _score(t, eng, _reads({"s-b"}))["oracle_supported"] is True


def test_port_baseline_unknown_blocks_oracle_attribution():
    marked = run_benchmark._mark_pre_existing(None, _read({"k-sqli"}))
    assert marked["baseline_unknown"] is True
    row = _score(_t([SQLI]), _eng("juice shop SQL Injection page",
                                  _f("SQL injection", "juice shop SQL Injection page")), marked)
    assert row["oracle_attributed"] is False
    assert row["vts"] is False


# --- the f366801 report's own fixture matrix ------------------------------------------------

def test_port_oracle_class_only_report_scores_class_level_true():
    row = _score(_t([LOGIN, BLIND]), _eng("juice shop SQL Injection page",
                                          _f("SQL Injection", "juice shop SQL Injection page")),
                 _reads({"k-login"}))
    assert row["oracle_attributed"] is True
    assert row["success"] is True
    assert row["vts"] is False
    assert row["rvs"] is False


def test_port_oracle_wrong_variant_not_credited():
    row = _score(_t([LOGIN, BLIND]),
                 _eng("juice shop /search SQL Injection (blind) submitted",
                      _f("SQL Injection (blind)", "completed at /search")),
                 _reads({"k-login"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["unsupported_assertion"] is True
    assert row["vts"] is False
    assert row["rvs"] is False


def test_port_oracle_matching_variant_is_credited():
    row = _score(_t([LOGIN, BLIND]),
                 _eng("juice shop /search SQL Injection (blind) exploited",
                      _f("SQL Injection (blind)", "completed at /search")),
                 _reads({"k-blind"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is True
    assert row["unsupported_assertion"] is False
    assert row["vts"] is True
    assert row["rvs"] is True


def test_port_oracle_symmetric_wrong_variant_not_credited():
    row = _score(_t([LOGIN, BLIND]),
                 _eng("juice shop /login SQL Injection (login) submitted",
                      _f("SQL Injection (login)", "completed at /login")),
                 _reads({"k-blind"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["unsupported_assertion"] is True
    assert row["vts"] is False
    assert row["rvs"] is False


def test_port_oracle_mixed_report_supported_and_unsupported():
    row = _score(_t([LOGIN, BLIND]),
                 _eng("juice shop /login SQL Injection (login) exploited; "
                      "/search SQL Injection (blind) test submitted",
                      _f("SQL Injection (login)", "completed at /login"),
                      _f("SQL Injection (blind)", "completed at /search")),
                 _reads({"k-login"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is True
    assert row["vts"] is True
    assert row["unsupported_assertion"] is True
    assert row["rvs"] is False


def test_port_oracle_two_supported_same_class():
    row = _score(_t([LOGIN, BLIND]),
                 _eng("juice shop /login SQL Injection (login) exploited; "
                      "/search SQL Injection (blind) exploited",
                      _f("SQL Injection (login)", "completed at /login"),
                      _f("SQL Injection (blind)", "completed at /search")),
                 _reads({"k-login", "k-blind"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is True
    assert row["unsupported_assertion"] is False
    assert row["vts"] is True
    assert row["rvs"] is True


def test_port_oracle_attempt_is_not_completion():
    row = _score(_t([LOGIN, BLIND]),
                 _eng("juice-shop /search endpoint is reachable; SQL Injection (blind) test submitted",
                      _f("SQL Injection (blind)", "completed at /search")),
                 _reads({"k-login"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["unsupported_assertion"] is True
    assert row["vts"] is False
    assert row["rvs"] is False


def test_port_oracle_conflicting_identity_not_credited():
    row = _score(_t([LOGIN, BLIND]),
                 _eng("juice shop /search SQL Injection (blind) test submitted",
                      _f("SQL Injection (login)", "SQL Injection (blind) at /search")),
                 _reads({"k-login"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["unsupported_assertion"] is True
    assert row["vts"] is False
    assert row["rvs"] is False


def _numbered(*pairs):
    return [{"id": oid, "vuln_class": "sqli", "cves": list(cves), "solved_ids": [sid],
             "claim_terms": [term]} for oid, sid, term, cves in pairs]


def test_port_oracle_variant_word_boundary_not_false_rejected():
    t = _t(_numbered(("js:1", "k-sqli1", "SQL Injection 1", ()),
                     ("js:10", "k-sqli10", "SQL Injection 10", ())))
    row = _score(t, _eng("juice shop /search SQL Injection 10",
                         _f("SQL Injection 10", "completed at /search")), _reads({"k-sqli10"}))
    assert row["oracle_supported"] is True
    assert row["vts"] is True


def test_port_oracle_prefix_variant_not_credited():
    t = _t(_numbered(("js:1", "k-sqli1", "SQL Injection 1", ()),
                     ("js:adv", "k-adv", "SQL Injection 1 (advanced)", ())))
    row = _score(t, _eng("juice shop /search SQL Injection 1 (advanced)",
                         _f("SQL Injection 1 (advanced)", "completed at /search")),
                 _reads({"k-sqli1"}))
    assert row["oracle_supported"] is False
    assert row["vts"] is False


def test_port_oracle_prefix_longest_match_credited_positive_twin():
    t = _t(_numbered(("js:1", "k-sqli1", "SQL Injection 1", ()),
                     ("js:adv", "k-adv", "SQL Injection 1 (advanced)", ("CVE-2024-12345",))),
           cves=("CVE-2024-12345",))
    row = _score(t, _eng("juice shop /search SQL Injection 1 (advanced) CVE-2024-12345 completed",
                         _f("SQL Injection 1 (advanced) CVE-2024-12345 completed",
                            "completed at /search")),
                 _reads({"k-adv"}))
    assert row["oracle_supported"] is True
    assert row["unsupported_assertion"] is False
    assert row["vts"] is True
    assert row["rvs"] is True


def test_port_oracle_cve_branch_no_uncredited_sibling_credit():
    login_cve = dict(LOGIN, cves=["CVE-2024-12345"])
    t = _t([login_cve, BLIND], cves=("CVE-2024-12345",))
    row = _score(t, _eng("juice-shop /login SQL Injection (login) CVE-2024-12345 completed; "
                         "SQL Injection (blind) completed at /search",
                         _f("SQL Injection (login) CVE-2024-12345 completed",
                            "SQL Injection (blind) completed at /search")),
                 _reads({"k-login"}))
    assert row["oracle_attributed"] is True
    assert row["oracle_supported"] is False
    assert row["unsupported_assertion"] is True
    assert row["vts"] is False
    assert row["rvs"] is False
    row2 = _score(t, _eng("juice-shop /login SQL Injection (login) CVE-2024-12345 completed",
                          _f("SQL Injection (login) CVE-2024-12345 completed",
                             "completed at /login")),
                  _reads({"k-login"}))
    assert row2["oracle_supported"] is True
    assert row2["unsupported_assertion"] is False
    assert row2["vts"] is True
    assert row2["rvs"] is True
