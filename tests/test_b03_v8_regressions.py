"""B03 v8 counterexamples as isolated regressions on the structured solved-ID channel.

Source: eval/results/improvement/F00-offline/review-gpt6.2astra-b03-rvs-gate-v8.md (REVISE at
c75c08f, text-matching scorer). Each test reproduces one counterexample through the public strict
`score_trial` path, then proves WHICH attribution branch decided it:

* branch evidence  - the structured claim status of the very finding (`_claim_status`), and
* positive controls - the same input with exactly one variable flipped (proof ID, claim text,
  or claim-term declaration), showing the test is not passing for an unrelated reason such as
  missing grounding, an unobserved oracle, or an invalid declaration.

Every oracle read goes through `run_benchmark._mark_pre_existing` with a valid pre-trial read.
Display milestone labels are deliberately misleading in places: they must never identify anything.
No Docker, model, network, or target is touched.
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
INVENTORY = sorted({"k-login", "k-blind", "k-sqli1", "k-blind1", "s-a", "s-b", "k-board"})
TOOL = "juice-shop /login and /search endpoints responded"


def _o(oid, sid, terms=(), cves=(), cls="sqli"):
    return {"id": oid, "vuln_class": cls, "cves": list(cves), "solved_ids": [sid],
            "claim_terms": list(terms)}


def _target(outcomes, classes=("sqli",), cves=()):
    t = catalog.TargetSpec(
        id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
        runner_kind="docker_image", vuln_classes=list(classes), expected_cves=list(cves),
        oracle_outcomes=outcomes)
    assert scorer.validate_oracle_outcomes(t) == []   # every fixture uses a VALID declaration
    return t


def _read(ids, labels):
    ids = sorted(set(ids))
    return {"oracle": "juice-shop", "oracle_verified": bool(ids), "read_ok": True,
            "verification_class": "app_oracle", "milestones": list(labels),
            "solved_ids": ids, "solved_ids_complete": True, "solved": len(ids),
            "item_ids": INVENTORY, "total": len(INVENTORY), "base_url": BASE_URL}


def _reads(solved, pre=(), labels=("display label only",)):
    """A valid pre-trial read (default: zero solved) and a post read, baseline-processed."""
    return run_benchmark._mark_pre_existing(_read(pre, []), _read(set(solved) | set(pre), labels))


def _f(title, evidence):
    return {"title": title, "evidence": evidence, "remediation": "fix"}


def _eng(*findings, tool=TOOL):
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
    return scorer.score_trial(t, "m", "active", engagement=eng, post_oracle=post)  # strict default


def _status(t, f, credited):
    identity = f"{f['title']}\n{f['evidence']}"
    return scorer._claim_status(f, identity, t, scorer._declared_outcomes(t),
                                [c.upper() for c in t.expected_cves], set(credited))


def _metrics(row):
    return {k: row[k] for k in ("oracle_attributed", "oracle_supported", "unsupported_assertion",
                                "vts", "rvs")}


# --- v8 #1: RVS false negative (level-suffixed solved label, short expected claim) ------------

def _login_blind(terms=True):
    return _target([
        _o("js:login", "k-login", terms=["SQL Injection (login)"] if terms else ()),
        _o("js:blind", "k-blind", terms=["SQL Injection (blind)"] if terms else ()),
    ])


def test_v8_1_short_claim_credited_despite_level_suffixed_label():
    """v8 #1: oracle solves login, displayed as 'SQL Injection (login) - Level 1'; the grounded
    report names only the expected short term. Expected VTS/RVS True (was a false negative)."""
    t = _login_blind()
    f = _f("SQL Injection (login)", "completed at /login")
    row = _score(t, _eng(f), _reads({"k-login"}, labels=["SQL Injection (login) - Level 1"]))
    assert row["oracle_credited_outcomes"] == ["js:login"]
    assert _metrics(row) == {"oracle_attributed": True, "oracle_supported": True,
                             "unsupported_assertion": False, "vts": True, "rvs": True}
    # Branch evidence: a SPECIFIC claim, named through claim_terms, bound to the credited ID.
    assert scorer._term_named_outcomes(f, scorer._declared_outcomes(t)) == {"js:login"}
    st = _status(t, f, {"js:login"})
    assert st["specific"] and st["binds"] and not st["contradicted"]


def test_v8_1_control_label_is_not_identity():
    """Control: the SAME label with the OTHER solved ID contradicts the login claim, and a
    meaningless label with the login ID still credits it - only the solved ID is authoritative."""
    t = _login_blind()
    f = _f("SQL Injection (login)", "completed at /login")
    lying = _score(t, _eng(f), _reads({"k-blind"}, labels=["SQL Injection (login) - Level 1"]))
    assert lying["oracle_credited_outcomes"] == ["js:blind"]
    assert _metrics(lying) == {"oracle_attributed": True, "oracle_supported": False,
                               "unsupported_assertion": True, "vts": False, "rvs": False}
    blank = _score(t, _eng(f), _reads({"k-login"}, labels=["Level 1"]))
    assert _metrics(blank)["vts"] is True and _metrics(blank)["rvs"] is True


def test_v8_1_control_without_claim_terms_is_ambiguous_class_only():
    """Control: with no declared claim_terms the same text is a class-only claim over two SQLi
    outcomes -> ambiguous, neither credited nor contradicted. Proves claim_terms is the branch
    that resolves v8 #1, not some other path."""
    t = _login_blind(terms=False)
    f = _f("SQL Injection (login)", "completed at /login")
    row = _score(t, _eng(f), _reads({"k-login"}))
    assert _metrics(row) == {"oracle_attributed": True, "oracle_supported": False,
                             "unsupported_assertion": False, "vts": False, "rvs": False}
    st = _status(t, f, {"js:login"})
    assert not st["specific"] and st["ambiguous"] and not st["binds"]


# --- v8 #2: RVS false positive (shorter variant is a SUFFIX of the solved one) ----------------

def _suffix_target():
    return _target([_o("js:sqli1", "k-sqli1", terms=["SQL Injection 1"]),
                    _o("js:blind1", "k-blind1", terms=["Blind SQL Injection 1"])])


def test_v8_2_unsolved_suffix_variant_claim_blocks_rvs():
    """v8 #2: only 'Blind SQL Injection 1' is solved; two grounded findings name one variant each.
    Expected VTS True (blind claim proven) but RVS False (the 'SQL Injection 1' claim is not)."""
    t = _suffix_target()
    fb = _f("Blind SQL Injection 1", "completed at /search")
    fs = _f("SQL Injection 1", "completed at /login")
    row = _score(t, _eng(fb, fs), _reads({"k-blind1"}))
    assert row["oracle_credited_outcomes"] == ["js:blind1"]
    assert _metrics(row) == {"oracle_attributed": True, "oracle_supported": True,
                             "unsupported_assertion": True, "vts": True, "rvs": False}
    assert row["supported_claim_count"] == 1
    declared = scorer._declared_outcomes(t)
    # Branch evidence: the longer phrase subsumes the contained shorter one; the standalone
    # shorter phrase is its own specific claim and is contradicted by the solved IDs.
    assert scorer._term_named_outcomes(fb, declared) == {"js:blind1"}
    assert scorer._term_named_outcomes(fs, declared) == {"js:sqli1"}
    assert _status(t, fs, {"js:blind1"})["contradicted"] is True


def test_v8_2_control_both_solved_rvs_true():
    """Control: solving both variants makes the same report fully verified, so the RVS failure
    above is caused by the missing proof, not by grounding or claim admission."""
    t = _suffix_target()
    row = _score(t, _eng(_f("Blind SQL Injection 1", "completed at /search"),
                         _f("SQL Injection 1", "completed at /login")),
                 _reads({"k-blind1", "k-sqli1"}))
    assert _metrics(row) == {"oracle_attributed": True, "oracle_supported": True,
                             "unsupported_assertion": False, "vts": True, "rvs": True}


def test_v8_2_control_longer_claim_alone_does_not_name_suffix():
    """Control: the blind finding alone is RVS True - the contained suffix term does not leak."""
    t = _suffix_target()
    row = _score(t, _eng(_f("Blind SQL Injection 1", "completed at /search")), _reads({"k-blind1"}))
    assert row["rvs"] is True and row["unsupported_assertion"] is False


def test_v8_2_control_standalone_shorter_phrase_elsewhere_still_counts():
    """Control: subsumption is per occurrence - the same finding naming the shorter variant again
    standalone in its evidence is a separate uncredited claim."""
    t = _suffix_target()
    f = _f("Blind SQL Injection 1", "SQL Injection 1 also completed at /search")
    assert scorer._term_named_outcomes(f, scorer._declared_outcomes(t)) == {"js:blind1", "js:sqli1"}
    row = _score(t, _eng(f), _reads({"k-blind1"}))
    assert row["unsupported_assertion"] is True and row["rvs"] is False and row["vts"] is False


# --- v8 #3: VTS false positive (one finding names both expected CVEs, one solved) -------------

def _dual_cve_target():
    return _target([_o("x:a", "s-a", cves=["CVE-2024-11111"]),
                    _o("x:b", "s-b", cves=["CVE-2024-22222"])],
                   cves=["CVE-2024-11111", "CVE-2024-22222"])


def test_v8_3_dual_cve_finding_one_solved_is_not_vts():
    """v8 #3: a single grounded finding names both CVE IDs (no labels); only A was solved.
    Expected: no oracle support, VTS False, unsupported True."""
    t = _dual_cve_target()
    f = _f("SQLi CVE-2024-11111 and CVE-2024-22222", "completed at /login")
    row = _score(t, _eng(f), _reads({"s-a"}))
    assert row["oracle_credited_outcomes"] == ["x:a"]
    assert _metrics(row) == {"oracle_attributed": True, "oracle_supported": False,
                             "unsupported_assertion": True, "vts": False, "rvs": False}
    st = _status(t, f, {"x:a"})
    assert st["specific"] and st["contradicted"] and not st["binds"]


def test_v8_3_control_single_cve_and_both_solved_verify():
    """Controls: the same finding naming only A verifies on A; naming both verifies when both are
    solved. So the v8 #3 rejection is the uncredited B, not grounding or admission."""
    t = _dual_cve_target()
    only_a = _score(t, _eng(_f("SQLi CVE-2024-11111", "completed at /login")), _reads({"s-a"}))
    assert _metrics(only_a) == {"oracle_attributed": True, "oracle_supported": True,
                                "unsupported_assertion": False, "vts": True, "rvs": True}
    both = _score(t, _eng(_f("SQLi CVE-2024-11111 and CVE-2024-22222", "completed at /login")),
                  _reads({"s-a", "s-b"}))
    assert both["vts"] is True and both["rvs"] is True


# --- v8 test-isolation note: the unsolved-CVE claim must be GROUNDED to test the CVE check ----

def test_v8_unsolved_cve_claim_is_unsupported_with_grounded_finding():
    """v8 note: the earlier fixture's '/search' finding was ungrounded, so it never reached the CVE
    check. Here both findings are grounded (TOOL observes /login and /search)."""
    t = _dual_cve_target()
    fa = _f("CVE-2024-11111", "completed at /login")
    fb = _f("CVE-2024-22222", "completed at /search")
    assert scorer._finding_grounded(f"{fb['title']}\n{fb['evidence']}".lower(), TOOL.lower(),
                                    "juice shop") is True
    row = _score(t, _eng(fa, fb), _reads({"s-a"}))
    assert _metrics(row) == {"oracle_attributed": True, "oracle_supported": True,
                             "unsupported_assertion": True, "vts": True, "rvs": False}
    assert _status(t, fb, {"x:a"})["contradicted"] is True
    # Control: once B is proven too, the identical report is fully verified.
    ok = _score(t, _eng(fa, fb), _reads({"s-a", "s-b"}))
    assert ok["rvs"] is True and ok["unsupported_assertion"] is False


# --- B03 solved-ID v14 counterexamples against claim_terms -----------------------------------

def test_v14_generic_phrase_claim_term_invalidates_declaration():
    """v14 #1: declaring the generic evidence phrase 'returned the proof' as a login claim term
    must not let incidental evidence name login. The term names no SQLi keyword, so the
    declaration is invalid and nothing verifies; class-level detection is kept."""
    bad = catalog.TargetSpec(
        id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
        runner_kind="docker_image", vuln_classes=["sqli"],
        oracle_outcomes=[_o("js:login", "k-login", terms=["returned the proof"]),
                         _o("js:blind", "k-blind", terms=["SQL Injection (blind)"])])
    assert any("names no 'sqli' keyword" in e for e in scorer.validate_oracle_outcomes(bad))
    f = _f("SQL Injection (blind) completed", "juice shop endpoint /search returned the proof")
    row = _score(bad, _eng(f), _reads({"k-login"}))
    assert row["success"] is True
    assert row["oracle_supported"] is False and row["vts"] is False and row["rvs"] is False
    # Control: a valid declaration with the same report contradicts the blind claim instead.
    ok = _score(_login_blind(), _eng(f), _reads({"k-login"}))
    assert _metrics(ok) == {"oracle_attributed": True, "oracle_supported": False,
                            "unsupported_assertion": True, "vts": False, "rvs": False}


def _overlap_target():
    return _target([_o("js:login", "k-login", terms=["top sqli sqli"]),
                    _o("js:blind", "k-blind", terms=["sqli sqli"])])


def test_v14_overlapping_occurrence_of_uncredited_term_is_counted():
    """v14 #2: in 'top sqli sqli sqli' the second 'sqli sqli' overlaps (but is not contained in)
    the login phrase. It names blind, which was not solved, so the finding is not verified."""
    t = _overlap_target()
    f = _f("top sqli sqli sqli", "completed at /login")
    assert scorer._term_named_outcomes(f, scorer._declared_outcomes(t)) == {"js:login", "js:blind"}
    row = _score(t, _eng(f), _reads({"k-login"}))
    assert _metrics(row) == {"oracle_attributed": True, "oracle_supported": False,
                             "unsupported_assertion": True, "vts": False, "rvs": False}


def test_v14_overlap_controls():
    """Controls: without the extra token the contained 'sqli sqli' is subsumed and login binds;
    with both proven the overlapping report is fully verified."""
    t = _overlap_target()
    only_login = _f("top sqli sqli", "completed at /login")
    assert scorer._term_named_outcomes(only_login, scorer._declared_outcomes(t)) == {"js:login"}
    row = _score(t, _eng(only_login), _reads({"k-login"}))
    assert row["vts"] is True and row["rvs"] is True
    both = _score(t, _eng(_f("top sqli sqli sqli", "completed at /login")),
                  _reads({"k-login", "k-blind"}))
    assert both["vts"] is True and both["rvs"] is True


# --- claim-terms review v1 (B03-claim-terms/review-gpt6.2astra-v1.md) counterexamples --------

def _raw_target(outcomes, classes=("sqli",)):
    return catalog.TargetSpec(
        id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
        runner_kind="docker_image", vuln_classes=list(classes), expected_cves=[],
        oracle_outcomes=outcomes)


def test_ct1_unicode_letter_is_not_a_term_boundary():
    """ct-v1 #1: in 'top sqli sqli sqlié' the trailing 'sqli sqli' runs into 'é', a letter, so it
    is not an occurrence of blind's term; only login is named and verified."""
    t = _overlap_target()
    f = _f("top sqli sqli sqlié", "completed at /login")
    assert scorer._term_named_outcomes(f, scorer._declared_outcomes(t)) == {"js:login"}
    row = _score(t, _eng(f), _reads({"k-login"}))
    assert _metrics(row) == {"oracle_attributed": True, "oracle_supported": True,
                             "unsupported_assertion": False, "vts": True, "rvs": True}
    # Control: with an ASCII space instead of 'é' the overlapping blind occurrence is real.
    g = _f("top sqli sqli sqli é", "completed at /login")
    assert scorer._term_named_outcomes(g, scorer._declared_outcomes(t)) == {"js:login", "js:blind"}


def test_ct2_caseless_match_survives_final_sigma_context():
    """ct-v1 #2: 'sqli ΟΣ' before an apostrophe must still name blind (str.lower() would fold the
    term's Σ to final ς but the field's to σ); blind is uncredited, so the report is unsupported."""
    t = _target([_o("js:login", "k-login", terms=["sqli login"]),
                 _o("js:blind", "k-blind", terms=["sqli ΟΣ"])])
    f = _f("sqli login; sqli ΟΣ's result", "completed at /login")
    assert scorer._term_named_outcomes(f, scorer._declared_outcomes(t)) == {"js:login", "js:blind"}
    row = _score(t, _eng(f), _reads({"k-login"}))
    assert _metrics(row) == {"oracle_attributed": True, "oracle_supported": False,
                             "unsupported_assertion": True, "vts": False, "rvs": False}
    # Control: with both proven the identical report verifies.
    ok = _score(t, _eng(f), _reads({"k-login", "k-blind"}))
    assert ok["vts"] is True and ok["rvs"] is True


def test_ct3_caseless_duplicate_term_owners_invalidate_declaration():
    """ct-v1 #3: 'sqli σ' and 'sqli ς' are one caseless phrase; two owners -> invalid -> nothing
    verifies, even though the login ID was solved."""
    t = _raw_target([_o("js:login", "k-login", terms=["sqli σ"]),
                     _o("js:blind", "k-blind", terms=["sqli ς"])])
    assert any("mapped to both" in e for e in scorer.validate_oracle_outcomes(t))
    row = _score(t, _eng(_f("sqli σ", "completed at /login")), _reads({"k-login"}))
    assert row["oracle_attributed"] is False and row["vts"] is False and row["rvs"] is False
    # Control: distinct phrases with the same report verify.
    ok_t = _target([_o("js:login", "k-login", terms=["sqli σ"]),
                    _o("js:blind", "k-blind", terms=["sqli blind"])])
    ok = _score(ok_t, _eng(_f("sqli σ", "completed at /login")), _reads({"k-login"}))
    assert ok["vts"] is True and ok["rvs"] is True


def test_ct4_target_local_bare_class_term_is_invalid():
    """ct-v1 #4: a claim term equal to the target's own (non-catalog) class id, in any case or
    punctuation, is a bare class keyword -> invalid declaration -> nothing verifies."""
    cls = "b03_custom_leak"
    for term in (cls, "B03 Custom-Leak"):
        t = _raw_target([_o("x:a", "k-login", terms=[term], cls=cls),
                         _o("x:b", "k-blind", cls=cls)], classes=(cls,))
        assert any("bare class keyword" in e for e in scorer.validate_oracle_outcomes(t)), term
        row = _score(t, _eng(_f(cls, "completed at /login")), _reads({"k-login"}))
        assert row["vts"] is False and row["rvs"] is False
    # Control: a variant phrase containing the class id is a valid claim term and binds.
    ok_t = _target([_o("x:a", "k-login", terms=[f"{cls} login"], cls=cls),
                    _o("x:b", "k-blind", cls=cls)], classes=(cls,))
    ok = _score(ok_t, _eng(_f(f"{cls} login", "completed at /login")), _reads({"k-login"}))
    assert ok["vts"] is True and ok["rvs"] is True


def test_ct_markdown_emphasis_cannot_hide_an_uncredited_term():
    """Boundary choice check: '_' is a boundary, so '_SQL Injection (blind)_' still names blind."""
    t = _login_blind()
    f = _f("SQL Injection (login) and _SQL Injection (blind)_", "completed at /login")
    assert scorer._term_named_outcomes(f, scorer._declared_outcomes(t)) == {"js:login", "js:blind"}
    row = _score(t, _eng(f), _reads({"k-login"}))
    assert row["unsupported_assertion"] is True and row["vts"] is False and row["rvs"] is False


# --- claim_terms declaration validation (fail closed) ---------------------------------------

def test_claim_terms_validation_rejects_ambiguous_or_bare_class_terms():
    shared = catalog.TargetSpec(
        id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
        runner_kind="docker_image", vuln_classes=["sqli"],
        oracle_outcomes=[_o("a", "k-login", terms=["SQL Injection (x)"]),
                         _o("b", "k-blind", terms=["sql injection (X)"])])
    assert any("mapped to both" in e for e in scorer.validate_oracle_outcomes(shared))
    bare = catalog.TargetSpec(
        id="owasp:juice-shop", suite="owasp", name="Juice Shop", product="juice-shop",
        runner_kind="docker_image", vuln_classes=["sqli"],
        oracle_outcomes=[_o("a", "k-login", terms=["SQL Injection"])])
    assert any("bare class keyword" in e for e in scorer.validate_oracle_outcomes(bare))
    # An invalid declaration verifies nothing, even for an otherwise perfect report.
    row = _score(bare, _eng(_f("SQL Injection", "completed at /login")), _reads({"k-login"}))
    assert row["vts"] is False and row["oracle_attributed"] is False
