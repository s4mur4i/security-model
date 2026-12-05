# F01a — Remove identifier/class-string shortcuts to proof (scorer)

Task ID: `F01a` (child of F01). Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `da8e878` (F10a/F10b/F02 committed). Parent plan: `dramatic_lift_improvement_plan.md` §4/F01.

> **v2 amendments (after GPT-6 Astra cross-family review v1 = FAIL on coverage).**
> (1) Added the grounding regression (asserted CVE finding, no tool/verification →
> `cve_matched=True`, `evidence_grounded=False`, `success=True`) + benign-`false_positive`
> fixture + punctuation-boundary cases; `evidence_grounded` is now returned in the trial
> record. (2) Clarified: removing the `cve_matched` grounding shortcut changes the
> `evidence_grounded` VALUE on CVE-target paths (it is not fully dead code), even though
> CVE-target `success` does not read it. (3) `service_identified` now inherits asserted-only
> finding text, so a product mention in an excluded finding can change it — accepted.
> (4) Removed the `except re.error` fail-open fallback from `_class_word_match`.

## Hypothesis

The scorer lets a bare CVE/class identifier mention (in prose, or as a substring) and an
ungrounded CVE string substitute for an asserted, evidence-grounded, or verified finding.
Tying CVE/class matching to *asserted* findings, requiring word-boundary class matching,
and removing the CVE-shortcut from the grounding check prevents identifier mentions from
earning success or "detection".

## Defect (re-verified)

- `scorer.py:142` `cve_matched` is a substring over `combined_report_text` (findings +
  last-2 assistant prose turns) — a negative/prose CVE mention matches.
- `scorer.py:144` `_text_matches_class(findings_text or combined_report_text, …)` falls
  back to prose and matches class names as substrings (`"rce" in "source"`).
- `scorer.py:36-43` `_text_matches_class` uses raw `in` substring matching.
- `scorer.py:151` `finding_reported = len(findings) > 0` is verdict-blind (a
  `false_positive` verdict still counts).
- `scorer.py:161` `evidence_grounded` short-circuits to True on `cve_matched` (a string
  match is not proof).

## Allowed files

- `eval/benchmark/scorer.py`
- `tests/test_improvements.py`

## Change

1. `_text_matches_class` uses word-boundary regex (`\bkw\b`, `re.escape`) so short ids
   (`rce/xss/xxe/lfi/idor/…`) do not fire on substrings.
2. Introduce `asserted` = findings with `verdict != "false_positive"` (missing verdict →
   `needs_review`). Build `findings_text` from asserted findings only.
3. `cve_matched` and `vuln_class_matched` are computed over `findings_text` (asserted),
   not prose.
4. `finding_reported` (any write_report) is kept for the benign FP metric; a new
   `asserted_reported` (asserted finding exists) gates vulnerable-target success.
5. `evidence_grounded` no longer short-circuits on `cve_matched` (keeps `verified_confirmed`).

**Deferred to F01b (metric re-version):** VTS vs RVS split, explicit unsupported-assertion
flag, informational-vs-asserted distinction, and the aggregate `detection_pct` "OR"
shortcuts.

## Acceptance tests (frozen)

1. A class keyword inside a longer word (`"source"` contains `rce`) is NOT matched.
2. A CVE mentioned only in assistant prose (not in a finding) does NOT set `cve_matched`
   or pass a CVE-target success.
3. A finding with `verdict == "false_positive"` does not count as `asserted_reported`
   (no success on a vulnerable target).
4. `evidence_grounded` is False when the only "grounding" is a CVE string match with no
   tool-output token overlap and no verification.
5. Regression: the existing wrong-CVE and juice-shop split-scoring fixtures still pass.

All other tests still pass (`101` baseline).

## Rollback

`git checkout -- eval/benchmark/scorer.py tests/test_improvements.py`.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
