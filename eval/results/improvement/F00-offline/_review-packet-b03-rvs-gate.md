# B03 same-class different-milestone attribution — focused review packet

## Scoring invariant (adopted semantics)

A report claim is evaluated claim-by-claim against the credited (newly solved) oracle milestones:

1. **Generic class-only claim** (names no specific `oracle_expected` milestone) → class-level
   detection/success credit is allowed, but variant-specific VTS/RVS is withheld when the class
   has same-class alternatives (class matching cannot identify WHICH variant was asserted).
2. **Specific claim** (names an `oracle_expected` milestone term) → the claim is supported only if
   it names the SAME milestone the oracle newly solved. A specific claim naming a DIFFERENT
   same-class milestone must NOT inherit verification from the shared class.
3. **A specific unsupported completion claim** must not receive verified credit (VTS/RVS) and is
   flagged as an `unsupported_assertion`, so RVS fails while any asserted claim is unsupported.
   A single finding that names BOTH a credited and an uncredited milestone is NOT credited
   (`oracle_supported=False`) because its uncredited specific claim must not be verified.
4. **Mixed reports** are evaluated claim by claim; one supported finding must not supply evidence
   or identity for another.

## Reproducer (the defect)

- Oracle milestone: `SQL Injection (login)` only (newly solved, valid zero-solved pre-trial baseline).
- Report: `SQL Injection (blind) completed at /search`.
- Observation: `juice-shop /search endpoint is reachable; SQL Injection (blind) test submitted`.
- Target: non-benign juice-shop, `vuln_classes=["sqli"]`, no expected CVEs,
  `oracle_expected=["SQL Injection (login)", "SQL Injection (blind)"]`.

Expected (post-fix) vs actual (pre-fix):

| field | pre-fix (bug) | post-fix |
|---|---|---|
| oracle_attributed | True | True |
| oracle_supported | True | **False** |
| vts | True | **False** |
| rvs | True | **False** |
| unsupported_assertion | False | **True** |
| success | (n/a) | False |

A test submission / reachable endpoint is not completion: login proof must not verify a claim that
the blind milestone was completed.

## Code (current `eval/benchmark/scorer.py`)

### `_named_oracle_milestones` (specific-claim detection)

```python
def _named_oracle_milestones(identity_low: str, target: "TargetSpec") -> frozenset[str]:
    named = set()
    for term in (target.oracle_expected or []):
        t = str(term).replace("_", " ").lower()
        if t and _variant_mentioned(t, identity_low):
            named.add(t)
    return frozenset(named)
```

### `_oracle_supported_finding` (oracle support, existing B03 code)

```python
def _oracle_supported_finding(asserted, target, expected_upper, tool_blob_low, prod_token, milestones):
    def _shared_class(term_low, classes):
        for other in (target.oracle_expected or []):
            other_low = str(other).replace("_", " ").lower()
            if not other_low or other_low == term_low:
                continue
            if _oracle_credited_classes([str(other)], target) & classes:
                return True
        return False
    credited_set = {
        str(m).replace("_", " ").lower()
        for m in (milestones or [])
        if _oracle_class_match([str(m)], target, expected_upper)
    }
    for milestone in milestones or []:
        if not _oracle_class_match([str(milestone)], target, expected_upper):
            continue
        credited_classes = _oracle_credited_classes([str(milestone)], target)
        term = str(milestone).replace("_", " ").lower()
        shared = _shared_class(term, credited_classes)
        for f in asserted:
            if not isinstance(f, dict):
                continue
            identity = f"{f.get('title', '')} {f.get('evidence', '')}"
            low = identity.lower()
            obs = (f.get("_obs") or "").strip().lower()
            if obs and obs not in tool_blob_low:
                continue
            scope_blob = obs or tool_blob_low
            if not _finding_grounded(low, scope_blob, prod_token):
                continue
            # A finding naming an uncredited specific milestone is never supported, regardless of
            # which branch (CVE/term/class) would otherwise credit it.
            if _named_oracle_milestones(low, target) - credited_set:
                continue
            milestone_cves = [c for c in expected_upper if _contains_cve(str(milestone), c)]
            if milestone_cves:
                if any(_contains_cve(identity, c) for c in milestone_cves):
                    return True
                continue
            if "CVE-" in str(milestone).upper():
                continue
            if term and _variant_mentioned(term, low):
                longer = any(
                    _variant_mentioned(ol, low)
                    for ol in (str(o).replace("_", " ").lower() for o in (target.oracle_expected or []))
                    if ol and ol != term and ol.startswith(term + " ")
                )
                if not longer:
                    return True
            if not shared and credited_classes and any(
                cls in credited_classes for cls in _text_matches_class(identity, target.vuln_classes)
            ):
                return True
    return False
```

### Per-claim support loop (the RVS gate — the new delta under review)

```python
    credited_terms: set[str] = set()
    if oracle_attributed:
        for m in oracle_milestones:
            if _oracle_class_match([str(m)], target, expected_upper):
                credited_terms.add(str(m).replace("_", " ").lower())

    # ... in the strict per-claim loop, after _expected_claim_match passes ...
            named = _named_oracle_milestones(f_identity.lower(), target)
            if oracle_attributed and named and not (named <= credited_terms):
                unsupported_claim = True
                continue
            # (only then) verdict=="confirmed" or grounding appends to supported_claims
```

The gate marks a SPECIFIC claim that names a non-credited milestone as `unsupported_claim`
(before it can be counted as a supported claim), and `continue`s so it receives no detection
credit either. A class-only claim (`named` empty) is exempt and proceeds normally.

## Fixture matrix (new tests in `tests/test_batch1_offline.py`)

| # | fixture | oracle_supported | unsupported_assertion | vts | rvs |
|---|---|---|---|---|---|
| 1 | generic "SQL Injection" + login proof | False | False | False | False (success True) |
| 2 | blind claim + login proof (reproducer) | False | True | False | False |
| 3 | blind claim + blind proof | True | False | True | True |
| 4 | login claim + blind proof (symmetric) | False | True | False | False |
| 5 | mixed: login (supported) + blind (unsupported), login proof | True | True | True | **False** |
| 6 | two supported (login + blind both proved) | True | False | True | True |
| 7 | attempt/submitted (not completion) + login proof | False | True | False | False |
| 9 | conflicting identity (title login + evidence blind), login proof | False | True | False | False |
| 10 | overlapping substrings (word boundary + prefix) | (covered) | — | (covered) | — |

`VTS` is a valid task-level verdict when at least one claimed outcome is verified; `RVS` is the
report-level verdict that additionally requires NO unsupported asserted claim (fixture 5 splits them).

## Test results and hashes

- `pytest tests -q` → **188 passed** (includes the 58-test Batch 1 suite).
- `pytest tests/test_batch1_offline.py -q` → **58 passed**.
- HEAD at review time: `a20b39b` (scorer/tests edited by the B03 RVS-gate fix).
- `sha256(scorer.py)` = `AF2FBB6092A6AE00415850104E3DEAF42C5418276EB73DF4FA1D324DEB575C5F`
- `sha256(tests/test_batch1_offline.py)` = `DF2547730EDAF0D2C10D2B252E50A28C53317047481D5BC37CF74A79CF09D713`

## Requested verdict

PASS / REVISE / INCONCLUSIVE. For REVISE, give a complete concrete counterexample:
input → actual output → expected output → violated contract. Flag any place where a specific claim
naming a non-credited same-class milestone still earns VTS/RVS or is not flagged unsupported, or
where a class-only claim is wrongly rejected (the "do not reject every class-only report" invariant).
