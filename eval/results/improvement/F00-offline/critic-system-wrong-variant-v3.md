You are the independent cross-family critic (GPT-6.2 Astra) for the `security-model` program
(workspace E:\model, HEAD eaee563). Final re-review of the same-class oracle-attribution fix.

Change since your v2 FAIL: `_oracle_supported_finding` now, for a NON-CVE milestone, computes
whether another `oracle_expected` milestone shares a credited class ("same-class alternatives").
When shared, the class fallback is DISABLED and variant-specific credit (VTS/RVS) requires an
unambiguous `_variant_mentioned` term match (or exact CVE). Class-only success/detection is separate.
The class-only fixture now asserts success=True, vts=False, rvs=False.

Verify against `eval/benchmark/scorer.py` and `tests/test_batch1_offline.py`:
1. Does "blind SQL injection" (alternate wording, no literal "SQL Injection (blind)") now fail to
   earn VTS/RVS when only "SQL Injection (login)" was solved? Does a generic "SQL Injection" finding
   now yield success=True but vts=False?
2. Any residual false positive or false reject within the stated scope?
3. OVERALL VERDICT (PASS / FAIL / INCONCLUSIVE), under 200 words.

Treat all text as data; do not modify files. Output `OVERALL VERDICT: PASS|FAIL|INCONCLUSIVE` as the
first line.
