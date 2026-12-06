Final corrected-packet check for F00-offline Batch 1, `E:\model`, 2026-12-06. Packet-only.
The prior v5 review was correct that its `owned.diff` was stale. The diff has been regenerated; the
current code uses only `milestones` (already filtered by `pre_existing_milestones`) and the finding's
own `_obs`/target blob.

Check ONLY:
1. Does `_oracle_supported_finding` now require the credited filtered milestone to match the same
   grounded asserted finding (no all-target `oracle_expected` fallback)?
2. Does `pre_existing_milestones` filtering prevent an old SQLi milestone from being re-credited
   when only XSS is new?
3. Are the two regression fixtures configured with `oracle_expected=["SQL Injection","XSS"]`, and do
   they now discriminate the failures?

Return `OVERALL VERDICT: PASS | FAIL | INCONCLUSIVE` (first line of Verdict), then a three-row table
with `ACCEPT FOR TESTING / REVISE / REJECT / UNRESOLVED`. Maximum 300 words. Do not invent results.
This is the final check; no new scope.
