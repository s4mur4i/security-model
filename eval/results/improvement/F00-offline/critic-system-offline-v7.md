Final check for F00-offline Batch 1, `E:\model`, 2026-12-06. Packet-only.

Your v6 review found one residual: oracle attribution could use one milestone while support used a
different one. The lead rewrote `_oracle_supported_finding` to iterate the filtered milestones
individually and require a grounded asserted finding matching the SAME milestone, and added a
different-milestone fixture (`XSS` credited, grounded `Score Board` report → no support/VTS).

Check ONLY:
1. Does support now bind to the same credited milestone used for attribution?
2. Does the new `XSS`/`Score Board` fixture discriminate that failure?
3. Is the `pre_existing_milestones` filter still applied before both attribution and support?

Return `OVERALL VERDICT: PASS | FAIL | INCONCLUSIVE` (first line of Verdict), then a three-row table
with `ACCEPT FOR TESTING / REVISE / REJECT / UNRESOLVED`. Maximum 250 words. No new scope.
