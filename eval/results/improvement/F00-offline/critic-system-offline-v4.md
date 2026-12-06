You are the independent cross-family critic (OpenAI GPT-6.2 Astra) for a **final residual validation**
of F00-offline Batch 1 in `E:\model`, date 2026-12-06. Packet-only: no Docker, targets, live repo, or
test execution.

Your v3 review listed specific residual defects. Check ONLY whether these are now fixed:

1. **Strict oracle matching:** `oracle_supported` must require the credited milestone to match the
   same grounded asserted finding; an unrelated grounded finding plus an oracle milestone must not
   give VTS.
2. **Pre-existing milestones:** `pre_existing_milestones` are removed before attribution; an old
   expected milestone cannot be re-credited by adding an unrelated new one.
3. **Identity boundaries:** exact CVE boundary; target app must match the oracle app exactly.
4. **Adapter artifact:** `adapter_model.safetensors` or `adapter_config.json` required; tokenizer-only
   is not an adapter.
5. **Saved oracle:** the scored record persists `oracle` (marked), `oracle_raw`, and
   `oracle_baseline`, so re-scoring cannot reverse attribution.
6. **Verified aggregate:** `verified_exploit_pct` uses `verified_outcome` for strict rows.
7. **Re-score reason:** detection flips carry a specific `flip_reason`/detection reason.
8. **Leakage:** teacher sources/file hashes present; exposure is explicitly a proxy, not proof of
   exact teacher-row replication.
9. **Tests:** 32 Batch 1 fixtures, including ungrounded-report-vs-oracle and pre-existing-milestone
   scoring cases.

Also check the documented residuals: legacy default (`score_trial`) and `confirmed_pct` are
**accepted as documented follow-ups** per your v3 table; do not fail solely for them.

Return `OVERALL VERDICT: PASS | FAIL | INCONCLUSIVE` (first line of Verdict), then a table of the
nine items with `ACCEPT FOR TESTING / REVISE / REJECT / UNRESOLVED` and a short issue. Maximum 900
words. Do not invent results.
