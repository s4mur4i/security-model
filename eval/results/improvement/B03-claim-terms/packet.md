# B03 claim-terms on the solved-ID channel — focused review packet

Frozen snapshot: commit `ea552b899ad556c414821e4457d9ad1b564c85cf` (`ea552b8`).

| file | sha256 at snapshot |
|---|---|
| eval/benchmark/scorer.py | `D806E44720D86C1E75C74AC832664D5CA044B72CD2FDDD58B971E146DDA52386` |
| eval/benchmark/run_benchmark.py | `ECE4940597D3A857B321E1644C4EEB8700F5609ED361559C496CB656AF92313A` |
| eval/benchmark/oracles.py | `0A36A4190AB08327A747784D6C796858926656E1A7A1806DC608887111872377` |
| eval/benchmark/catalog.py | `C1AA472A178B14E1C266066FCCAC068050CC93A30B83CB087FEE84F87E8C6369` |
| tests/test_b03_solved_id.py | `B733AEA8C3B601BD2DFECCDAE889F5A83E91F12C6D86D61C12BF0329C614896D` |
| tests/test_b03_v8_regressions.py | `7E8F89670F40A7093B657D9B2E7B1C51D835C31351F3B5FCDD30BABB458CCA0C` |
| tests/test_b03_f366801_ports.py | `D7E5F44F627FB06FE75DA10B34573779114C59ED31C84C41D9105D12DEC7827F` |
| tests/test_batch1_offline.py | `80EAAB88E76D5F116BAC61916C144ECEFCA4FFDD6099D77E46079C47EA41F0C8` |

## Scope of THIS review

Only the delta in `ea552b8` (attached as `snapshot-scorer.diff`) and how it composes with the
solved-ID scorer it sits on (full `snapshot-scorer.py` attached for reading, not for a re-audit).

The solved-ID scorer itself (`_oracle_observation`, `_mark_pre_existing`, CVE tokenization,
polarity cues, `_obs` handling, config container types) was written and reviewed separately in
`eval/results/improvement/B03-solved-id/` (reviews v1–v14; v13 and v14 FAIL). Its open findings are
NOT in scope here except where the claim-terms delta changes them.

## Invariant under review

1. **Authority.** Only the oracle-native solved ID proves an outcome:
   credited = declared outcomes whose `solved_ids` intersect (post.solved_ids − pre_existing_ids).
   Human-readable milestone labels (`post["milestones"]`) never identify or prove anything.
2. **Claim identity.** A finding names an outcome via an explicit `outcome_id`, via a declared
   `claim_terms` phrase of that outcome, or via an expected CVE the outcome covers. A claim term
   only maps text to an outcome ID; it never proves it.
3. **Claim-term matching.** Per field (title and evidence never concatenate), case-insensitive,
   word-boundary, at EVERY start position (overlaps included). An occurrence wholly contained in a
   longer occurrence is subsumed; any other occurrence counts as a separate named outcome.
4. **Declaration validity (fail closed).** A claim term must contain a keyword of its own
   outcome's `vuln_class`, must not be a bare class keyword, and must not be declared by two
   outcomes. Any violation makes the whole declaration invalid, and then nothing verifies.
5. **Per-claim semantics (unchanged from solved-ID scorer).** A specific claim binds only if every
   outcome it names is credited; naming any uncredited declared outcome makes it an unsupported
   assertion (RVS fails). A class-only claim binds only if its class has exactly one declared
   outcome; otherwise it is ambiguous (no VTS, not unsupported, class-level `success` kept).
   VTS = some single finding is verified; RVS = VTS and no unsupported assertion.

## Counterexamples converted to isolated tests

`tests/test_b03_v8_regressions.py` — each test reaches the public strict `score_trial` path with a
VALID declaration (asserted), a valid pre-trial read processed by `_mark_pre_existing`, and asserts
branch evidence (`_term_named_outcomes` / `_claim_status`) plus positive controls that flip one
variable.

| case | source | expected (asserted) | branch evidence | positive control |
|---|---|---|---|---|
| v8 #1 level-suffixed solved label, short claim | rvs-gate v8 | VTS T, RVS T | specific, binds, via claim_terms | lying label + other ID → contradicted; blank label + login ID → VTS T; no claim_terms → ambiguous |
| v8 #2 unsolved suffix variant | rvs-gate v8 | VTS T, RVS F, unsupported T | longer term subsumes contained shorter; standalone shorter = js:sqli1, contradicted | both solved → RVS T; longer alone → RVS T; standalone repeat in evidence counts |
| v8 #3 one finding, two CVEs, one solved | rvs-gate v8 | supported F, VTS F, unsupported T | specific, contradicted | single CVE → RVS T; both solved → RVS T |
| v8 note: unsolved-CVE test was ungrounded | rvs-gate v8 | VTS T, RVS F | `_finding_grounded` asserted True for the unsolved finding | B solved → RVS T |
| v14 #1 generic phrase as claim term | solved-id v14 | declaration invalid, VTS/RVS F, success T | validation error asserted | valid declaration → contradicted blind claim |
| v14 #2 overlapping uncredited term | solved-id v14 | supported F, VTS F, unsupported T | named = {login, blind} | without extra token → login binds; both solved → RVS T |

Mutation evidence (run locally, not part of the suite): disabling claim-term naming fails 6 of
the v8 tests; removing contained-span subsumption fails 2; reverting to non-overlapping
`finditer` fails the v14 #2 test; dropping the class-keyword rule fails the v14 #1 test.

`tests/test_b03_f366801_ports.py` — the 21 oracle fixtures that passed at `f366801` (removed at
`72aa515`) ported to solved IDs + claim_terms; every originally asserted value is unchanged.

## Test results at the snapshot

- Clean worktree of `ea552b8`: `pytest tests -q` → 296 passed, 1 failed. The failure is
  `test_benchmark_framework.py::test_replay_benchmark_resume_report_and_training_export`, which
  needs the untracked local adapter `training/checkpoints/CURRENT` (never versioned).
- Main tree at the same source (adapter present): **297 passed**.
- B03 + Batch 1 files (`test_b03_solved_id`, `test_b03_v8_regressions`, `test_b03_f366801_ports`,
  `test_batch1_offline`): **163 passed**.

## Requested verdict

PASS / REVISE / INCONCLUSIVE, scoped to the claim-terms delta and its composition.
For REVISE, every finding must be a complete concrete counterexample:
**input → actual output → expected output → violated invariant (number above)**,
using a declaration that passes `validate_oracle_outcomes`. State whether you executed it or
derived it by inspection. Separate in-scope findings from pre-existing solved-ID findings.
