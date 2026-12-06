# Plan findings disposition — consolidated (round 30)

Date: 2026-12-06. HEAD: `a729581`. Owner: lead/integrator. This supersedes the stale
`REMAINING-PLAN.md` crosswalk; it is a status record, not a promotion or sign-off.

## F00–F14 crosswalk (updated)

| ID | Title | Disposition |
|---|---|---|
| F00 | freeze contract / cohort / metric / split | PASS (document readiness); sealed-final inventory still OPEN (operator) |
| F00a | minimum containment before live | **DONE** — critic v39 PASS + live containment regression |
| F01 | scorer semantics | PASS (F01a/b/c) + F01-deeper negation DONE (clause-bound, critic-reviewed) |
| F02 | oracle attribution | PASS (token-bound); B03 wrong-variant/v8 hardening added |
| F03 | tool protocol | PASS (F03a/b/c + JSON thought-strip) |
| F04 | tool/lab readiness + reset | NOT RUN (needs F00a PASS + operator live approval) |
| F05 | corrected baseline + harness repair | NOT RUN (needs F00a + measurement freeze + operator) |
| F06 | retrieval correctness | PASS (mis-anchor + ordering + product disambiguation); labeled set OPEN (data-curation) |
| F07 | state ledger + accounting | PASS (step1+2); L1 ablations deferred |
| F08 | scoped execution + cap-drop | DONE — threat model reviewed; per-tool cap-drop live-verified (PASS) |
| F09 | model bake-off | NOT RUN (budget/hardware) |
| F10 | training/data correctness | PASS (F10a/b) |
| F11 | sequence/memory feasibility | NOT RUN (needs F10) |
| F12 | SFT/RFT pilot | NOT RUN (needs F05+F02+F10+F11+budget) |
| F13 | preference/RL | NOT RUN (conditional) |
| F14 | quantization + macOS + release | NOT RUN (needs all deps; sealed-final inventory) |

## Batch 1 (deep-research measurement repair) — done

- **B02 scorer corrections** — strict default, `VALID_SCORING_POLICIES`, `report_has_any_finding`,
  `confirmed_pct`→`verified_outcome`, `scoring_policies`.
- **B03 oracle expected-outcome binding** — hardened v1→v8: same-class wrong-variant gate, word
  boundary/longest-match, per-occurrence longest-match, field-boundary, CVE-affirmative,
  CVE-identity, solved-ID capture. Remaining residuals are the **practical limit of heuristic text
  matching** (level-suffixed label, dual-CVE, neutral-vs-affirmative) — a principled fix needs the
  structured solved-ID→class/CVE channel, not more regex.
- **B12 admission/provenance** — run_mode allowlist, exact `scoring_version`/`scoring_policy`
  resume, adapter-weights required, image digest pin, no second `CURRENT` lookup.

## B04/B05 — done

- Full-catalog leakage manifest: 319/319 Vulhub targets carry an exact `traj:<id>` synthetic row
  (0 clean Vulhub, 6 clean total) → a corrected cohort is **infeasible from the existing catalog**
  and needs a sealed-final inventory. Split is row/source-disjoint. Historical re-score published.

## What remains (gated / non-autonomous)

1. **Sealed-final inventory** (operator) — prerequisite for B06 corrected baseline and any clean
   cohort.
2. **Teacher-win training rights** (operator) — confirm the 13 teacher-win rows or exclude+re-split
   `mlx_rft`.
3. **Live/training/cloud approval + budget** (operator) — F04/F05/F09–F14, SFT/RFT pilot.
4. **F06 labeled retrieval set** (≥100 queries) — static but large data-curation.
5. **B03 structured attribution channel** — solve solved-ID→class/CVE mapping for the residual
   text-matching cases (architectural, optional).

## Verification snapshot

- `pytest tests/` → **196 passed** at HEAD `a729581`; tree clean; HEAD == origin/master.
- Live: F00a containment regression (15 rounds, all PASS); F08 cap-drop whatweb/httpx PASS.
- Critic (GPT-6.2 Astra) reviews this session: F00a v39 PASS; Batch 1 v13 PASS; B03 RVS-gate v1→v8;
  F01 negation v1→v2; F08 cap-drop v1; B13 report-attempts PASS.
