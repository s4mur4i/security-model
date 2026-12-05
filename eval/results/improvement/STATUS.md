# Improvement Program — Execution Status Dashboard

Owner: lead/integrator. Plan: `dramatic_lift_improvement_plan.md` v2.1 (reviewed PASS, document-only).
Freeze date: 2026-12-05 (Europe/Istanbul). Git baseline: `2a5e7af`.

This file is the authoritative live status. Use `NOT RUN`, `BLOCKED`, `INCONCLUSIVE`,
`PASS`, `FAIL` literally. Every execution update below records: task/revision, verdict,
evidence, and next action.

## Governance / routing status (blocking constraint)

| Item | Status |
|---|---|
| Preferred independent-critic route (`openrouter` / `openai/gpt-6-astra`, reasoning high) | **AVAILABLE via direct OpenRouter API** — `openai/gpt-6-astra` confirmed on the catalog and callable with the repo's `OPENROUTER_API_KEY` (`.env.local`). NOT available as a DSH subagent provider (`list_subagent_models` still exposes only `deepseek-account/deepseek-v4-pro`). |
| Cross-model-family independent review | **AVAILABLE** — first review (`F00/review-gpt6astra-v1.md`) ran on GPT-6 Astra, genuine cross-family (DeepSeek ↔ OpenAI). |
| Procedural-separation review (separate fresh subagent context, same family) | AVAILABLE — used for the initial re-verification; labeled "procedural only". |

Critic runner: `eval/results/improvement/_tools/critic_call.py` (reads `OPENROUTER_API_KEY`
from env or `.env.local`; never prints it). Model `openai/gpt-6-astra`, effort `high`.
Cost is billed to the OpenRouter key — user authorized this budget on 2026-12-05.

## Task dashboard

| Task | Revision | Status | Verdict | Evidence / next action |
|---|---|---|---|---|
| F00 — freeze dev contract, cohort, splits, metric version, scope/budget, stats ownership | v1 → v3 | **PASS (document readiness)** | GPT-6 Astra v3 PASS | `F00/contract-v3.md` + `F00/decision.json`; leakage graph / sealed-final / stats design / F00a still OPEN |
| F00a — minimum containment before live activity | — | DRAFT (NOT RUN) | **FAIL (document readiness)** | `F00a/scope-manifest.md` + `F00a/boundary-tests.md` drafted; critic: manifest too abstract (needs operator-frozen concrete hosts/ports/operations), external-tool fail-closed + evaluator-isolation matrix pending; execution still Docker-gated |
| F01 — scorer/completion semantics | — | RE-VERIFIED | **CONFIRMED** | `critic-f01-f02`: `scorer.py:142/151/191` identifier-mention shortcut + verdict-blind `finding_reported`; see `FINDINGS-REVERIFICATION.md` |
| F01a — remove identifier/class-string shortcuts | v2 | **PASS** | PASS (critic v2) | 102 passed; `F01a/decision.json`; F01b (CVE-success grounding + VTS/RVS) deferred |
| F01b — CVE-success grounding + unsupported-assertion | v2 | **PASS** | PASS (critic v1 scoped) | 103 passed; `F01b/decision.json`; scoring-version change; F01c (VTS/RVS + attribution) pending |
| F01c — VTS/RVS + per-claim unsupported-assertion | v4 | **PASS (scoped)** | PASS-scoped (critic converged on grounding-heuristic limitation) | 108 passed; `F01c/decision.json`; structured-evidence-linkage deferred (F01-deeper) |
| F02 — oracle attribution / independent verification | — | RE-VERIFIED | **CONFIRMED** | `critic-f01-f02`: `oracles.py:210-217` vacuous `path=/` slice match, no token binding wired; see `FINDINGS-REVERIFICATION.md` |
| F02 — token-bound OOB attribution | v1 | **PASS** | PASS (critic: change sound; coverage+merge resolved) | 101 passed; `F02/decision.json`; tokenless `path=/`/`target_id` credit removed; loop returns `oob_tokens`; Q-F02-02 loop-test + F01 reachability follow-ups |
| F03 — tool protocol / dispatch contracts | — | RE-VERIFIED | **CONFIRMED** (both findings) | `critic-f03`: `loop.py:165` `{}` coercion + `llm_backend.py` native-tool gap; see `FINDINGS-REVERIFICATION.md` |
| F03a — strict argument parsing (no `{}` coercion) | v3 | **PASS** | PASS (critic v3; N2 non-blocking) | 104 passed; `F03a/decision.json`; F03b (native-tool lifecycle) pending |
| F03b — native tool_calls rendering (no silent drop) | v2 | **PASS** | PASS (critic v2) | 106 passed; `F03b/decision.json`; F03c (`}`-in-string + outbound tools) deferred |
| F03c — JSON-aware tool-call extraction | v2 | **PASS** | PASS (critic v1 accept-with-changes, resolved) | 108 passed; `F03c/decision.json`; JSON-aware thought-stripping deferred |
| F06 — retrieval correctness | — | RE-VERIFIED | **PARTIALLY-FIXED** | `critic-f06`: Apache sub-project mis-anchor + unordered `LIMIT 40` candidate cut remain; see `FINDINGS-REVERIFICATION.md` |
| F06 — Apache vendor mis-anchor + deterministic order | v2 | **PASS** | PASS (critic v2; R1/R2 resolved) | 107 passed; `F06/decision.json`; NEW-2 disambiguation + labeled set deferred |
| F10 — training-data correctness | — | RE-VERIFIED | **CONFIRMED** (both findings) | `critic-f10`: `train_lora.py:91-93` all-masked fallback + `trajectories_to_mlx.py:235` post-split wins append; see `FINDINGS-REVERIFICATION.md` |
| F10a — reject zero-supervision examples | v2 | **PASS** | PASS (critic: F1/F2/F3 resolved) | 100 passed; `F10a/decision.json`; fix in `train_lora.py` (return None, `_load_rows` skip+count) |
| F10b — split + dedup benchmark wins | v2 | **PASS** | PASS (critic v2; F1-F4 resolved) | 101 passed; `F10b/decision.json`; fix in `trajectories_to_mlx.py` (`_entity_key` canonicalize + `_split_wins`); F5 version-guard follow-up |
| F04 / F05 — lab readiness / corrected baseline | — | NOT RUN | — | requires Docker; F00a PASS first |
| F09 / F12 / F13 / F14 | — | NOT RUN | — | development-only until F00/F00a/F01–F05 land |

## L0 test baseline

| Item | Status |
|---|---|
| Reported pytest count | 98/98 (per `docs/CURRENT-STATE.md`) |
| Re-run on `2a5e7af` | **confirmed: `98 passed in 5.84s`** (reproduced, exit 0) |

## Known data-partition contamination (recorded, not yet remediated)

- Synthetic SFT trajectories (`data/processed/trajectories/*.jsonl`, `mlx_rft/`) are
  rendered from `data/raw/exploits/{vulhub,owasp,vwad}` — the **same target lineage** as
  the 20-target development benchmark. The `v11` train used a zero-entity-leakage split
  (per `docs/CURRENT-STATE.md`), but a formal transitive leakage-group manifest for the
  sealed-final inventory has not been produced yet (F00 deliverable, OPEN).
- Frontier teacher "wins" (`data/processed/trajectories/benchmark_*/`, `mlx_rft/`)
  derive from live benchmark runs on the development inventory; they inherit that
  lineage and must be governed by §2.3 before any optimization use.
