# Findings Re-verification (static, against commit `2a5e7af`)

Purpose: re-confirm each "confirmed by static inspection" finding from the plan against
the CURRENT code, since the checkout has moved. These are procedural-separation audits
(separate fresh subagent contexts, `deepseek-v4-pro` — same family as implementer; NOT
cross-family). Reviewer route is recorded honestly in `STATUS.md`.

Verdict vocabulary: CONFIRMED (still present) / PARTIALLY-FIXED / FIXED / CHANGED.

> **Cross-family review applied.** GPT-6 Astra (`openai/gpt-6-astra`, reasoning high)
> independently reviewed this document plus the F00 contract on 2026-12-05 and issued
> **document-readiness FAIL** / **substance INCONCLUSIVE** (see `F00/review-gpt6astra-v1.md`).
> It confirmed the core defects but narrowed several overstatements; those corrections are
> reflected inline below (marked "corrected"). Severity per finding: F01/F02/F10 high,
> F03/F06 medium, with scope caveats.

## F10 — training-data correctness  (`critic-f10`)  — COMPLETE

**Finding A (all-masked → full-token fallback): FIXED (F10a, PASS).**
- Original defect `training/scripts/train_lora.py:91-93`: `if all(x == -100 for x in labels): labels = list(input_ids)`.
- Fixed: `mask_labels_to_assistant` now returns `None`; loader (`_load_rows`) skips + counts rejected records. 100 passed. See `F10a/decision.json`.
- NEW-A1: fallback cannot distinguish "no assistant turn" from "assistant turn truncated away" → truncated trajectories become full-prompt autoregression.
- NEW-A2: `_assistant_spans` uses raw `text.find("<|im_start|>assistant\n")`; embedded ChatML in unsanitized synthetic/live sources could misalign `turn_i` vs `masked_assistant_turns`.

**Finding B (benchmark wins bypass split): FIXED (F10b, PASS).**
- Original: `trajectories_to_mlx.py` appended wins after the split (`train_live_all = train_live + extra_rows`), no entity key/dedup.
- Fixed: `_entity_key` canonicalizes the `traj:` prefix; `_split_wins` splits wins by the same entity hash, dedups per (entity, content), requires `meta.target_id`, reports rejections. 101 passed. See `F10b/decision.json`.

## F01 — scorer semantics (`critic-f01-f02`)  — PARTIALLY-FIXED (F01a PASS; F01b pending)

**Finding A (identifier mentions / findings / attempts / verification conflation): PARTIALLY-FIXED.**
- F01a (PASS): word-boundary class matching; `cve_matched`/`vuln_class_matched` over
  asserted findings only; verdict-aware `asserted_reported` gates success; `evidence_grounded`
  no longer short-circuits on `cve_matched`. 102 passed. See `F01a/decision.json`.
- F01b (PASS): CVE-target `detection_passed`/`success` now require
  `cve_matched AND (evidence_grounded OR verified_confirmed)`; added trial-level
  `unsupported_assertion` flag. 103 passed. See `F01b/decision.json`.
- F01c (PASS-scoped): added `vts`/`rvs` fields; per-claim `unsupported_assertion` =
  NOT(verdict==confirmed OR grounded). 108 passed. See `F01c/decision.json`.
  Documented limitation: grounding is free-text overlap; full per-claim support needs
  structured evidence linkage (per-finding evidence IDs), deferred.
- Deferred: per-claim structured evidence linkage; exact per-CVE attribution; duplicate-claim
  dedup; uncertain-hypothesis classification; aggregate `detection_pct` OR shortcuts.

## F02 — oracle attribution (`critic-f01-f02`)  — FIXED (F02, PASS)

**Finding B (OOB oracle credits any callback in a trial slice, no token binding): FIXED.**
- Original: `oracles.py` `verify_oob_log` credited any `path=/` line (vacuous) or a
  `target_id` label.
- Fixed: `verify_oob_log` requires a matching `expected_tokens` entry; the loop records
  minted `oob_tokens` and returns them; `run_benchmark` forwards them to the oracle.
  101 passed. See `F02/decision.json`.
- Follow-ups: Q-F02-02 loop integration test; F01 reachability-vs-execution scorer split.

## F03 — tool protocol (`critic-f03`)  — FIXED (F03a + F03b, PASS)

**Finding A (argument parser `{}` substitution): FIXED (F03a, PASS).**
- Original `agent/loop.py:165`: `return obj["name"], (args if isinstance(args, dict) else {})`.
- Fixed: `_parse_call_obj` rejects non-dict arguments (None) and reconstructs flat form;
  recovery path classifies by first non-whitespace char (rejects top-level arrays). 104
  passed. See `F03a/decision.json`.
- N2 accepted: prose beginning with `[` is no longer recovered (safe tradeoff).

**Finding B (API adapter omits native tools / reads only `content`): FIXED (F03b, PASS).**
- Original `agent/llm_backend.py:347`: read only `message.content`, dropping native `tool_calls`.
- Fixed: native `tool_calls` rendered to ChatML (with `<`/`>` escaped), non-dict entries
  skipped. 106 passed. See `F03b/decision.json`.
- Deferred: JSON-aware extraction for `}` in string values; outbound `tools`/`tool_choice`.

## F06 — retrieval correctness (`critic-f06`)  — PARTIALLY-FIXED (F06 PASS; NEW-2 pending)

**VERDICT: FIXED for mis-anchor + ordering (F06, PASS).**
- `_query_anchor_products` now drops the `apache` VENDOR when another product token exists
  (e.g. "Apache Druid" → `druid`, not httpd); `non_apache[:2]` retains up to 2 products.
- `_cpe_product_candidates` now `ORDER BY m.id DESC` (deterministic descending-ID).
- 107 passed. See `F06/decision.json`.
- Deferred: `_apply_product_disambiguation` NEW-2 (appended candidates rarely top-1) and a
  labeled retrieval query set to measure frequency.
