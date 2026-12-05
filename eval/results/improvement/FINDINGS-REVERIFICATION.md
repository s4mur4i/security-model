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

## F01 — scorer semantics (`critic-f01-f02`)  — COMPLETE

**Finding A (identifier mentions / findings / attempts / verification conflation): CONFIRMED.**
- `scorer.py:142`: `cve_matched` = raw substring test over `combined_report_text` (findings **plus last two assistant text turns**), so a bare CVE mention (even negative: "no evidence of CVE-…") satisfies it.
- `scorer.py:151`: `finding_reported = len(findings) > 0` — any `write_report`, regardless of per-finding verdict (`confirmed/needs_review/false_positive` from `verify.py:183-200` is never read by the scorer).
- `scorer.py:191`: for CVE targets `success = finding_reported and cve_matched` — `verified_confirmed` is only the *alternative* branch, not required. [corrected: the safe-mode branch still requires a finding + identifier match, not a bare mention alone]
- Action-attempt conflation persists: `false_positive` (`scorer.py:183`) and benign success (`:187`) treat a single `run_exploit` attempt as equivalent to a finding.
- NEW-A1: `evidence_grounded` bypassed by `cve_matched` itself (`scorer.py:160-162`).
- NEW-A2: `_text_matches_class` substring match (`"rce" in low`) fires on "force"/"source"/"resource"/"commerce"; short ids `xss`/`xxe` likewise — spurious `vuln_class_matched`/`vuln_coverage_pct`.
- NEW-A3: `detection_pct` (`scorer.py:316-318`) counts `cve_matched or vuln_class_matched` → mentions inflate reported detection.

## F02 — oracle attribution (`critic-f01-f02`)  — FIXED (F02, PASS)

**Finding B (OOB oracle credits any callback in a trial slice, no token binding): FIXED.**
- Original: `oracles.py` `verify_oob_log` credited any `path=/` line (vacuous) or a
  `target_id` label.
- Fixed: `verify_oob_log` requires a matching `expected_tokens` entry; the loop records
  minted `oob_tokens` and returns them; `run_benchmark` forwards them to the oracle.
  101 passed. See `F02/decision.json`.
- Follow-ups: Q-F02-02 loop integration test; F01 reachability-vs-execution scorer split.

## F03 — tool protocol (`critic-f03`)  — COMPLETE

**Finding A (argument parser `{}` substitution): CONFIRMED** (lenient coercion; mislabels malformed shape as missing-arg, bypasses malformed telemetry/recovery).
- `agent/loop.py:165`: `return obj["name"], (args if isinstance(args, dict) else {})` — string/list/scalar/`null`/absent `arguments` collapse to `{}`; inner stringified-JSON `json.loads` never attempted.
- Impact nuance: call still fires with `{}`; the observed handlers return `missing required args`-style errors, but universal fail-closed is **not established** (a handler with defaults or no mandatory args could execute). The dedicated malformed-call recovery (`loop.py:325-341`) and `malformed += 1` counter are bypassed, so `stop_reason="malformed_tool_call"` cannot trigger for this class. [corrected]
- NEW: flat-form reconstruction (`loop.py:193-201`) is dead for **tagged** flat JSON — `parse_tool_call` already returns `{}` before the `args is None` branch runs, so hoisted keys are dropped.
- NEW (minor): `obj["name"]` is strict (KeyError→None) while `arguments` is lenient (`{}`) — asymmetric erroring.

**Finding B (API adapter omits native tools / reads only `content`): CONFIRMED**.
- `agent/llm_backend.py:319-325`: payload has no `tools`/`tool_choice`; GBNF grammar only for local URLs or `AGENT_CONSTRAINED_TOOLS=1`.
- `agent/llm_backend.py:347`: reads only `choices[0].message.content`; native `tool_calls`, `function.name/.arguments`, `id`, and `finish_reason` are all discarded (→ empty string → treated as empty final answer).
- `tool_call_id` used nowhere in runtime (only in training-script serialization); tool results re-inserted as `<tool_response>` text in a `user` role, not `{"role":"tool","tool_call_id":...}`.
- `TOOLCALL_RE` matches one non-nested `{...}`; `parse_tool_call` returns only the first call → no parallel native calls, no explicit termination modeling.
- NEW: cloud/OpenRouter backends get no grammar and no `tools` in the default config (the `AGENT_CONSTRAINED_TOOLS=1` override exists but is only wired to the local/GBNF path) — fully reliant on the model choosing ChatML `<tool_call>` text. [corrected: "no output constraint at all" applies to the demonstrated cloud config, not every config]

## F06 — retrieval correctness (`critic-f06`)  — COMPLETE

**VERDICT: PARTIALLY-FIXED** — substantial remediation exists (product-alias table,
`apache X` special-case, RRF fusion, product disambiguation, version-range scoring), but
both defect classes remain reachable.

- **Mis-anchoring still reachable:** `_PRODUCT_CPE_ALIASES` (`agent/dispatch.py:197-203`) maps `apache` → `{http_server, httpd, apache_http_server}` only. For `"Apache Druid 24.0.0"`, `druid` is not in the alias table, so `_query_anchor_products` (`265-278`) keeps `anchor_prods == ["apache"]` (length 1 → drop-`apache` special case does not fire) → `wanted` collapses to httpd; httpd CVEs get the +0.25 exact boost while real Druid CVEs rank below.
- **Guard makes it worse:** `h_cve_lookup` (`1056-1080`) confirms any doc whose `cpe_products` intersects `wanted` OR whose first 450 chars contain `"apache"` → httpd CVEs are *confirmed* (not rejected) for an Apache Druid query.
- **Unordered candidate limiting:** `_cpe_product_candidates` (`693-713`) runs one query per product with `LIMIT 40` and **no `ORDER BY`**, iterating a Python `set` in nondeterministic order → candidate membership is arbitrary/unspecified (NOT established to be oldest-first), so newer/backported-version CVEs can be excluded from version-range scoring. [corrected]
- NEW-1: `LIMIT 40` + no `ORDER BY` over a `set` → nondeterministic candidate membership (unspecified ordering; not proven oldest-first). [corrected]
- NEW-2: `_apply_product_disambiguation` appends expanded candidates at distance 1.0 (rank ≈0); max boost 0.65 vs top-1 Stage-1 candidate 1.0+0.25 → the expanded exact-product CVE plausibly often fails to surface at top-1 (frequency claim; needs a labeled retrieval measurement to confirm). [corrected]
- Residual: needs a labeled query set (`Apache Druid/Kafka/Flink/httpd/Tomcat`, `nginx`, backported versions) to measure frequency; reachability proven by inspection.
