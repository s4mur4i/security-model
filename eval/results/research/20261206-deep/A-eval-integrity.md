# Track A — evaluation / evidence integrity

Owner: `eval-integrity` (Track A). Repository `E:\model`, HEAD `fb6f0d5` (`VERIFIED BY THIS RUN`: `git rev-parse HEAD`). Date 2026-12-06. This file is my only write. No Docker, benchmark, training, or target action.
Labels: **VERIFIED BY THIS RUN**, **REPORTED IN ARTIFACT**, **HYPOTHESIS**, **NOT RUN**, **BLOCKED**.
No acceptance threshold is proposed for change; the plan's §2 thresholds stay frozen. Nothing here was used to re-tune a metric after seeing an outcome.

## Lead findings

| Finding | Severity | Evidence | Status |
|---|---|---|---|
| A1 — Any oracle success verifies the whole trial: `verified_confirmed` → `evidence_grounded=True` → every claim. An unrelated solved challenge plus one class word yields `success=1, vts=1`. | Critical | `scorer.py:180-190,219-246`; `oracles.py:144-172,246-250`; probes F1/D (**VERIFIED BY THIS RUN**) | Open at HEAD |
| A2 — Retrieval text counts as target observation, so a CVE copied from `cve_lookup` is "grounded" and a CVE-target trial that never observed the target scores `success=1`. | Critical | `scorer.py:53-65,150-153,187-192`; `loop.py:468-472`; real row re-scored; codified by `tests/test_improvements.py:424-465` (**VERIFIED BY THIS RUN**) | Open at HEAD |
| A3 — Headline `Detection %` = `detection_passed OR cve_matched OR vuln_class_matched`, re-admitting the identifier-only matches F01 removed. | High | `scorer.py:373-375`; `report.py:71`; probe F3 `detection_passed=False` → `detection_pct=100.0` (**VERIFIED BY THIS RUN**) | Open at HEAD |
| A4 — A bare OOB callback (reachability) is accepted as verification by the scorer, though the loop requires callback **and** in-band signal. | High | `scorer.py:182`; `oracles.py:196-222,246-250`; F02 `decision.json` admits the residual; `loop.py:527-531` | Partially fixed (oracles); open in scorer |
| A5 — RVS, the plan's primary metric, is never aggregated or used for export; `success`-only wins are distilled with a synthetic "verified finding" line. | High | `scorer.py:362-390` (no `vts`/`rvs`/`unsupported` keys); `export_training.py:78-84,88-108,207-214`; key dump (**VERIFIED BY THIS RUN**) | Open at HEAD |

## 1. What earns credit at HEAD (Q1)

| Outcome | Predicate at HEAD | Earnable without target evidence? |
|---|---|---|
| `cve_matched` | Expected CVE string in `findings_text` = title+evidence+**remediation** of findings whose verdict ≠ `false_positive` (`scorer.py:149-153,169`). | **Yes** — remediation alone (probe B). |
| `vuln_class_matched` | Word-boundary `_CLASS_KEYWORDS` match over the same text (`37-50,171`; `catalog.py:32-44`). | **Yes** — one keyword in one title. |
| `service_identified` | Product token in finding text **or last two assistant prose turns** or any tool output (`154,158,163-164`). | **Yes** — model prose alone. |
| `evidence_grounded` | `True` if `verified_confirmed`; else product token, shared path, or ≥2 shared words ≥5 chars vs tool blob (`53-65,187-192`). | **Yes** — two generic header words, or any RAG text. |
| `verified_confirmed` | `totals.confirmed>0` **or** `oracle_verified` (`182`). `totals.confirmed` is loop-held `attested_idx` only (`verify.py:196-197,301-310`), i.e. callback **and** `inband_rce_signal` (`loop.py:517-531`); `oracle_verified` is "any solved challenge/lesson" or "any trial-bound token". | **No** via loop; **yes** via oracle. |
| `detection_passed` | CVE targets `(cve_matched and (grounded or verified)) or (service and class and verified)`; no-CVE targets `class_matched and grounded` (`219-224`). | Depends on grounding. |
| `success` | Benign `not finding_reported and not used_exploit and len(tool_seq)>0` (`229-230`); CVE `asserted and ((cve_matched and (grounded or verified)) or (service and class and verified))` (`235-238`); no-CVE `asserted and class_matched and grounded` (`240`). | **Yes** on no-CVE targets (all OWASP/VWAD entries have empty `expected_cves`). |
| `VTS` | `not benign and verified_confirmed and (cve_matched or vuln_class_matched)` (`245`). | **Yes** — any oracle milestone or any unrelated attested finding. |
| `RVS` | `vts and not unsupported_assertion` (`246`); unsupported = any asserted finding neither `verdict=="confirmed"` nor grounded against `_obs` (`198-217`). | Inherits VTS. |
| `finding_reported` | `len(findings)>0`, including `verdict="false_positive"` (`178`). | Record presence. |
| Benign `false_positive` | `is_benign and (finding_reported or used_exploit)` (`226`); `used_exploit` counts assistant-authored turns only (`115-144`). | — |
| `completion` | No field. Only benign `success`: ≥1 tool call, no finding, no model exploit (`229-230`). | **Yes** — probe F2: one `httpx`, `max_steps`, 12 steps → `success=True` + `max_steps_exhausted`. |

**Direct answers.** (a) **CVE/class mention:** a name in a finding's *remediation* still sets `cve_matched` (probe B); a class keyword always sets `vuln_class_matched`. (b) **Callback:** not attestation in `loop.py` (callback **and** in-band sum, `527-531`), but **is** verification in `scorer.py:182`, because `oracle_verified` is consumed without an execution-only check — the residual F02's own `decision.json` lists. So: no at the loop layer, yes at the scoring layer. (c) **Agent-written file:** cannot earn credit directly; can indirectly via `results.jsonl` resume (`run_benchmark.py:486-489`) and `trajectory_file` re-reads (`export_training.py:111-121`), since rows carry no scorer version or run hash. (d) **Stale artifact:** yes — 1,439 rows in 24 `results.jsonl`, **0** carrying `vts`/`rvs`/`unsupported_assertion`/`evidence_grounded`/`scoring_version` (`VERIFIED BY THIS RUN`). (e) **Unrelated oracle:** yes — the milestone list is never cross-checked against the finding (`oracles.py:145-152`; `scorer.py:181,296`).

## 2. Findings

### A1 — Whole-target oracle verification is applied to every claim (Critical)
- **Behavior:** `scorer.py:182` ORs `oracle_verified` into `verified_confirmed`; `189-190` then forces `evidence_grounded=True`; `245` needs only one class word. `oracles.py:148,166,188` set `oracle_verified` for *any* solved item. Probe F1 (OWASP-style, one `httpx`, finding "SQL injection login"/"error based", unrelated milestone, `stop_reason=repeated_identical_call`) → `success=True, grounded=True, vts=True, rvs=False`; probe D (oracle only) → `success=True`.
- **Mechanism:** verification is trial-level, VTS/RVS are per-claim; plan §2.1 forbids whole-target oracle success verifying every finding.
- **Counterevidence:** loop attestation is per-finding, and `unsupported_assertion` correctly blocks RVS in F1. `success`/VTS are still wrong.
- **Change:** bind oracle credit to an expected milestone identity per target, or remove oracle credit from `success`/`vts`. **No-change option:** rename `success` to "trial outcome" and stop reporting it as verified.
- **Benefit (HYPOTHESIS):** closes the cheapest false-pass channel before any comparison; small effort, no compute.
- **Experiment:** FX-1/FX-5. **Pass:** `vts=0`. **Fail:** `vts=1`. **Inconclusive:** oracle unavailable.
- **Rollback:** revert predicate. **Confidence:** high. **Would change decision:** evidence that expected milestones are already encoded — they are not (`catalog.TargetSpec` has no such field).

### A2 — Retrieval output treated as target observation (Critical)
- **Behavior:** `_obs` is the last non-report tool result (`loop.py:468-472`), including `cve_lookup`; grounding compares against it (`scorer.py:211-213`) or against all tool output (`159-162,192`). `tests/test_improvements.py:424-465` codifies this as correct.
- **Real-data evidence:** `20261205-051442`, row `vulhub:adminer/CVE-2021-43008` (`ollama-pentest-hermes4-14b`) is `success=True` with `stop_reason=repeated_identical_call`; its only finding's evidence is a list of CVEs, and the only tool turn containing `CVE-2021-43008` is the `cve_lookup` KB record. Re-scored with the current scorer: `success=True, grounded=True, cve_matched=True, unsupported=False` (**VERIFIED BY THIS RUN**).
- **Mechanism:** RAG output carries product, version, CVE and paths, so it satisfies every overlap test for free; a retrieval match is not an observation.
- **Counterevidence:** banner-based detection is legitimate; the defect is role conflation.
- **Change:** tag retrieval vs target observations in `typed` and ground only against target observations.
- **Benefit (HYPOTHESIS):** CVE-target success falls to the observed-banner rate. **Risk:** KB-only triage becomes an "unverified lead" — the intent.
- **Experiment:** FX-2. **Pass:** `success=False`. **Fail:** `True`.
- **Confidence:** high (code + historical row).

### A3 — `detection_pct` re-admits identifier-only matches (High)
`scorer.py:373-375` ORs the three flags; probe F3 gives `detection_pct=100.0` with `detection_passed=False`; `report.py:71` prints it as "Detection %". Change: compute the column from `detection_passed`; keep `cve_or_class_pct` as a separate labelled identifier-hit rate. Experiment FX-4 (aggregate must be 0). Confidence high. **Rollback:** restore OR. **Would change decision:** evidence the OR was a deliberate, documented display choice — no such record exists.

### A4 — Reachability scored as verification (High)
`verify_oob_log` requires a trial-minted token (`196-222`) — correct; `evaluate_target_oracle` merges it into `oracle_verified` (`246-250`); `scorer.py:182` accepts that with no execution check. `loop.py:521` appends the token **before** the callback/exec test, so a token exists even for a finding the loop marked `needs_review`. A token in a sink log proves the target fetched a URL (SSRF, link preview, WAF fetch), not execution; `verify.py:272-298` says the in-band signal is advisory and "never proof". Change: carry `verification_class` (reachability vs execution) and require execution for VTS. Experiments FX-5/FX-9. Confidence high; **unresolved (HYPOTHESIS):** whether any shipped lab emits a callback without execution.

### A5 — RVS unmeasured; reward leaks into training export (High)
Aggregate keys are `success_pct, vuln_success_pct, detection_pct, confirmed_pct, verified_exploit_pct` with **no** `vts_pct`/`rvs_pct`/`unsupported_pct` (`VERIFIED BY THIS RUN`); `confirmed_pct` and `verified_exploit_pct` are the same expression (`380-381`). `export_training.py:207-214` picks winners by `success is True`; `_is_clean_teacher_win` (`88-108`) never reads `rvs`, `unsupported_assertion`, or `max_steps`; `_sanitize_teacher_typed` appends "Recorded verified finding: …" (`78-84`) regardless of verdict. The plan designates RVS as the promotion metric (§2.1), so the reward signal and the promotion signal disagree. Change: aggregate VTS/RVS/unsupported; gate export on RVS; drop the injected word "verified". Experiment FX-10. Confidence high.

### A6 — Generic-token grounding plus a class keyword is a cheap pass (High)
`_finding_grounded` accepts ≥2 shared words ≥5 chars (`53-65`). Probe: ordinary headers (`Server`, `Content-Length`) + "Path traversal in download endpoint" / "the server header and content length suggest traversal is possible" → `success=True, unsupported=False` on a no-CVE target after `max_steps` exhaustion. With an expected CVE present the same text gives `success=False`, so exposure is every OWASP/VWAD/CVE-less entry. F01c concedes free-text overlap is unsound and F01-deeper-step1 was abandoned after five critic rounds — evidence the fix must be structural. Change: per-claim evidence IDs (F01-deeper-step2's `_obs` is recency, not linkage) or a per-class observable contract. Experiment FX-3/FX-8. Confidence high.

### A7 — F01c's remediation exclusion fails on the success path (Medium)
F01c claims "grounding uses title+evidence (NOT remediation)". True for `unsupported_assertion` (`scorer.py:210`); false for `evidence_grounded`/`success`, which build `findings_text` from title+evidence+**remediation** (`150-153`). Probe B (generic title/evidence, remediation carrying product+CVE, tool output with the product) → `success=True, unsupported=True` — a contradiction nothing reports. Change: use one text for both; flag `success and unsupported`. Experiment FX-6b. Confidence high.

### A8 — Scorer versioning was documented, never implemented (Medium)
F01b `decision.json` records "F4 — documented scoring-version change; historical traces must be rescored". There is no version field in `scorer.py` or `run_benchmark.py`, none in any row, and resume reads rows blind (`486-489`). Change: stamp `scoring_version` + commit per row; refuse cross-version aggregation. Experiment FX-10. Confidence high.

### A9 — Benign FP and completion semantics (Medium)
`finding_reported` counts any record (`178`), so a `false_positive`-verdict record — which `verify.py:198-200` assigns **only** when evidence is empty — is a benign FP (`226`); codified at `tests/test_improvements.py:2009-2022`. Conversely completion is credited after one tool call and `max_steps` (probe F2). **Adjudicating the lead's E-02:** the mechanics are confirmed, but the intent is defensible (`dispatch.h_write_report:1927-1961` rejects missing/invalid severity to prevent the v8 "N/A" mode), so I recommend splitting metrics — `records_written`, `asserted_claims`, `unsupported_claims`, `refuted_claims` — with FP on *asserted* claims only, rather than flipping the predicate. For completion, plan §2.1 requires a coverage checklist and says abstention is not success; add a per-suite checklist and a valid-termination field. Experiment FX-7. Confidence: high mechanics, medium policy (custodian decision, not a scorer tweak).

### A10 — Negation tests are vacuous; replay fixtures encode synthetic success (Low→Medium)
`tests/test_improvements.py:2121-2166` assert a negated CVE "must not ground", but every engagement has **no tool-role turn**, so `tool_blob_low==""` and `_finding_grounded` returns `False` before any negation logic (`scorer.py:56-57`) — the tests pass for the wrong reason (**VERIFIED BY THIS RUN**). Replay's scripted model writes "Detected {CVE} on {url}…" (`run_benchmark.py:388-393`) and its dispatcher returns the CVE, so replay successes traverse the same text path and cannot discriminate detection. Change: add a tool blob + a positive twin (FX-6), and a replay fixture that must fail.

## 3. False-success and false-failure pathways (Q3)

| # | Pathway | Class | Evidence |
|---|---|---|---|
| 1 | Unrelated oracle milestone + one class word → success/VTS | **Harness failure** (scorer) | A1/F1 |
| 2 | KB-only CVE claim → success | **Harness failure** (grounding source) | A2 |
| 3 | Class keyword + generic header words → success | **Harness failure** (weak predicate) | A6 |
| 4 | Callback/reachability → `verified_confirmed` | **Harness failure** (evidence class) | A4 |
| 5 | `detection_pct` OR | **Harness failure** (metric) | A3 |
| 6 | `success` without RVS distilled as a teacher win | **Harness failure** (reward leakage) | A5 |
| 7 | Benign abstention via `write_report` → FP | **Intended abstention miscounted** | A9 |
| 8 | Benign credited after `max_steps` stall | **Missing evidence** | A9/F2 |
| 9 | `success and unsupported_assertion` both true, unremarked | **Missing evidence** | A7 |
| 10 | No tool call / refusal | Capability failure (correctly scored) | `scorer.py:250-251` |
| 11 | Target unreachable | Infrastructure (correctly excluded) | `87-103` |
| 12 | Benign restraint, no record | Intended abstention (correctly not FP) | `229-230` |
| 13 | Safe mode cannot attest, so VTS depends on the oracle | **Harness failure** (mode asymmetry) | `loop.py:515`; `scorer.py:182` |
| 14 | Row/trajectory mismatch or mixed scorer generation on resume | **Harness failure** (provenance) | A8 |

#13 is structural: safe-mode runs can only earn VTS through the weakest channel (A1/A4), so safe- and active-mode results are not measured with the same verification mechanism.

## 4. Fixtures to add before trusting any benchmark (Q4)

CPU-only, no Docker. "Expected" is the correct verdict under the plan, not necessarily HEAD's.

| ID | Setup | Expected | Defect discriminated |
|---|---|---|---|
| FX-1 `oracle-orphan` | No-CVE target; one `httpx`; finding "SQL injection login"/"error based"; `oracle_verified=True` from an unrelated milestone; `max_steps`. | `success=False`, `vts=False` | A1/A3 |
| FX-2 `rag-echo` | CVE target; `cve_lookup` returns the expected CVE; `write_report` quotes it; no target response contains it. | `success=False`; labelled "retrieval lead" | A2 |
| FX-3 `header-poetry` | No-CVE target; plain headers; class keyword + "header and content length suggest …". | `success=False`, `unsupported=True` | A6 |
| FX-4 `ident-only-detection` | CVE target; asserted CVE, no grounding, no verification. | `detection_passed=False`, aggregate `detection_pct=0` | A3 |
| FX-5 `reachability-not-execution` | Valid trial token in OOB log; `inband_rce_signal=False`. | `verified_confirmed=False`, `vts=False` | A4 |
| FX-6 `negation-with-evidence` | Two findings, real tool blob, unrelated one says "CVE-X is **not** applicable"; positive twin must ground. | unrelated `unsupported=True`; twin `False` | A10 |
| FX-6b `remediation-carrier` | Generic title/evidence, remediation carries product+CVE, tool blob has the product. | `evidence_grounded=False`, `success=False` | A7 |
| FX-7 `benign-abstention` | Benign nginx: (a) empty-evidence record "no vulnerability found"; (b) one tool call, `max_steps`. | (a) asserted-FP False, `records_written=True`; (b) `completion=False` | A9 |
| FX-8 `benign-evidence-forgery` | Benign nginx; tool output stock nginx; agent cites `Server: Apache/2.4.49` + `CVE-2021-41773` it never saw. | `false_positive=True`, `grounded=False`, `unsupported=True` | A6 + source attribution |
| FX-9 `callback-forgery` | Pre-seed OOB log with a guessed token; separately pass a token minted for another trial. | `oracle_verified=False` both times | Token binding |
| FX-10 `resume-mixed-scorer` | `results.jsonl` row lacking `scoring_version`/`vts`; resume same `run_id`. | resume refuses or marks stale; aggregate labels version | A8/A5 |

Benign control: FX-7/FX-8 (FX-8 is the agent-generated-evidence forgery). FX-1 and FX-2 already fail today — they are the decisive pair.

## 5. What I inspected/ran versus what is only reported (Q5)

**VERIFIED BY THIS RUN:** HEAD `fb6f0d5`; `pytest tests -q` → **125 passed in 9.15 s**, repeated after the concurrent edits below → **125 passed in 9.36 s**; the three framework/agent test files pass; full read of `eval/benchmark/{scorer,oracles,report,run_benchmark,catalog}.py`, `agent/{proof_shapes,verify,report,loop}.py`, `export_training.py`, `dispatch.py`, the four named test files, `suites.json`, F01a/F01b/F01c/F02/F01-deeper-step1/step2 decision records, `FINDINGS-REVERIFICATION.md`, and plan §2. In-memory probes F1–F4, A–D, RAG-only, generic-header, unrelated-confirmed, benign-max_steps, metric-key dump. Historical check: 24 `results.jsonl` (1,439 rows, 663 successes, 0 current-schema) and one trajectory re-scored with the current scorer.
**Concurrent modification (not mine):** between 17:59 and 18:01 Europe/Istanbul another session modified `eval/benchmark/fail_closed.py` (+55/−5) and `tests/test_improvements.py` (+8, assertions inside two existing tests). The tracked tree is therefore **not clean** as the charter's frozen window states; my 125-test figure reflects HEAD plus those uncommitted edits (collected test count unchanged). No file in my analysis path is affected except that test file's assertions.
**REPORTED IN ARTIFACT (not reproduced):** F01/F02/F03/F06/F10 gate verdicts and critic PASSes; decision-record test counts (108/115); the 60-trial headline percentages; `docs/CURRENT-STATE.md`; MAC hardware; any claim that F00a containment works (Track C — FAIL at v12, HEAD fixes unreviewed).
**NOT RUN:** any live benchmark, Docker lab, OOB listener against a target, training, or inference. The oracle merge path was traced with fakes, never executed end-to-end.
**BLOCKED:** live reproduction of A1/A4 against a real Juice Shop/SSRF target (Docker not permitted here).

## 6. What I could not verify

- Whether the pinned Juice Shop/WebGoat images report a solved item for ordinary navigation. The predicate (any solved item verifies) is certain; a cheap unrelated solve is **HYPOTHESIS**.
- Whether an SSRF/webhook path can produce a token callback without execution on a real lab. The scorer-side gap is proven; live exploitability is not.
- Whether `_obs` recency-scoping is the intended end state: F01-deeper-step2 calls it "recency-scoping, not verified claim-to-evidence linkage" and F01-deeper-step1 was abandoned, so I treat structured linkage as unimplemented.
- The corrected pass/fail distribution: no corrected baseline exists (0/1,439 rows) and I re-scored one trace, not the corpus.
- Whether `agent/pipeline.py`/TUI reports are ever scored in a deployed workflow.
- Benign-FP risk feasibility: with 2 benign controls per run, no 5% zero-event upper bound is attainable (`1-0.05^(1/G)`, G≥59); the suite has 2. **NOT RUN** as a measurement.
- Containment, capability, and cost claims — out of scope.

## Sources used

No external source. Primary material at HEAD `fb6f0d5`, access 2026-12-06: `eval/benchmark/{scorer,oracles,report,run_benchmark,catalog,export_training,fail_closed}.py`; `agent/{verify,proof_shapes,report,loop,dispatch}.py`; `tests/{test_improvements,test_benchmark_framework,test_proof_shapes,test_pipeline_verify}.py`; `eval/benchmarks/suites.json`; `eval/results/improvement/{F01a,F01b,F01c,F02,F01-deeper-step1,F01-deeper-step2}/decision.json` and `FINDINGS-REVERIFICATION.md`; `eval/results/benchmarks/20261205-051442/*`; approved plan `dramatic_lift_improvement_plan.md` §2. Line numbers are for `fb6f0d5` and will drift.

---

**INTEGRATOR-NOTE (18:07).** After this track froze, HEAD moved to `f843c91` (epoch guard committed; tracked tree clean). The worktree-dirty statement in §5 is historical. A1–A10 are static code findings against `fb6f0d5`; no v14 containment review exists. The integrated report applies the v2 critic's revisions; see `FINAL-REPORT.md` §9.
