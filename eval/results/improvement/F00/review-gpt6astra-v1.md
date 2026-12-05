# Independent critic review

- model resolved: `openai/gpt-6-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 7337, "completion_tokens": 7759, "total_tokens": 15096, "cost": 0.479655, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 7334, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.479655, "upstream_inference_prompt_cost": 0.091705, "upstream_inference_completions_cost": 0.38795}, "completion_tokens_details": {"reasoning_tokens": 3452, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

# Independent review — F00 v1

**Review basis:** The five supplied artifacts and their quoted code excerpts, attributed to commit `2a5e7af`. I did not inspect the repository, execute code, launch targets, or modify files.

## 1. OVERALL VERDICT

### Document readiness: **FAIL**

F00 v1 is a useful, candid progress record, but it is not ready for acceptance as the frozen governing contract.

**This verdict is not because openly preregistered work remains unfinished.** A contract can pass document review while containment, statistical design, and final evaluation remain blocked. The readiness failures here are narrower:

- The purportedly “exact” frozen cohort is not reproducibly identified.
- Some current technical conclusions exceed their quoted evidence.
- The containment review characterizes host-level checks as stronger isolation than has been established.
- Historical performance figures lack the run provenance and denominator definitions needed to interpret them reliably.

These are correctable document and specification issues; they do not require completing the final experiment before accepting a revised contract.

### Substance of the re-verification: **INCONCLUSIVE overall**

The excerpts support several important source-level defects. All seven core concerns are technically plausible, but the blanket **CONFIRMED** presentation is too strong:

- Some extensions are demonstrably overstated, notably “retroactive binding is impossible” and “structurally oldest-first.”
- Native-tool incompatibility needs qualification against the intended backend protocol.
- Training-data leakage is a structural risk, not proof that a particular frozen dataset actually overlaps.
- Reachability, prevalence, and measured impact cannot be independently established from these excerpts.

### Execution gates remain separate

| Gate | Assessment |
|---|---|
| F00a live containment acceptance | **NOT RUN / BLOCKED**; static review is not boundary-test evidence |
| Corrected M2 scoring and baseline | **NOT RUN** in the supplied evidence |
| Final L2 / sealed evaluation | **BLOCKED** pending inventory, grouping, statistical design, and acceptance |
| Paid hosted usage | **BLOCKED** by unset budget |
| Operational deployment | **BLOCKED**, explicitly and appropriately |
| Cross-family document review | Supplied by this commissioned review; this does **not** authorize a provider, fund usage, or satisfy F00a’s exact-configuration review gate |

## 2. FINDINGS

### Contract and governance findings

#### C01 — “Exact identities” are mutable or incomplete
**Severity:** high  
**References:** `contract-v1.md` §2; `manifest-v1.json`

**Concern:** `pentest-lora-v11` and `hermes4-14b-v1` are labels, not immutable artifact identities. `training/checkpoints/CURRENT` is explicitly a mutable, gitignored pointer. Quantization format and size do not uniquely identify weights. The base/tokenizer revisions, adapters, exported artifacts, and raw-reference quantization are not pinned. Hosted model aliases likewise do not establish an immutable service implementation.

**Required remedy:** Freeze artifact hashes, base/tokenizer revisions, adapter identities, export configuration, and relevant inference settings. Record hosted request model, resolved model/provider metadata where available, routing/fallback settings, and dates. Explicitly acknowledge any hosted version that cannot be pinned. Resolve `CURRENT` into the manifest rather than relying on the pointer.

#### C02 — Performance claims and future estimands need explicit denominators and run-selection rules
**Severity:** high  
**References:** `contract-v1.md` §§2–4, 6; aggregate fields in §3; `manifest-v1.json`

**Concern:** The candidate’s “75% Service ID, 5.6% Verified, 11/20 loop_stall” combines figures without naming their denominators or source run. The suite contains 20 targets, including two benign controls. **5.6% is compatible with 1/18, but that is an inference—not supplied evidence.**

The contract also does not yet define whether aggregates are over targets, trials, vulnerable targets, findings, or successful runs. Excluding stalls, oracle failures, or unavailable targets could materially change results. There is no frozen rule preventing best-run selection or selective retries; **there is no evidence that such selection has occurred**, only that the protection is unspecified.

The final-size wording also differs: “≥60-target” inventory in the contract versus “≥60 vulnerable targets … + benign set” in the manifest.

**Required remedy:**

- Attach run IDs, trace inventories, metric version, and numerators/denominators to historical figures; otherwise label them unverified historical summaries.
- Before any new run is used as comparative evidence, freeze primary/secondary endpoints, inclusion rules, failures/timeouts, retries, missing oracles, pairing, and treatment of repeated trials.
- Register all planned and attempted runs, including aborted runs.
- Resolve the final-inventory count wording.
- Justify vulnerable and benign sample sizes using the actual inferential units and desired precision/power—not target count alone.

The statistical design being **OPEN** is appropriately disclosed and is not itself a readiness failure. The current historical claims still need qualification.

For perspective, **hypothetical** zero false positives in two independent benign trials gives a one-sided exact 95% upper bound of approximately **78%**. Two benign controls cannot establish a low false-positive rate.

#### C03 — Partition independence is reported, not established
**Severity:** high  
**References:** `contract-v1.md` §§4–6; `STATUS.md`, contamination section; F10 re-verification

**Concern:** “Zero-entity-leakage split” is attributed to another document that was not supplied. Even if correct, entity separation is not necessarily transitive application/CVE/template-lineage separation. The MLX/SRFT validation split is also not automatically an independent held-out live-task evaluation.

The supplied artifacts lack dataset hashes, construction commands, source-run inventories, overlap results, and the actual lineage graph. Therefore neither the 1614/244 counts nor absence of leakage can be independently verified.

**Required remedy:** Provide immutable dataset manifests, construction provenance, normalized identifiers, transitive leakage groups, overlap audits, and a record of optimization exposure. Qualify the existing zero-leakage statement as a reported result until that evidence is attached. Define the distinct purpose of training validation, development evaluation, and sealed evaluation.

#### C04 — The containment conclusion overstates host-level protections
**Severity:** high  
**References:** `F00a/static-review.md`, controls table and decision; `contract-v1.md` §7

**Concern:** “SSRF-safe URL rebuild” and “genuinely scoped-by-default runtime” are not established by the cited checks.

A same-host URL check does not itself establish:

- Authorized ports, protocols, or operations;
- DNS resolution/rebinding resistance;
- Target-originated egress restrictions;
- Protection of host services reachable through `host.docker.internal`;
- Restricted egress merely from using a separate Docker network;
- Confinement of an active command/exploit after its initial target check.

The review itself acknowledges that external-tool destinations may be unrestricted when allowlists are unset. The OOB hostname allowlist likewise does not establish that the selected listener is the intended service.

**Required remedy:** Replace the broad conclusion with a precise inventory of implemented checks and unverified boundaries. Freeze destination/address/port/operation rules and exact runtime configurations; disable or explicitly restrict external tools; document target egress and evaluator read/write isolation. Require inert positive/negative boundary tests before live authorization. The existing prohibition on live launches should remain.

#### C05 — Status and provenance need reconciliation, not retrospective rewriting
**Severity:** low  
**References:** `STATUS.md`; `manifest-v1.json`; `contract-v1.md` §9; `F00a/static-review.md`

**Concern:** The frozen route status can remain a historical snapshot, but the live statement that no cross-family review exists will become stale when this report is received. Similarly, F00a has a static review in progress even though live testing remains not run. The reported pytest rerun lacks an attached command/log/environment artifact.

**Required remedy:** Preserve frozen history; update the live dashboard with this review’s provenance and exact scope. Distinguish static review from live tests. Attach the L0 execution log and environment if the reproduced baseline is to serve as auditable gate evidence. Do not interpret receipt of this review as provider or budget authorization.

### Assessment of all seven re-verified findings

#### R01 — F01 scorer: core conflation is supported; some summaries need narrowing
**Severity:** high  
**References:** `scorer.py:142,151,160–162,183–191,316–318`; `contract-v1.md` §3

**Concern:** The quoted expressions support these defects:

- Negative or unsupported CVE mentions can set `cve_matched`.
- A nonempty findings list does not establish a confirmed finding.
- `finding_reported and cve_matched` can yield success without verification.
- Letting `cve_matched` satisfy grounding is circular.
- Unbounded `"rce"` matching can match ordinary words such as “source.”
- Detection aggregates inherit these loose predicates.

However:

- The described safe-mode branch still requires **a finding plus an identifier match**, not literally an identifier mention alone.
- Empty `attested_idx` does not, by itself, prove every other verification route is unavailable.
- Counting a benign-target exploit attempt as a false positive is a **metric-policy conflation**, not necessarily a faulty measurement of operational behavior. Attempts and asserted false findings should be separate outcomes.
- The quoted grounding shortcut establishes the **CVE** bypass; a direct class-string grounding bypass needs its own code evidence.

**Required remedy:** Define an executable truth table separating mention, assertion, attempt, supported report, and independent verification. Add negative-language, informational-report, false-positive-verdict, ordinary-word, and benign-attempt fixtures. Freeze M2 over its scoring and verification dependencies, not merely the scorer label.

#### R02 — F02 oracle: attribution defect is supported; “retroactively impossible” is overstated
**Severity:** high  
**References:** `oracles.py:210–217`; `run_benchmark.py:286–297/518/539`; F02 NEW-B1/B2

**Concern:** Accepting ordinary callback lines within a time slice, without expected-token binding, supports a serious attribution defect. Temporal co-occurrence is not proof of the expected exploit.

Two statements overreach:

1. “Any outbound request” is too broad: the request must reach the observed sink and satisfy the log predicate.
2. Logging `path` can preserve a token or request identifier **embedded in that path**. Absence of a separate token column does not make retrospective binding categorically impossible. Actual recoverability depends on whether a token was generated, logged, and associated with an action.

A callback may establish a target-side request effect without proving the expected CVE or vulnerability class.

**Required remedy:** Bind expected effects to a trial, action, target, and fresh unpredictable token; ensure old or unrelated callbacks cannot qualify. Define when a callback is sufficient evidence for each oracle. Audit archived paths and token/action records before making claims about recoverability.

#### R03 — F03 parser: coercion is supported; universal fail-closed behavior is unproven
**Severity:** medium  
**References:** `agent/loop.py:165,193–201,325–341`

**Concern:** Substitution of `{}` for non-dictionary arguments is directly supported. It can suppress malformed-call telemetry and discard flat-form keys. But “fails closed in handlers” requires checking every reachable handler. A tool with defaults or no mandatory arguments could execute.

Stringified JSON arguments also require a declared protocol: they may be malformed in one envelope and expected in another.

**Required remedy:** Validate tool envelopes before dispatch; distinguish missing arguments, invalid shapes, and valid empty arguments. Establish behavior for stringified JSON explicitly. Check every handler for empty-argument side effects and test the tagged-flat reconstruction path.

#### R04 — F03 adapter: native-tool incompatibility is plausible, but its scope is conditional
**Severity:** medium  
**References:** `agent/llm_backend.py:319–325,347`; runtime serialization and parser claims

**Concern:** Omitting `tools` and reading only `content` establishes a text-oriented adapter. It becomes a defect if native function calling is part of the supported contract or a backend returns native calls. It does **not** show that every hosted run loses tool calls: a deliberately prompted textual protocol can work without native tools.

“No output constraint at all” also needs qualification because the preceding evidence identifies an `AGENT_CONSTRAINED_TOOLS=1` override. The regex and multi-call claims cannot be fully checked without the actual parser.

**Required remedy:** Publish the supported protocol/backend matrix. Either implement native calls, result IDs, and termination handling, or explicitly reject unsupported native responses. Scope the cloud-constraint claim to the demonstrated configuration and test nested/parallel/textual responses.

#### R05 — F06 retrieval: arbitrary truncation is supported; oldest-first and impact claims are not
**Severity:** medium  
**References:** `agent/dispatch.py:197–203,265–278,693–713,1056–1080`; F06 NEW-1/NEW-2

**Concern:** The described Apache alias path plausibly misanchors Druid queries, and generic `"apache"` acceptance is insufficient product disambiguation.

However:

- SQL `LIMIT 40` without `ORDER BY` yields **unspecified ordering**, not structurally oldest-first ordering.
- Python set iteration can vary product-query order; it does not prove a database query returns the oldest CVEs.
- Exclusion from this candidate path does not prove exclusion from all fused retrieval paths.
- “Rarely reach top-1” is a frequency claim requiring observations or a complete ranking derivation.

**Required remedy:** Correct the ordering claim. Test deterministic, relevance-appropriate candidate selection with a fixture exceeding 40 records. Trace Druid/httpd candidates through all retrieval and ranking stages. Separate reachable misranking from measured prevalence. Adding a date sort alone is not necessarily an adequate retrieval fix.

#### R06 — F10 masking: core fallback is supported; current-data impact and flag scope remain open
**Severity:** high  
**References:** `training/scripts/train_lora.py:91–93`; `_assistant_spans`; F10 reachability note

**Concern:** Replacing all-ignored labels with `input_ids` changes a zero-supervision example into full-sequence supervision. The stated truncation, intentional masking, and malformed-record routes are plausible. The PEFT-versus-MLX distinction is important and correctly retained.

The concluding “both require `--include-benchmark-wins`” note is ambiguous and must not be applied to this masking defect: it can arise without benchmark wins. Embedded-marker misalignment is plausible, but its occurrence in current data is unverified.

**Required remedy:** Skip/quarantine all-masked examples or use an explicitly safe zero-loss path; never silently unmask the prompt. Test all three routes and embedded markers. Clarify that the benchmark-wins flag gates the wins-import defect, not general masking behavior.

#### R07 — F10 wins import: bypass is supported; the proposed one-line fix is insufficient
**Severity:** high  
**References:** `training/scripts/trajectories_to_mlx.py:223–236`; F10 NEW-B1/B2/B3

**Concern:** Appending wins after splitting is a credible bypass of partition controls. But:

- Training-only placement is not itself leakage if every imported example belongs to an authorized training group.
- Splitting on `meta.target_id` alone does not implement transitive leakage groups or guarantee agreement with existing split keys.
- A categorical `(#runs) × 5` inflation claim needs actual export/dedup/blending behavior and provenance.
- Not adding failing targets to validation is **not inherently a correctness defect**. Doing so after freezing validation could introduce selection bias and change its intended distribution.

**Required remedy:** Assign all sources through one immutable, normalized leakage-group manifest before blending. Reject protected-group imports, deduplicate using trajectory/run provenance, and report effective weights. Keep validation composition fixed; evaluate selection effects separately. Attach actual dataset overlap and construction evidence before claiming realized contamination.

## 3. What I independently verified—and what I did not

### Independently checked from the supplied material

- The development inventory arithmetic is consistent: `7 + 2 + 11 = 20`, with two benign controls.
- The contract openly records major unresolved gates rather than claiming execution readiness.
- The quoted scorer, parser, masking, and post-split append expressions support the narrow defects described above.
- The no-token OOB predicate is insufficient for action attribution.
- “No `ORDER BY` ⇒ oldest-first” and “no token column ⇒ impossible retrospective binding” do not follow.
- The contract and manifest differ in final-inventory count wording.
- Reported candidate percentages cannot be assigned reliable denominators from the supplied artifacts.

### Unverified

I could not verify:

- That the quoted code exactly matches the repository at `2a5e7af`;
- Complete call graphs, handlers, parser expressions, or oracle precedence;
- Model, dataset, suite, or runtime configuration hashes;
- Whether benchmark-wins import was enabled for any named checkpoint;
- Actual contamination, retrieval error rates, oracle false credits, or training impact;
- The `98 passed in 5.84s` execution;
- Historical run completeness or whether any run selection occurred;
- Network containment, target egress, or evaluator evidence isolation.

Exact missing evidence includes the relevant complete source files, immutable artifact manifests, run/trace index, dataset build provenance, L0 logs, statistical design, and hashed containment configuration with boundary-test results. The referenced plan and `docs/CURRENT-STATE.md` were not supplied.

## 4. Specialist Q-IDs and smallest discriminating tests

| Q-ID / specialist | Smallest discriminating test |
|---|---|
| **Q-F00-01 — Metrics/statistics** | Hand-score a tiny fixture containing a negative CVE mention, an unverified report, a verified report, a benign exploit attempt, and a stalled trial. Reconcile every numerator/denominator and show that adding a repeated trial does not silently increase the number of independent targets/clusters. |
| **Q-F00-02 — Oracle attribution** | Feed synthetic log slices containing an unrelated callback, wrong token, stale token, and correct token/action. Only the eligible bound event should qualify. Separately determine whether archived paths contain recoverable tokens. |
| **Q-F00-03 — Tool protocol** | Mock dispatch for absent, null, list, scalar, stringified-object, and dictionary arguments; test tagged-flat calls and a native response with `content=null`. Record dispatch, side effects, recovery counters, and termination. |
| **Q-F00-04 — Retrieval** | Use a small database with more than 40 candidates, including httpd distractors and one exact Druid/version match. Change insertion order and hash seed; inspect candidate membership and final ranking. |
| **Q-F00-05 — Training data** | Test one all-masked example, one truncated-before-assistant example, and one embedded-marker example. Separately import a teacher win whose normalized lineage belongs to validation; verify rejection or consistent group assignment before blending. |
| **Q-F00-06 — Containment** | Under an approved inert test manifest, attempt one allowed request and denied host/port/redirect/DNS/evaluator-file accesses. Include target-side egress and the unset-external-allowlist configuration. Record exact configuration hashes. |
| **Q-F00-07 — Experimental design** | Given the proposed endpoint, meaningful effect, baseline assumptions, clustering, and benign-error limit, calculate fixed-sample precision/power with sensitivity bounds. The proposed inventory must satisfy those requirements; “≥60” alone is not a discriminating justification. |

## 5. Highest-priority next actions

1. **Correct unsupported claims** in F02, F06, F10, and the containment conclusion; narrow F01/F03 wording.
2. **Pin the cohort and evidence inventory**, including model/data hashes and historical run provenance.
3. **Keep live activity blocked** until exact containment rules, evaluator isolation, and boundary tests pass.
4. **Prioritize scorer and oracle truth-table tests**, then freeze M2 and rescore all eligible archived traces under a declared inclusion policy.
5. **Freeze lineage groups and statistical rules before evidence-bearing comparisons**; justify vulnerable and benign sample sizes separately.
6. **Record this review in live governance status**, without implying budget authorization, operational approval, or completion of any execution gate.
