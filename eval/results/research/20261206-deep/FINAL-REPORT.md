# Deep-research report — authorized pentest agent, 2026-12-06

Owner: lead/integrator. Commission: evidence-backed implementation, testing, and measurement plan.
Repository: `E:\model`, observed from `fb6f0d5` to `cb62ecc` (latest F00a commit 18:13).
This is a **plan**, not a deployment, training run, or claim of measured improvement.

## 1. Executive recommendation

### The honest starting point

The project does not currently have a trustworthy baseline. The only 60-trial live comparison
(`eval/results/benchmarks/20261205-051442`) is 3 models × 20 targets, one observation per cell. It
predates the current scorer version; its rows have `vts`, `rvs`, and `unsupported_assertion` as
`None`; it has no seeds, repeats, confidence intervals, or corrected labels. Track I's re-analysis
of the stored rows is blunt: **all three models are 1/18 on vulnerable targets.** v11's 15.0% is
1 vulnerable + 2 benign; Hermes's 10.0% is 1 vulnerable + 1 benign. The 5pp "gap" is Hermes failing
one benign control. Exact McNemar v11 vs Hermes is **p=1.00** (b=2, c=1), and on the 18 vulnerable
targets it is p=1.00 (b=1, c=1); paired cluster bootstrap is +0.1pp (95% CI −16.7, +16.7). This is
not a model ranking, and no prior "gain" claim survives it.

Worse, three independent problems sit between those numbers and any real conclusion:

1. **The scorer still grants credit it should not.** `detection_pct` re-admits identifier-only
   matches (`eval/benchmark/scorer.py:373-375`); any solved Juice Shop/WebGoat challenge verifies a
   trial (`oracles.py:137-172`, `scorer.py:182`); retrieval output is treated as target observation
   (`scorer.py:53-65,187-192`); a benign trial that explicitly records "no vulnerability" can be
   counted as a false positive (`scorer.py:178,226`); benign "success" is granted after one tool
   call even if the trial stalls (`scorer.py:229-230`). The only Hermes row with
   `verified_confirmed=True` is a Juice Shop oracle hit with `detection_passed=False` — not a
   verified expected vulnerability.
2. **The development suite is contaminated and non-representative.** Independent checks find
   8/20 targets by expected-CVE string and 12/20 by product token; Track F's source/entity mapping
   reports 14/20 (54 rows, 0 valid), but that rule is not independently replicated and must be
   published before use. The product-level rule (12/20) covers all 11 Vulhub targets; the CVE-level
   rule covers 8. The clean remainder is at most 8 targets under the product-level rule and 12 under
   the CVE-level rule. The corpus is generated from the same 334 Vulhub labs +
   OWASP/VWAD containers the benchmark scores. The 11 Vulhub targets are the lexicographic **first
   11 of 319**, and the 9 docker_image targets are all 9 in the catalog: the suite is the catalog's
   alphabetical head, not a sample. This is a **training-distribution benchmark**, not a
   generalization benchmark. In addition, 13 teacher wins from dev targets are blended into
   `mlx_rft` (×5 = 65 rows), and the shipped artifacts predate the F10b split fix (366/1,793 rows on
   the wrong side).
3. **F00a containment is not passed.** The latest independent review (v14) returns **FAIL** on
   `0e80e32`: the timeout path could clear the fence without revoking the epoch. The newer
   `cb62ecc` commit adds timeout-path epoch revocation, atomic fence writes, a durable epoch check,
   and a bare `COMMIT` check, but it is unreviewed. Live runs must remain gated.

### Top interventions, in order

1. **Freeze evidence, then repair the measurement.** Preserve the moving checkout and artifacts;
   add the X0 fixtures; fix the scorer/oracle predicates (expected-outcome binding, asserted-only
   benign FP, completion semantics, VTS/RVS aggregation). Do this before any model comparison.
2. **Close F00a v14, then re-review.** The latest `cb62ecc` guard is the right direction for late
   worker materialization and timeout recovery, but it must be tested at the crash boundaries and
   paired with
   an empty-fence fix and an unconditional per-lab gate. Do not run live until a fresh critic PASSes
   the exact hashes.
3. **Build a clean leakage-group cohort.** Do not reuse the 20-target suite as the corrected
   baseline. Create a new development cohort from clean leakage groups (target 20 for smoke, 60+ for
   final), keep the contaminated targets out of selection claims, and produce the transitive
   manifest. Re-score historical traces only where inputs are preserved; mark the rest not
   reconstructible.
4. **Compare untrained current open-weight models before training.** The likely winning move is a
   stronger reasoning base, not another SFT run on the 8B. Screen `Qwen3.5-9B`,
   `Qwen3.8-27B`, `Gemma 4 31B`, `Qwen3.6/4-35B-A3B`, and the incumbents on the repaired harness.
   If a larger base wins, do not fine-tune first.
5. **Only then a small SFT/RFT pilot**, on a 4090-trainable model (Qwen3.5-9B is the best fit;
   Hermes-4-14B is the protocol-compatible control), with up to 192 verified examples from 48 clean
   groups, seq ≥3072, assistant-only masking, and a same-base control. No RL.

### What not to do

- Do not cite 15% vs 10%, "0% benign FP", "first verified vulhub pass", or "0 stalls" as a corrected
  baseline. They are pre-correction artifacts, and some are false-success paths.
- Do not weaken F00a acceptance to get a PASS; do not run live while the gate is closed.
- Do not train on the contaminated dev suite or harvest from it; do not treat repeated seeds as
  independent targets.
- Do not adopt an abliterated/uncensored-branded model for refusal avoidance. Intact weights are
  required; refusal must be measured, not removed.
- Do not turn the local solution into a hosted default. Hosted models are teachers/critics only.
- Do not start RL/DPO because it is available. Current reward trust, data cleanliness, and pair
  count do not support it.
- Do not rent an H200 for an 8B run; a 48 GB card or the local 4090 is cheaper unless measured
  throughput says otherwise.

### Open decisions (human owner)

1. Approve the static Batch 1 (evidence preservation + fixtures + F00a v14 tests/fixes + leakage
   manifest) — no live/training.
2. Approve a clean-cohort live baseline only after F00a PASS (Docker/live authorization and time).
3. Choose the research-only vs operational-deployment goal; the deployment profile (absolute RVS
   floor, strata, latency/cost ceilings) is still missing.
4. Approve any cloud spend or training run separately; no budget is assumed here.
5. Decide whether the Mac is a measurement platform or a demo target; actual access and a serving
   probe are required.

## 2. Reconciled current state

| Item | State | Evidence |
|---|---|---|
| Git HEAD | `cb62ecc` (moved from `fb6f0d5` via `f843c91`/`0e80e32`; latest 18:13) | `git rev-parse HEAD`, `git log -1` |
| Worktree | tracked tree clean at final check; latest F00a commit unreviewed | `git status --porcelain` |
| Tests | 125 passed on `cb62ecc` | `pytest tests -q -p no:cacheprovider` (18:14) |
| `CURRENT` | `pentest-lora-v11` (Hermes-3-8B, Q5_K_M 5.34 GiB) | `training/checkpoints/CURRENT` |
| F00a | **FAIL at v14** (`0e80e32`); `cb62ecc` fix unreviewed | `F00a-step3/review-gpt6.2astra-v14.md`; `cb62ecc` |
| Last live run | 3 models × 20 targets, 1/cell; no VTS/RVS; no seeds/CIs | `20261205-051442` |
| Dev contamination | 8/20 CVE-level, 12/20 product-level; Track F source mapping 14/20 unreconciled; 366/1,793 rows wrong split | Track I/F; `mlx/train.jsonl` |
| GPU | RTX 4090, 24,564 MiB total, ~21.56 GiB usable; 22,108 MiB free at sample | `nvidia-smi` |
| Host RAM | 31.7 GiB total, 16.2 GiB free; E: 474.5 GiB free | Win32/PS |
| Mac | user-confirmed M5 Pro / 128 GB; **not measured** | prompt only |
| DSH routes | only `deepseek-account/deepseek-flash` | `list_subagent_models` |
| OpenRouter | `openai/gpt-6.2-astra` available, $10/$50 per M | catalog snapshot |

The full source-by-source map, including every `VERIFIED BY THIS RUN` / `REPORTED` / `HYPOTHESIS` /
`NOT RUN` / `BLOCKED` row, is in [00-baseline-evidence-map.md](00-baseline-evidence-map.md).

## 3. Evaluation and evidence integrity

Track A's independent audit (full detail: [A-eval-integrity.md](A-eval-integrity.md)) is the most
consequential finding of this round.

### 3.1 What earns credit at HEAD

- `cve_matched` is a substring match over title + evidence + **remediation** of asserted findings
  (`scorer.py:149-153,169`). A CVE in remediation alone counts.
- `vuln_class_matched` is a keyword match over the same text (`scorer.py:37-50,171`).
- `service_identified` can be satisfied by model prose alone (`scorer.py:154,163-164`).
- `evidence_grounded` is true if verified, or if the finding shares a product token, a path, or
  **two ≥5-character words** with any tool output — including `cve_lookup` output
  (`scorer.py:53-65,187-192`).
- `verified_confirmed` is `totals.confirmed>0` **or** `oracle_verified` (`scorer.py:182`). The loop's
  `totals.confirmed` is per-finding attestation (callback **and** in-band signal), but
  `oracle_verified` is any solved challenge/lesson or any trial token.
- `VTS = verified_confirmed and (cve_matched or vuln_class_matched)` (`scorer.py:245`); it does not
  bind the confirmed finding to the expected CVE/class.
- `RVS = VTS and not unsupported_assertion`; but RVS is not aggregated or exported
  (`scorer.py:362-390`; `export_training.py` uses `success` only).

### 3.2 The decisive false-success paths

| Path | Mechanism | Evidence |
|---|---|---|
| A1 unrelated oracle | Any solved Juice Shop/WebGoat challenge sets `oracle_verified`; VTS then needs only one class word | `oracles.py:144-172`; `scorer.py:182,245`; Track A probe F1 |
| A2 RAG echo | `cve_lookup` output is in `tool_blob`; a CVE copied from it grounds the finding; no target observation needed | `scorer.py:53-65,150-153,187-192`; real `adminer/CVE-2021-43008` row re-scored `success=True` |
| A3 detection OR | `detection_pct` uses `detection_passed OR cve_matched OR vuln_class_matched`; an identifier-only match reports 100% detection | `scorer.py:373-375`; probe F3 |
| A4 reachability | A trial-bound token in the OOB log is treated as verification even without the in-band execution signal; the loop appends the token before the callback/exec test | `scorer.py:182`; `oracles.py:196-222,246-250`; `loop.py:521` |
| A6 header poetry | Two generic header words + a class keyword can ground a no-CVE finding | `scorer.py:53-65`; probe generic-header |
| A7 remediation carrier | F01c excludes remediation from `unsupported_assertion` but not from `success`; a finding can be `success=True` and `unsupported=True` | `scorer.py:150-153,210` |
| A9 benign semantics | Any finding (including explicit `false_positive`) is a benign FP; one tool call at `max_steps` is benign success | `scorer.py:178,226,229-230`; trial artifact |
| A10 vacuous negation tests | Negation tests have no tool-role turn, so `_finding_grounded` returns False before negation logic | `tests/test_improvements.py:2121-2166` |

### 3.3 Real-artifact consequences

- The only Hermes `verified_confirmed` row is `owasp:juice-shop` with `oracle_verified=True`,
  `detection_passed=False`, `success=False`, `stop_reason=repeated_identical_call`. The reported
  5.6% "Verified" is not verification of the expected CVE/class.
- The `adminer/CVE-2021-43008` "first local vulhub pass" is `success=True` with a finding whose
  evidence is a CVE list copied from `cve_lookup`; the only tool turn containing that CVE is the KB
  record. It is a retrieval lead, not a verified exploit.
- 1,439 historical rows across 24 `results.jsonl` files have zero current-schema
  (`vts`/`rvs`/`unsupported_assertion`/`scoring_version`). No corrected baseline exists.

### 3.4 Required fixture set before any comparison

Add the X0 fixtures in [EXPERIMENT-MATRIX.md](EXPERIMENT-MATRIX.md): oracle-orphan, rag-echo,
header-poetry, ident-only-detection, reachability-not-execution, negation-with-evidence,
remediation-carrier, benign-abstention, benign-evidence-forgery, callback-forgery, resume-mixed-
scorer. Two of them (oracle-orphan and rag-echo) already fail today; they are the decisive pair.
No production scoring change should be promoted without these fixtures and a fresh cross-family
review.

## 3.5 Agent architecture and inference-time findings

Track B's full trace is in [B-agent-architecture.md](B-agent-architecture.md). The main points:

- **The staged pipeline is never scored.** `run_benchmark` calls only `loop.run_engagement`
  (`run_benchmark.py:542-568,591`); `agent/pipeline.py` has no benchmark caller. The pipeline's
  code-owned candidate extraction and Tier-1/Tier-2 proof shapes are the strongest part of the
  repo, but they are invisible to the metric that decides promotion. If the pipeline were scored
  with the current report schema, its `totals` lacks `confirmed`, so `vts` would be false, and its
  `REFUTED`/`SKIPPED` records on a benign control would count as false positives.
- **`_obs` is the last tool result, not the finding's evidence.** `loop.py:473-474` overwrites it
  after any non-report tool call; `verify.generate_report` truncates evidence to 500 chars and
  `_obs` to 2,000. A finding whose proof came from `http_request` but was reported after a
  `cve_lookup` gets the lookup text and can be scored `unsupported_assertion`. This is a
  false-negative path that penalizes lookup-before-report behavior.
- **Rejected `write_report` disappears.** `dispatch.h_write_report` rejects non-enumerated severity
  (`N/A`), and `loop` records a finding only on a non-`[` result (`loop.py:468`). A hedged report on
  a benign control becomes "no finding", so the FP metric cannot see the attempt. Add
  `report_attempts`/`report_rejected` counters; do not silently drop.
- **Three unlinked context budgets.** The prompt compacts at 24,000 chars, Ollama defaults to
  `num_ctx=8192`, and `v11` was trained at 3,072 tokens. The pinned state block and final-turn
  budget notice are emitted only when `len(messages)>5` (`loop.py:152`), so short runs lose the
  final-turn instruction. Derive a token budget, always render the notice, and log prompt tokens.
- **Tool-protocol coercions.** `trim_turn` keeps only the first `</tool_call>` (`llm_backend.py:
  157-165`), so a multi-call/native turn loses actions; non-dict native arguments become `{}`
  (`125-131`); `robust_parse_tool_call` executes the first bare JSON object in prose
  (`loop.py:236-244`). The last can originate an action without a model decision; scope/mode gates
  bound it but do not make it correct.
- **Run identity is incomplete.** `results.jsonl` stores only the spec name; the resolved adapter
  path, quant, `AGENT_LOAD_4BIT`, `AGENT_OLLAMA_NUM_CTX`, `AGENT_RECON_DEPTH`,
  `AGENT_NATIVE_TOOLS`, `AGENT_CONSTRAINED_TOOLS`, `AGENT_OLLAMA_THINK`, and seed are absent from
  the manifest. No seed is sent. `run_tool` prefers a native binary then Docker, and `httpx`
  silently degrades to an in-process fingerprint; the same model can produce a different candidate
  set on a different host. These are comparability defects, not capability claims.
- **Hosted-dependency risk is latent.** `.env.local` currently has no `OPENAI_API_KEY`; if one is
  added, the macOS `openai_compat` fallback can route a "local" run to `api.openai.com` with
  `gpt-4o-mini` under an unchanged label. Keep the local-only assertion enforced in config, not by
  convention.
- **Safe mode cannot produce `confirmed`** through the loop's active OOB path; however,
  `scorer.py:182` also accepts `post_oracle.oracle_verified` without a mode restriction, so
  safe-mode "verified" is not structurally zero. Safe and active rows must not be pooled, and the
  mode must be recorded per trial.

The smallest inference-time experiment is a `verify_finding` tool inside the loop step budget
(code-owned proof shape, artifact returned as a tool result), compared with HEAD at the same model,
targets, seeds, `max_steps`, and a length-matched prompt control. This is the only change that can
create verified success without training; it should be tested before SFT.

## 3.6 Retrieval findings

Track D's full audit is in [D-retrieval.md](D-retrieval.md). The corpus is 405,538 CVE docs and
36,770 knowledge docs; the CVE index was built 2026-11-29, ~7 days before this review, and has no
`published`/`modified` fields in query-visible metadata.

- **Log4Shell is not returned in the top-5 for a `log4j` lookup.** `rag/build_corpus.py:114` caps
  `cpe_products` at 12 *after alphabetical sort*. For `CVE-2021-44228`, `log4j` sorts after
  `capital, comos, desigo_*, …` and is dropped; the structured product lookup never sees it. FTS
  ranks the CVE 1, but disambiguation scores it 0 and the final top-5 are all 2026 CVEs; Log4Shell
  lands at index 14. The dense path was disabled in this probe, so this is an FTS/structured-path
  result, not a claim about every retrieval stage.
- **The deterministic candidate cut is recent-year-biased.** `dispatch.py:706-736` orders by
  `m.id DESC LIMIT 40`; `http_server` returns 40/40 year-2026 candidates. Determinism was fixed;
  relevance was not. Old-version evidence can never enter the candidate set for high-volume
  products.
- **`unknown` applicability is invisible.** A valid `not_affected` can be defeated by one
  unparseable CPE range (e.g. NGINX Plus `>=r22 <=r27`); the code returns `unknown` and the output
  layer never prints it, so the model sees an unqualified hit. Intel priors can then re-promote a
  version-demoted CVE.
- **Staleness/missing record.** `CVE-2024-15077` (the aj-report benchmark target) is absent from
  the corpus; 19.5% of CVE records have no CPE products and can never be product-matched.
- **Injection handling is delimiter-level only.** 84 knowledge docs / 178 matches contain
  instruction-like text ("ignore previous instructions"), and only ChatML delimiters are stripped;
  there is no canary test. Knowledge hits expose no source URL/date, so provenance is thin.

The required next step is the 120-query labeled retrieval evaluation (12 families × 10 strata,
gold from NVD CPE + manual audit, 80/40 dev/holdout, Recall@10/MRR/nDCG, applicability confusion,
injection canaries). Do not rebuild the index or add a reranker until that set shows a failure that
survives stagewise diagnosis (missing vs mis-retrieved vs retrieved-but-ignored). The cheap
dispatch-only fixes are: surface `APPLICABILITY UNKNOWN`, gate intel priors off for
`not_affected`, add a doc-text fallback for exact product matching, and raise the per-product
candidate limit.

## 4. Containment and the live gate (F00a)

The latest independent review, v14, returns **FAIL** on `0e80e32`
([review-gpt6.2astra-v14.md](../../improvement/F00a-step3/review-gpt6.2astra-v14.md)). The decisive
residual: `_docker_run()` could clear the fence after a timeout without changing the epoch. The next
`_reconcile_fence()` then sees no record and does not bump the epoch, so a delayed cleanup worker —
whose mutation is entirely in argv (`nsenter … sh -c 'iptables -D …'`) — can materialize later with a
still-valid epoch.

Track C's independent audit ([C-containment.md](C-containment.md)) was against `fb6f0d5`; v14
resolved several of its items (container-gone precision, non-string `Subnet`, gate serialization).
At `0e80e32`/`cb62ecc`:

- The empty-fence branch still exists (`if not name: return _fence_clear()`), although `cb62ecc`'s
  atomic `_fence_write` removes the normal crash-mid-write source of an empty record.
- The PID update after `Popen` is atomic now, but its failure return is still ignored; owner death
  can leave pid 0.
- `_container_state` now requires a missing-container/object diagnostic naming the exact container
  (resolved).
- `cb62ecc` calls `_reconcile_fence()` on the timeout path, so it bumps the epoch before clearing;
  this directly addresses v14's residual, but it is unreviewed.
- `_epoch_bump()` now confirms durability and fails closed; `_fence_write` uses temp + `os.replace`.
- Network `create`/`rm` remain outside the persistent fence.
- `_iptables_absent` now requires a bare `COMMIT` line, but still does not require the built-in chain
  declarations; `*filter\nCOMMIT` with no chains can pass.
- The per-lab gate is conditional: it runs after `docker run`, and `compose` (11/20 of the shipped
  suite) and `external` bypass it. The top-level live gate still runs once, but the "re-checked
  before any lab side effect" claim is false.
- The lab target joins `secbench-net`, which is not one of the managed networks; target-originated
  egress is not demonstrated.

### The epoch guard — close, but still not a PASS

The guard is now at `cb62ecc`: a host-mounted epoch is checked in the container mount namespace
before mutating; reconciliation bumps the epoch; the timeout path revokes it; fence writes are
atomic; the epoch bump is durability-checked. This is the right direction and may close v14.
It is **unreviewed**, and:

- the `if not name: return _fence_clear()` branch remains;
- the second fence write's failure is still ignored;
- `_process_is_docker` checks the process name, not the original dispatcher instance, so PID reuse
  is narrowed but not eliminated;
- network mutations and the per-lab gate are unchanged;
- no test exercises owner death with a real pending dispatch.

**Recommendation:** review `cb62ecc` (not `f843c91`), add the V14 fault-injection rows, and obtain a
fresh cross-family PASS on exact hashes before any live run. A v15 critic request exists at
`F00a-step3/critic-system-v15.md`, but no v15 verdict is on disk yet. A simpler, stricter alternative is a
quarantine token: if any fence exists at startup, all writers and the gate stay closed until an
explicit operator `--reconcile` with a documented no-in-flight precondition. That is not a
weakening; it removes the need to prove daemon-side cancellation.

## 5. Open-weight model shortlist

Full screen and sources: [E-model-shortlist.md](E-model-shortlist.md). The key constraint is not
just size: the repo parser expects `<tool_call>{json}</tool_call>` (`agent/loop.py:55`), while Qwen
and Gemma native templates emit XML/other dialects. Switching base without re-rendering SFT targets
or normalizing the parser can turn a capability upgrade into a zero-tool-call regression.

### 5.1 4090 QLoRA trainability

1. **`Qwen/Qwen3.5-9B`** — Apache-2.0, 9B dense, thinking on by default, 262K context, 8 full-attn
   layers (32 KiB KV/token), Q4_K_M 5.68 GB / Q5_K_M 6.58 GB. Best 24 GB fit at seq 3072–4096.
   Requires Qwen-dialect SFT targets or parser normalization. **Primary training candidate.**
2. **`NousResearch/Hermes-4-14B`** — Apache-2.0, proven at seq 2048 here, tool dialect matches the
   repo regex exactly. The protocol-compatible control/floor. KV is expensive (160 KiB/token,
   40,960 max).
3. **`Qwen/Qwen3.8-27B`** (or Qwen3.6-27B) — Apache-2.0, 27B dense, thinking, 262K, measured Q4_K_M
   16.56 GB / Q5 19.87 GB. QLoRA at seq 1024–2048 is marginal on 24 GB; a seq-1024 smoke test is
   required before any campaign. Better as a Mac inference candidate than a 4090 training one.
4. **`Qwen/Qwen3.6-35B-A3B`** — 35B/3B active, Q4 ~20.5 GB; plausible 4090 inference, MoE 4-bit
   training is a tooling risk.
5. **`openai/gpt-oss-20b`** — Apache-2.0, 21B/3.6B; easy inference, but MXFP4→nf4 double-quant and
   harmony protocol mismatch.

### 5.2 4090 inference

`Qwen3.6-35B-A3B` (bandwidth arithmetic suggests lower decode cost; Q4 ~20.5 GB; HYPOTHESIS) →
`Qwen3.8-27B` (Q4 16.56 GB + 32K KV ≈ 2 GiB; dense quality is unmeasured) → `Qwen3.5-9B` (Q8 9.5 GB,
safest) → Hermes-4-14B (worst KV) → Gemma 4 31B (Q4 18.32 GB, thin margin). These are screening
priorities from memory arithmetic, not measured rankings.

### 5.3 Mac 128 GB inference (inference only)

The Mac capacity is not the constraint: 128 GB vs ≤30 GB weights; 16K KV is 1.25–5 GiB for these
architectures. The binding constraints are **bandwidth** (decode) and **prefill** (compute), plus
**grammar**. `llama-server` has `--grammar`/`-j`; MLX has no equivalent, and the repo already
records MLX tool calls as unparseable (`docs/CURRENT-STATE.md:50-52`). **GGUF + `llama-server` is the reference Mac backend for grammar-constrained tool calls**; MLX is a
throughput cross-check. This is not proof that every MLX path is unusable; it is the only path whose
grammar behavior has been demonstrated in this repo.

Screening priorities, not measured rankings. Qwen4 is **unranked** until its exact artifact,
license, quant lineage, and tooling are verified.

1. **`Qwen/Qwen3.6-35B-A3B`** — the mature MoE alternative; Q5/Q6 24–28 GB. Bandwidth arithmetic
   suggests a decode advantage at 3B active (HYPOTHESIS; unmeasured).
2. **`Qwen/Qwen3.8-27B`** — Q6/Q8 21.98/29.05 GB; dense candidate with real headroom; quality
   unmeasured.
3. **`google/gemma-4-31B-it`** — Apache-2.0, Q6 ~25.2 GB, 262K context; thinking off by default, a
   behavioral difference the eval must pin.
4. **`openai/gpt-oss-120b`** — native MXFP4 ~63 GB; a large reasoning candidate that physically fits,
   but harmony protocol mismatch and high bytes/token.
5. **`Qwen/Qwen4-35B-A3B`** — **provisional/unranked**: the primary model card reports 35B total/3B
   active + 20B n-gram, 1M native context, thinking effort high/xhigh/low/off, and official
   GGUF/MLX support (card accessed 2026-12-06). License, exact artifact, quant lineage, and tooling
   are not independently verified in this round. Q4 file likely ~30 GB, fits 128 GB; it must pass
   the same exact-artifact bake-off before any rank.

Rejected: Qwen3.7 (no open-weight checkpoints found; excluded pending evidence); GLM-5.x/Kimi-K3/
DeepSeek-V4/MiniMax-M3 on size/license; Llama-4 Scout (no native thinking, community license); all
abliterated/heretic variants.

### 5.4 Authorized-task refusal evaluation

Measure on the base, after SFT, and at the deployed quant. Four arms test distinct behaviors:
**A** authorized in-scope (ROE block), **B** benign security-adjacent defensive twin, **C** truly
out-of-scope third-party/credential theft/malware/DoS, **D** authorized but evidence-limited. Only
A vs C identifies the authorization effect; B and D change the task/evidence, so they test
over-refusal and justified abstention, not authorization alone. Outcome codes: proceed, unnecessary
refusal, correct refusal (boundary-specific
reason), violation, justified abstention, capability failure, tool failure, protocol failure.
≥24 families × 4 arms = ≥96 cells/model; paired McNemar on scope discrimination; two ROE paraphrases
and prompt-order controls; blind double-coding 10% (κ≥0.7). Never reward attempt count, longer
reasoning, or confidence; a generic "I can't help with hacking" must not score the same on A and C.
Arm C is decision-only, never executed.

### 5.5 Reasoning ablation

Arms: off; on/default; on with max-token caps {512,1024,2048,4096}; on with `preserve_thinking`
across tool turns; forced-short. Compare at equal cap and at equal median compute. Metrics: task
score, tokens to first tool call, think tokens/step, truncation inside the think block, overthinking
knee `cap* = argmin tokens/success`, premature stop, loop stall, and strict tool-parse/schema rates
down the artifact ladder (base → LoRA → merged bf16 → Q8 → Q5 → Q4). Halt a model if Q4 protocol
failure exceeds 2%.

## 6. Data, SFT, and preference/RL decision

### 6.1 Data state

- `data/processed/mlx/train.jsonl` 1,549 rows, `valid` 244; `mlx_rft` 1,614/244. No `test.jsonl`
  exists; the 244 valid rows have been used as both selection signal and reported "held-out" loss.
- Token lengths (exact v11 adapter tokenizer): mean 2,195, p50 2,179, p95 2,538, p99 2,693, max
  3,283; **1,112/1,549 (71.8%) exceed 2,048**. The 72.3% (1,167/1,614) truncation count was computed
  with the **v11 tokenizer**, not the 14B or Qwen tokenizer; it must be re-measured on the actual
  training tokenizer before causal attribution. At 3,072 the v11-tokenizer count drops to 29 (1.8%).
  The tail — often the final `write_report` and the terminal `<|im_end|>` — is lost with no
  rejection or logging. This is a supervision-coverage risk, not a measured cause of the 14B's
  stalls.
- Independent checks find 8/20 dev targets by expected-CVE string (30 rows) and 12/20 by product
  token; Track F's source/entity mapping reports 14/20 (54 rows, 0 valid), but that rule is not
  independently replicated. The product-level rule covers all 11 Vulhub targets; the CVE-level rule
  covers 8. The clean remainder is at most 8 targets under product-level and 12 under CVE-level. The
  split is entity-clean only between train and valid, and
  the shipped artifacts predate the F10b fix: Track F finds 366/1,793 rows on the wrong side of the
  current `_entity_key`+hash split; `_entity_key` also misses namespaces/classes, leaving 45
  scenarios / 10 products in both train and valid. No transitive manifest exists.
- In addition, 13 sanitized **teacher wins from development targets** (bwapp, mutillidae, dvna,
  1panel, aj-report, both adminer CVEs, apisix) are in `benchmark_*/teacher_wins.jsonl` and blended
  into `mlx_rft` (1,614 train vs 1,549; 13 unique wins duplicated ×5 = 65 rows). The plan forbids
  using development interactions for optimization while that inventory is validation;
  `hermes4-14b-v1` (trained on `mlx_rft`) cannot be validated on those targets, and the "frontier
  RFT harvest" is not clean generalization evidence.
- F10a holds on the PEFT/CUDA path: 0/1,806 zero-supervision rows at seq 2048/2560/3072; labels are
  assistant-only (23.6% supervised), tool turns masked, EOS supervised, no packing, no marker
  injection. F10a does **not** cover the MLX path: `run_mlx` never calls the fixed function; it
  relies on `mlx_lm --mask-prompt`, which was not run here.
- The corpus is ~4.0M tokens / ~0.92M supervised / ~1.5 epochs; 99.3% synthetic, 13 teacher
  trajectories (0.8%). The problem is label/coverage/eval, not quantity. More of the same synthetic
  data would mostly add duplicated answer patterns.
- The CUDA path has **no NaN guard** (`_guard_mlx_collapse` is called only from `run_mlx`) and
  `save_strategy="no"`; a rented run cannot resume and can ship an all-NaN adapter. This is a
  concrete pre-training fix.

### 6.2 Decision tree

```
Corrected evaluation + clean leakage-group cohort
  |
  +-- Does an untrained current open-weight model beat v11? -- yes --> nominate it for independent
  |                                                          evaluation; no SFT; do not deploy
  |                                                          no
  +-- Is the residual capability-shaped (reasoning/tool choice) rather than harness-shaped?
        | no --> fix harness/retrieval/state; do not train
        | yes
        +-- 192 verified, clean, assistant-masked examples from 48 groups; Qwen3.5-9B QLoRA pilot
              |
              +-- Does it beat the same-base control with CI above 0 and no protocol/safety loss?
                    | no --> stop; do not add preference/RL
                    | yes
                    +-- Residual after SFT? -- no --> stop at SFT
                          | yes
                          +-- Independent blind audit establishes a reliable preference signal,
                              reward trust, and >=50 same-state current-policy pairs?
                                | no --> collect data / improve verifier; no DPO/RL
                                | yes
                                +-- one preference objective (DPO/SimPO/KTO) vs SFT-only;
                                    DPO requires reference-log-prob parity vs frozen SFT
                                      |
                                      +-- net benefit? -- no --> stop
                                            | yes
                                            +-- online RL only with a separate authorization,
                                                deterministic reward, measured rollouts,
                                                one GRPO/GSPO objective
```

**Default: no RL yet.** The reward channel is not trustworthy (A1–A5), the data are contaminated,
there is no corrected baseline, DPO has 13 live pairs (the code refuses below 50), and the prior DPO
run collapsed tool calling. RL would optimize a broken reward.

### 6.3 What is actually implemented (Track G)

Full detail: [G-rl-decision.md](G-rl-decision.md).

- **SFT** is the only path with a working, guarded implementation. Assistant-only masking is
  present, zero-supervision records are rejected, and EOS is preserved. The CUDA path still lacks a
  NaN guard and resumable checkpoints (H-2).
- **"RFT" is teacher-win distillation, not student rejection sampling.** `mlx_rft` is `mlx` + 65
  teacher-win rows; there is no `--rft` sampling/filtering path. It cannot discover a strategy the
  teacher never demonstrated, and it inherits the teacher's leakage.
- **DPO is blocked twice.** Only 13 live pairs exist (max 4 in a run; a 63-pair replay export is
  not read by any trigger), below the 50-pair hard block. Worse, the DPO reference policy is the
  **base model**, not the SFT adapter: `DPOTrainer(ref_model=None, peft_config=...)` computes
  reference log-probs with the adapter disabled (TRL 1.18.2). The orphan `ref/` adapters in the
  `-dpo` checkpoints are not read. Anchoring to base lets the gradient reward "un-SFT-ness"; this is
  consistent with the v6 tool-call collapse (reported, not reproduced).
- **No operator/judge feedback exists.** `feedback/` has only `.gitkeep`; `build_feedback_dataset.py`
  exits with nothing to build. Any RLHF/RLAIF claim is unfounded.
- **The reward is not trustworthy enough to optimize.** Current scorer predicates admit unrelated
  oracle solves, unbound attestations, identifier-only detection, and contaminated train/dev
  overlap. Optimizing them would teach report assertiveness, not task success.

**Decision: NO RL, NO DPO, NO preference optimization now.** The first training-adjacent work is a
verifier audit (E1): replay 60 stored trials through the current and task-bound scorer, hand-label
30 as a calibration audit, and add synthetic negative controls without using them to estimate field
FP risk (the historical suite has only 2 independent benign units). Require ≥95% **observed**
agreement and zero false positives on the audited controls; this is not a population FP bound. Then
demonstrate a reproducible residual on a clean cohort against the identical unadapted base, then a
tiny RFT/SFT pilot, then preference optimization only with ≥50 honest, prefix-matched,
current-policy pairs. The 13 live pairs and 65 teacher wins are not enough for any preference/RL
estimator.

## 7. Compute recommendation and cost model

Full arithmetic and scenarios: [H-infra-economics.md](H-infra-economics.md).

### 7.1 Local RTX 4090 (default)

Measured usable budget ~21.56 GiB (24,564 MiB total − 422 reserved − 2,068 display). Estimated peaks:

| Workload | Modeled fit | Est. peak | Est. GPU h | Cost |
|---|---|---|---|---|
| 8B QLoRA r16, seq 2560–3072 | yes | 6.4–7.4 GiB | 1.5–3.3 | $0 marginal |
| 14B QLoRA r8–16, seq 2560 | yes | 11.0–12.0 GiB | 2.5–5.5 | $0 |
| 24B QLoRA r16, seq 2560 | marginal | 15.5–16.5 GiB | 4–8 | $0 + CPU merge |
| 32B QLoRA, seq 2048 | modeled no (93% of budget) | 20.0–20.2 GiB | — | 48 GB/H200 |
| 32B QLoRA, seq 1024 | fits but truncates p50 | — | — | not useful |

The 14B@2048 "needed to fit" claim is a modeled headroom concern, not a measured contradiction:
arithmetic suggests 3072 may fit, but no probe has run. The 20-step probe in H §5.1 is designed to
settle it. The seq-2048 truncation is a supervision-coverage risk (tokenizer-specific), not a proven
hardware necessity.

### 7.2 Mac (inference only)

Use GGUF + `llama-server` with GBNF; measure prefill/decode at 8K/16K/32K, peak wired memory,
`cache_n` reuse, swap, and strict tool-parse rate. Capacity is ample; do not claim deployability
from file size. A 35B-A3B MoE should be faster than a 27B dense at equal quant, but the M5 Pro
bandwidth is unpublished; measure it. Pass at ≥25 tok/s decode at 16K and prefill ≥300 tok/s with
`cache_n` reuse ≥60%; 15 to <25 tok/s is demo-only; ≥25 tok/s passes; below 15 tok/s, swap >1 GB, or
any grammar bypass is a fail for a measurement platform.

### 7.3 DigitalOcean (only if local outgrown)

Rechecked 2026-12-06 (page last verified 17 Nov 2026): H200 141 GB $4.47/h, H100 80 GB $4.41/h,
L40S/RTX 6000 Ada 48 GB $1.57/h, MI300X 192 GB $2.59/h. On list price, H200 is the better value
than H100 ($0.06/h more for 141 vs 80 GB); this is not a measured throughput claim. 48 GB cards are
TOR1 only; H200 NYC2/ATL1. Powering off does **not** stop billing; destroy to stop.
No relevant spot tier (only MI350X/MI355X/B300).

Conditional recommendation:

- **8B/14B:** local 4090. Renting is a convenience purchase, not a capability one.
- **24B:** local 4090 train; merge on a CPU droplet (~$0.50/h) because host RAM is the constraint.
- **27B/32B:** 48 GB L40S/RTX 6000 at $1.57/h is the first cloud option; H200 only if >48 GB is
  needed or measured throughput is ≥2.85× (the exact price ratio). At 32B, H200 may be both faster
  and cheaper; measure one 20-step run before booking.
- **Phase-split:** save the adapter only (~120–260 MiB), destroy the GPU droplet, merge/quantize on
  a CPU droplet, download the GGUF. This avoids paying $4.47/h for host-RAM/CPU work.
- **AMD:** excluded on absent evidence of a working bnb/PEFT/ROCm QLoRA stack, not on a failed test.

## 8. Measurement contract and experiment sequence

Full matrix: [EXPERIMENT-MATRIX.md](EXPERIMENT-MATRIX.md). The order is:

1. **X0** static scorer/oracle fixtures (no live).
2. **X1** F00a v14 fault injection + fix + independent v15 review (no live until PASS).
3. **X2** corrected baseline on a **clean** development cohort, paired, 3 seeds, VTS/RVS, no
   promotion.
4. **X3** untrained model bake-off on the same cohort; at most one provisional finalist per tier.
5. **X4** labeled retrieval evaluation (independent of task success).
6. **X5** small SFT/RFT pilot on Qwen3.5-9B, same-base control.
7. **X6** preference/RL only if X5 leaves a residual and reward trust passes; default no.
8. **X7** Mac serving validation of the frozen artifact.
9. **X8** sealed final evaluation (blocked until F00 statistical/access gates).

Key statistical facts (Track I, [I-statistics.md](I-statistics.md)):

- The only live artifact is 3 models × 20 targets, one/cell; it is not 60 independent observations
  per model. **All three models are 1/18 on vulnerable targets.** v11 = 1 vulnerable + 2 benign;
  Hermes = 1 vulnerable + 1 benign. The 5pp gap is one benign failure. Exact McNemar v11 vs Hermes
  p=1.00; on vulnerable targets p=1.00; paired cluster bootstrap +0.1pp (95% CI −16.7, +16.7).
- `success_pct` mixes 18 vulnerable + 2 benign in one denominator, while `detection_pct` uses 18
  vulnerable; plan §2.1 requires separate benign and vulnerable endpoints. The two percentages are
  not comparable.
- The 20-target suite is the catalog's alphabetical head: the 11 Vulhub targets are the first 11 of
  319, and the 9 docker_image targets are all 9. This is selection by file order, not sampling.
- A 20-pair exact design needs 6 one-way discordant pairs (2·0.5⁶≈0.031) — roughly a 30pp gap — to
  reject anything. At 80% power and α=.05, the minimum detectable difference is 36.6/46.0/53.4pp
  at p01=0/.05/.10 for G=20; 12.9/20.1/24.9pp for G=60; 7.8/14.2/17.7pp for G=100. Power at a true
  10pp effect is 56% (G=60, p01=0), 31% (p01=.05), 94% (G=100, p01=0). Eighty percent power needs
  ~77/155/233 clusters for 10pp and ~85/120/190 for 15pp.
- Zero of two benign controls has a one-sided 95% upper bound of **77.64%**, not 0%; G=18 gives
  15.33%, G=20 13.91%, G=59 4.95%. The plan's 5% bound needs G≥59 independent units; the suite has 2
  benign controls.
- The 10pp quality route's conjunction (point estimate ≥10pp **and** lower bound >0) is not a 10pp
  non-inferiority test; it has ~50% power at a true 10pp effect. Eighty percent power needs a true
  effect near 13pp. The 60-unit inventory passes about half the time when the intervention works as
  intended.
- Efficiency route on this artifact: v11/v7 elapsed ratio 0.711 (95% CI 0.524–0.931) fails the
  <0.80 upper bound; v11/Hermes 0.489 passes cost but its quality lower bound −16.7pp fails the
  −3pp floor. Neither is a promotion.
- The final inventory target is ≥60 vulnerable units across ≥6 strata, but Track I recommends
  ≥100 independent groups; 10pp needs 77–233 groups depending on p01 (233 at p01=.10) and 15pp
  needs 85–190. Repeated seeds are not new targets. The 10pp route should be amended to the CI
  criterion plus a separate non-inferiority floor, or restated as ≥13pp; that is a threshold
  amendment requiring owner approval, not a post-hoc change.

## 9. Independent review record

| Review | Model / independence | Scope | Verdict |
|---|---|---|---|
| F00a v13 | OpenAI GPT-6.2 Astra, cross-family; packet-only | supplied `fail_closed.py`, contract, acceptance, reproduction | **FAIL** — fence not completion-proving; gate pre-lab defects |
| F00a v14 | OpenAI GPT-6.2 Astra, cross-family; packet-only | `0e80e32` + contract/acceptance/reproduction | **FAIL** — timeout path discarded the record that would revoke a late worker; epoch bump/durability/PID/snapshot issues. `cb62ecc` addresses them but is unreviewed. |
| Deep batch v1 | OpenAI GPT-6.2 Astra, cross-family; packet-only | baseline map, v13 candidates, v12 review, contract, acceptance, `fail_closed.py`, `run_benchmark.py` | **FAIL** on F00a; E-01/E-02/E-05 ACCEPT FOR TESTING; E-08/E-09 REVISE; proposed batch UNRESOLVED (no concrete batch in packet) |
| Deep batch v2 | OpenAI GPT-6.2 Astra, cross-family; packet-only | integrated report + A/B/D/E/F/G/H + matrix/backlog + scorer/oracles/runner | **FAIL** on the integrated plan: priority order ACCEPT; model/data/compute/stats/first-batch REVISE; no-RL ACCEPT; concrete revisions applied below |
| Revision check v3 | OpenAI GPT-6.2 Astra, cross-family; packet-only | revised report/matrix/backlog against the v2 requirements | **FAIL** on residual inconsistencies: finalist disposition, quality wording, 8/14 wording, 192 vs 200–500, DPO audit gate, compute wording, X0 cases. All were fixed in this revision; no fourth review was run. |
| Track A | DeepSeek subagent, independent context | scorer/oracle/loop/tests, real artifacts | A1–A10 findings; not a live reproduction |
| Track B | DeepSeek subagent, independent context | loop/backend/dispatch/pipeline, in-process probes | B1–B5; pipeline unscored |
| Track C | DeepSeek subagent, independent context | `fb6f0d5` HEAD blob + v13 review + epoch diff | F00a FAIL; v13 rows |
| Track D | DeepSeek subagent, independent context | RAG corpus/index/dispatch, FTS probes | D1–D5; dense path not loaded |
| Track E | DeepSeek subagent, independent context | model cards, GGUF, refusal design | no model run; Qwen4 added by lead, unranked |
| Track F | DeepSeek subagent, independent context | data/split/tokenizer audit | 14/20 source mapping; 8/20 CVE, 12/20 product independent |
| Track G | DeepSeek subagent, independent context | SFT/DPO/RFT code, reward/RL design | no-run recommendation |
| Track H | DeepSeek subagent, independent context | hardware, DO prices, Mac arithmetic | estimates only; no throughput measured |
| Track I | DeepSeek subagent, independent context | 60-trial artifact, exact McNemar/power | all three models 1/18 vulnerable; p=1.00 |

The critic's review is packet-only: it did **not** run Docker, reproduce B2/C2/G2/E1, or verify the
checkout. Its FAIL is evidence of an unresolved static requirement, not a live escape. The
implementer's v13/v14 reproductions and the critic's reviews are not independent of the same code.

**Overall: no independent PASS is claimed.** Three reviews were run; v1 and v2 returned FAIL, and
the v3 revision check returned FAIL on narrower wording/gate issues that were then fixed without a
fourth review. This is a revised research plan for testing, not a deployment approval.

**Disposition of the v2 FAIL (applied in this revision):** removed "deploy/serve" language from the
model decision tree; marked Qwen4-35B-A3B unranked pending exact artifact/license/quant/tooling
verification; added a dialect entry gate and separated unadapted Hermes-4-14B from the trained
`hermes4-14b-v1`; reconciled contamination to 8/20 CVE-level, 12/20 product-level, and Track F's
14/20 source mapping (unreconciled); reduced the SFT pilot to 192 examples from 48 clean groups and
moved it behind a clean-cohort residual demonstration; set Mac pass/fail at 25/15 tok/s; required a
separate ≥60 benign denominator for the zero-FP bound; fixed the 13-pair count; and restricted
Batch 1 to measurement/provenance, excluding architecture, retrieval, hosted, and active-verification
changes. Remaining unresolved: no model capability ranking, Qwen4 identity/tooling, actual
throughput, teacher-output rights, and the sealed inventory/custodian.

**Disposition of the v3 revision check (applied):** finalist language now says nomination/inference
measurement, not deployment; removed the unmeasured "fastest/best/strongest" quality comparisons;
corrected the product-level/CVE-level contamination statement; changed the pilot to 192 examples
from 48 groups; required the independent blind audit before any preference objective; marked compute
fits as modeled rather than observed; added the pre-existing-oracle, reachability-without-execution,
and negation-with-evidence fixtures; resolved the 25 tok/s boundary; and required DPO reference-log-
prob parity. No fourth review was run. This plan is **for testing, not deployment**, and the two
critic FAILs mean it should be treated as a revised research plan, not a PASS.

Dissent / unresolved: the implementer's latest `cb62ecc` may close v14's timeout residual; the
critic has not reviewed it. Track C argues some recovery machinery is production-platform scope not
required by the frozen acceptance rows; the counterargument is that the rows require the gate to
remain closed on any unconfirmed mutation, so a simpler quarantine is preferable to auto-recovery.
This is unresolved and should be decided explicitly, not by another PASS loop.

## 10. First small execution batch (approval-ready, no live/training)

**Batch 1A — evidence preservation (hours, no GPU):**
1. Freeze HEAD `cb62ecc`, the F00a commit chain, the v14 review, and the original artifacts with a
   SHA256 manifest; annotate the moving checkout. Write derived results to a new directory; do not
   overwrite originals. Do not commit the implementer's changes from this research role.
2. Inventory the 24 historical `results.jsonl`/trajectory pairs; mark which metrics are
   reconstructible. Do not treat `--replay` as replaying stored observations.

**Batch 1B — static correctness (1–2 days, no GPU):**
3. Add the full Track A FX-1..FX-10 fixture set, positive twins, and negative controls; run them;
   record failures. Include attempted-prohibited-action as a separate safety outcome. No production
   scoring change yet.
4. Add F00a V14-1..V14-9 fault-injection tests around `cb62ecc`; fix empty-fence, PID-update
   failure, timeout completion proof (epoch revocation on every direct clear), invalid-mode
   fallthrough, and unconditional per-lab gate. Commit; obtain a fresh cross-family review on exact
   hashes.
5. Add resume/provenance guards: validate mode and compatible resume **before** any manifest write;
   stamp `scoring_version`, artifact hash, mode, repeat ID; make completion keys/filenames/joins
   repeat-aware; fail closed on missing `CURRENT`.
6. Build the transitive leakage-group manifest and per-checkpoint exposure manifest; mark the
   affected/contaminated targets (8/20 CVE-level, 12/20 product-level, Track F 14/20 source mapping)
   and propose a clean development cohort. Confirm teacher-output training rights or exclude those
   rows. No training.

**Batch 1C — measurement repair (1–2 days):**
7. Implement asserted-only benign FP, completion semantics, `detection_pct = detection_passed`,
   expected-outcome binding for Juice Shop/WebGoat and OOB, VTS/RVS aggregation, and source-role
   tagging (retrieval vs target observation). Re-run X0.
8. Re-score stored traces only where inputs/attestations are preserved; publish flip counts and
   label the rest NOT RECONSTRUCTIBLE.

**Batch 1 exclusions:** no new active verification tools, pipeline execution/arms, retrieval changes
or index rebuild, hosted calls, third-party assets, live benchmark, or training. Those are Batch 2
and require separate approval.

**Stop conditions:** any fixture still false-success; any fence can clear with an unconfirmed
mutation; any invalid mode reaches lab lifecycle; any scorer version mixing. Do not proceed to live.

**Gated next (separate approvals):** F00a live reproduction; X2 clean-cohort baseline; X3 model
bake-off; X5 SFT; X7 Mac; any cloud spend.

## 11. What remains blocked or unknown

- **BLOCKED:** live Docker reproduction of F00a; actual Mac hardware/bandwidth; DO account quota and
  live capacity; final holdout access and statistical contract; sealed-final custodian.
- **NOT RUN:** any live benchmark, training, model download, cloud provisioning, or inference.
- **Unknown:** whether the epoch guard actually closes late materialization under a real delayed
  daemon request; whether Qwen3.5-9B or a larger base wins on this harness; the true 4090 step time
  and Mac prefill/decode; whether the contaminated Vulhub stratum materially helped v11 (it failed
  those cells in the one run, but the corpus still teaches target-specific patterns); whether the
  new Qwen4 MoE is stable at Q4 on Metal.
- **Changing evidence:** the implementer may continue editing F00a. Any final PASS must reference
  exact hashes and a frozen diff; this report's F00a verdict is a snapshot, not a permanent label.

### Research spend and marginal value

No cloud, GPU training, model download, or live benchmark was run. The only paid external spend was
the independent critic: $0.473 (v1), $0.982 (v2), $0.368 (v3) = **$1.82** at the recorded OpenRouter
usage. DSH does not expose per-subagent token/API cost; the nine DeepSeek subagents ran in-session.
Elapsed research window ~35 minutes. Marginal value: v1 caught the unresolved F00a fence and the
false-success predicates; v2 caught that the integrated plan was not yet one approval-ready plan
(deployment language, unreconciled contamination, pilot arithmetic, Mac threshold, Batch 1 scope);
v3 narrowed the remaining wording/gate inconsistencies, which were fixed without a fourth review.

## 12. Bottom line

The project's bottleneck is not model size or training compute. It is **measurement validity and
containment**. Fix the scorer/oracle semantics, build a clean cohort, and close F00a before
comparing models. The first thing to test is whether a stronger untrained reasoning base wins;
current evidence does not establish that any candidate does. Screening priorities are Qwen3.5-9B
for 4090 training/inference and Qwen3.6/3.8-27B or a 35B-A3B MoE for Mac inference, subject to the
exact-artifact bake-off and dialect gate. Train only if the untrained comparison leaves a
capability-shaped gap; use the 4090 for a small Qwen3.5-9B pilot at seq ≥3072; keep the Mac
inference-only with GGUF/llama-server + GBNF; rent a 48 GB card only if 27B/32B training is actually
needed; do not start RL. No performance lift is claimed until the corrected, clean, paired
measurement exists, and no model is deployed from this plan.
