# Track B — Agent architecture and inference-time methods

Owner: `agent-arch` (Track B). Repository `E:\model`, HEAD `fb6f0d5`, observation date 2026-12-06.
Method: static inspection of `agent/*` and `eval/benchmark/*`; the three named test files run
read-only (`77 passed in 7.39s`, `-p no:cacheprovider`); five in-process probe scripts against
`loop`/`dispatch`/`llm_backend` with fake LLMs and no network, Docker, model or target.
Evidence labels are used exactly as the charter defines.

| Finding | Severity | Evidence | Status |
|---|---|---|---|
| B1 The staged pipeline (the repo's "multi-agent" design) is never executed or scored by the benchmark; scored with the current scorer it would report ~100% benign false positives and 0 verified success | High | `eval/benchmark/run_benchmark.py:542-568,591` (only `loop.run_engagement`); no `run_pipeline` call site outside `agent/chat.py:229`, `agent/tui.py:589`, tests; `agent/report.py:71-76` totals lack `confirmed`; `eval/benchmark/scorer.py:182,226` | `VERIFIED BY THIS RUN` |
| B2 Finding→observation linkage (`_obs`) is overwritten by *any* later non-report tool call, and evidence is truncated to 500 chars before grounding, so correct findings are scored `unsupported_assertion` | High | `agent/loop.py:473-474`; `agent/verify.py:318,323`; grounding semantics at `eval/benchmark/scorer.py:210-216` | `VERIFIED BY THIS RUN` |
| B3 `write_report` with any non-enumerated severity silently discards the finding, so the benign-FP and missing-report metrics can be (and are) changed by the guard itself | High | `agent/dispatch.py:1941-1944`; `agent/loop.py:468`; `eval/benchmark/scorer.py:178,226`; probe: `write_report(severity="N/A")` → error, no finding; `write_report(severity="medium")` → recorded | `VERIFIED BY THIS RUN` |
| B4 Context/state budget is not tied to the backend or to the adapter's trained sequence length, and the pinned state block plus the budget notice are silently dropped while `len(messages) ≤ 5` | Medium | `agent/loop.py:120-155,360-367`; `agent/llm_backend.py:315` (`num_ctx` default 8192); probe: with `max_steps=4` step 3 carries `BUDGET NOTICE=False`, step 4 `True`; `render_system()` = 4300 chars | `VERIFIED BY THIS RUN` (drop) / `HYPOTHESIS` (quality effect) |
| B5 Tool-protocol edges still coerce or drop model intent: only the first tool call survives, native non-dict arguments become `{}`, and a bare JSON object in prose is executed as a tool call | Medium | `agent/llm_backend.py:106-135,157-165`; `agent/loop.py:200-244`; probes: two calls → `trim_turn` keeps 1; `arguments:"{not json}"` → `{}` | `VERIFIED BY THIS RUN` |

---

## B1 — The pipeline is unmeasured and would be mis-scored

**ID / owner** B1 / agent-arch.

**Current behavior + evidence.** `run_benchmark` imports and calls only
`loop.run_engagement(...)` (`eval/benchmark/run_benchmark.py:542-568` live, `:591` replay) and
scores `eng["report"]`. `agent/pipeline.py:425-476` `run_pipeline` has no production caller other
than the interactive `/scan` command (`agent/chat.py:229`) and `agent/tui.py:589`. The pipeline's
report is built by `agent/report.py:37-77` with `totals = {candidates, by_verdict, by_severity}`;
`scorer.verified_confirmed` reads `totals.get("confirmed", 0)` (`scorer.py:182`) and
`false_positive` is `target.is_benign and (finding_reported or used_exploit)` with
`finding_reported = len(findings) > 0` (`scorer.py:178,226`). Pipeline `findings` include
`REFUTED` and `SKIPPED` candidates (`report.py:43-64`), so any correctly refuted candidate on a
benign control counts as a false positive.

**Hypothesis + mechanism.** The repo's stated architecture gains (deterministic recon, grounded
candidates, code-owned proof shapes) are real but are *code* contributions; they are invisible to
the only metric that decides model promotion, so any "the pipeline is stronger" claim is currently
an unmeasured architectural preference.

**Supporting sources / counterevidence.** `docs/IMPROVEMENTS.md` §1 rows 1-4 claim pipeline-level
improvements (`REPORTED IN ARTIFACT`); no artifact contains a pipeline-vs-loop trial count.

**Proposed change / alternatives.** Add a `--arch loop|pipeline` arm to `run_benchmark` and align
`report.build_report`'s verdict keys with the scorer's five-verdict vocabulary; or scope the
pipeline as an operator feature, not a scored method.

**Expected benefit** `HYPOTHESIS`: without the arm no comparison exists.

**Minimal experiment.** 20 targets × 3 seeds × {loop, pipeline}, same model, `max_steps=20`, same
wall-clock cap and lab snapshot; ablation `--no-llm` (code-only pipeline). Pass: pipeline beats loop
on `vts` with no benign-FP increase and non-overlapping seed-level intervals.

**Confidence** high for the tracing fact.

## B2 — `_obs` misattribution and evidence truncation

**Current behavior + evidence.** After every dispatched tool except `write_report`,
`last_observation = result` (`loop.py:473-474`); the finding records only that one string
(`loop.py:471`). `verify.generate_report` then caps `evidence` at 500 chars and `_obs` at 2000 with
`_clean`, which also strips newlines and leading `#>*`-| ` characters (`verify.py:173-180,318,323`).
The scorer scopes grounding to `_obs` when present (`scorer.py:210-216`) and the unit test
`test_scorer_evidence_scoped_to_referenced_observation` (`tests/test_improvements.py:389-421`)
encodes exactly that.

**Hypothesis + mechanism.** A finding whose proof came from `http_request` but which is reported
after an intervening `cve_lookup`/`knowledge_lookup` gets the lookup text as `_obs`; lexical
grounding then fails and the trial is labelled `unsupported_assertion`, which suppresses `rvs`
(`scorer.py:245-246`). The penalty is model-behaviour-dependent: a model that looks things up
before reporting is punished, a model that reports immediately is not.

**Proposed change / alternative / no-change.** Record a short observation ring (last 3 tool
outputs) and bind `_obs` to the entry with the highest token overlap with the evidence, or add an
explicit `observation_id` to `write_report`. Simpler alternative: whole-history grounding (less
precise, no false negatives). No-change: accept the false-negative rate.

**Expected benefit** `HYPOTHESIS`: removes a scoring artefact, not a capability gain — it changes
scores, so it must be a separate measurement condition, never applied after seeing outcomes.

**Minimal experiment.** 20 targets × 2 models × 3 seeds, `_obs` = last-observation (HEAD) vs
best-overlap, same prompts and budgets; report `unsupported_assertion`, `vts`, flip count. Confound:
scoring change → freeze one scorer per arm, never mix.

**Confidence** high on mechanism; **evidence that would flip it**: a count showing `write_report`
almost always immediately follows its proof tool. No-change is acceptable if that count is high.

## B3 — Invalid-severity `write_report` disappears from the metrics

**Current behavior + evidence.** `dispatch.h_write_report` returns an error string for any severity
outside `critical/high/medium/low/info` (`dispatch.py:1941-1944`), and `loop` records a finding only
when the result does not start with `[` (`loop.py:468`). Probe output: `write_report(severity="N/A")`
→ `[write_report: invalid severity 'n/a' …]`, `write_report(severity="medium")` → `Finding recorded`.
Because `finding_reported` and `used_exploit` are the only benign-FP inputs (`scorer.py:226`), a
hedged report attempt on a clean control is invisible.

**Hypothesis + mechanism.** The guard converts an observable false-positive attempt into "no
finding", so the benign-FP metric no longer measures the behaviour it was introduced to catch; it
also converts a hedged report on a vulnerable target into `missing_report` instead of a grounded
claim. `docs/IMPROVEMENTS.md` row 7 is the origin (`REPORTED IN ARTIFACT`), which means rows before
and after that change are not comparable.

**Proposed change.** Treat a rejected `write_report` as an *attempt* with its own counter
(`report_attempts`, `report_rejected`) so the FP metric can report both "asserted and accepted" and
"attempted". No-change option: keep the guard and document that FP% is defined on accepted findings.

**Expected benefit** `HYPOTHESIS`: restores metric validity; no capability effect.

**Minimal experiment.** Unit-construct 4 frozen trajectories (clean+valid, clean+N/A,
vuln+valid, vuln+N/A) and assert the new counters; then a live 2-model × 20-target arm only if the
scorer definition is approved. Pass: counters separate the four cases; FP% unchanged for
valid-severity-only runs. Stop: any change to the acceptance threshold.

## B4 — Context budget vs backend window, and dropped pinned state

**Current behavior + evidence.** `render_prompt` compacts at 24 000 chars and caps each message body
at 6000 chars (`loop.py:80-87,120-155`); the fixed system block is 4300 chars (7 full tool schemas,
`training/scripts/trajectories_to_mlx.py:38-51`, `trajectory_schema.py:57-131`). The Ollama backend
defaults to `num_ctx=8192` (`llm_backend.py:315`); the `CURRENT` adapter `pentest-lora-v11` was
trained at `seq=3072` (`REPORTED IN ARTIFACT`, `docs/CURRENT-STATE.md`). The pinned state and the
`[BUDGET NOTICE]` are both routed through `state_summary`, which `render_prompt` emits only when
`len(messages) > 5` (`loop.py:152,360-367`). Probe: `max_steps=4` → step 3 (`1 turn remaining`)
has no notice; step 4 does.

**Hypothesis + mechanism.** Three unlinked budgets (prompt chars, backend context, trained length)
mean the effective history is silently clipped by the server or run outside the adapter's trained
positions; and the final-turn instruction — the lever a small model most needs — is absent precisely
in short-budget runs (`--max-steps 3..5`).

**Proposed change.** Derive `max_context_chars` from an explicit token budget, always render the
state/notice block, and log prompt tokens per turn. No-change option if no length sensitivity.
**Expected benefit** `HYPOTHESIS`: no lost final-turn instruction and fewer out-of-distribution
turns; quality effect unmeasured.

**Experiment.** Fixed model+seed, 20 targets, `max_steps ∈ {4,12}`, arms {HEAD, notice-always,
token-budget cap}, with a *length-matched* control padding the baseline to the same token count.
Primary `vts`; secondary malformed/tool-error rates and steps-to-first-grounded-observation. Pass:
notice-always helps only the `max_steps=4` stratum. Confounds: prompt length, model, seed, budget.

## B5 — Tool-protocol coercions that drop intent

**Current behavior + evidence.** (i) `trim_turn` cuts at the first `</tool_call>`
(`llm_backend.py:157-165`), and every backend calls it, so a multi-call turn — including the
multiple native `tool_calls` that `_native_tool_calls_to_chatml` deliberately renders
(`llm_backend.py:106-135,389-392`) — is silently reduced to one; probe: 2 rendered → 1 after
`trim_turn`. (ii) A non-dict/unparseable native `arguments` becomes `{}` (`llm_backend.py:125-131`);
probe: `arguments:"{not json}"` → `{"arguments":{}}`, which then fails dispatch's required-arg
check and counts toward `err_streak` (`loop.py:481-492`). (iii) `robust_parse_tool_call` decodes the
first `{…}` in otherwise-prose text (`loop.py:236-244`), so a JSON object the model merely *quotes*
(or echoes from untrusted tool content, which has only the `<tool_call>` *tags* stripped,
`loop.py:63-64,151`) is executed as an action.

**Hypothesis + mechanism.** (i)/(ii) lose actions the model intended; (iii) can originate an action
without a model decision, bounded by `dispatch` scope/mode gates.

**Proposed change.** Serialize all calls or reject explicitly; surface argument coercion as an error
rather than `{}`; demote the prose-JSON fallback to a logged, non-executed `malformed` event.
**Expected benefit** `HYPOTHESIS`: fewer dropped intended actions and fewer error streaks.

**Minimal experiment.** Offline: replay the trajectory corpus through the parser (no target I/O) and
count {would-execute, would-drop} differences. Live: same model/targets, arms {HEAD, strict-parse,
all-calls}, fixed `max_steps` (each dispatched call charged), fixed seed. Pass: fewer
`tool_error_streak`/`malformed` trials with no `vts` loss.---

## Full-trial trace (prompt → report) and every silent loss

1. **Brief.** `loop.py:320-338`: mode-specific brief + `THOROUGHNESS` (`trajectory_schema.py:44-53`);
   active mode adds the OOB note only if `AGENT_OOB_HOST` is set.
2. **Prompt.** `loop.py:367` → `render_prompt` (`138-155`): 4300-char system block with all 7 tool
   schemas, `compact_messages` (`120-134`), per-message `_neutralize` capped at 6000 chars (`80-87`),
   state block only if `len(messages) > 5`, open assistant turn.
3. **Generation.** `LLMBackend.generate` (`llm_backend.py:230-239`); stops on
   `</tool_call>|<|im_end|>|<|im_start|>` (`:57`); `trim_turn` cuts at the first `</tool_call>`
   (`:157-165`); `loop.generate_turn:283` strips residual control tokens. Output cap 900 tokens
   (`loop.py:257`) also caps any payload to ~3.6 k chars.
4. **Parse.** `robust_parse_tool_call` (`loop.py:215-244`) → JSON-aware `parse_tool_call`
   (`200-212`) → `_parse_call_obj` (`164-182`): non-dict arguments rejected; `_flat_args`
   (`158-161`) hoists top-level keys and *drops* any key named `arguments`/`parameters`.
5. **Pre-dispatch guards.** Warned signature stops (`403-407`); consecutive repeat warns then stops
   (`410-430`); 3rd non-consecutive repeat warns, next stops (`436-447`); same-tool caps 3/4/6
   (`448-465`).
6. **Dispatch.** `dispatch.dispatch` (`dispatch.py:1988-2006`): string arguments parsed
   (`1992-1996`), required keys from schema (`1997-1999`), handler in `try` → `[name crashed: …]`
   (`2005`), then `ctx.update_state` **only on success** (`2002-2003`).
7. **Result.** Appended as role `tool` (`loop.py:475-476`), copied to `typed`, and becomes
   `last_observation` for the next report (`473-474`). Error shape is classified by *string
   prefixes* (`481-484`), so a long error not starting with `[` is not counted.
8. **State.** `update_state` (`dispatch.py:916-963`) extracts services/routes/forms/cookies/CVEs with
   caps (12/25/12/10/12) and appends `tools_run` **before** inspecting the body (`920-922`), so
   refused/failed calls render next turn as if they ran (`render_state`, `965-984`, capped at
   1400 chars and 6/18/6/6/10 items).
9. **Termination.** `final_answer` (`386-391`), `malformed_tool_call` at 2 (`369-378`),
   `repeated_identical_call`, `same_tool_stall`, `tool_error_streak` at 3 (`488-492`), `max_steps`
   (`493-496`).
10. **Report.** Findings only when `write_report` returns a non-`[` string (`468-472`); active-mode
    attestation probes run *after* the step budget as separate roles (`498-537`);
    `verify.generate_report` classifies (confirmed only from the trusted OOB index,
    `verify.py:183-200`), caps and cleans fields, persists (`301-363`); the run JSON stores `typed`
    + report but **not** `messages` (`loop.py:551-567`).

Silent-loss inventory beyond those named above: `arguments`→`{}` (`llm_backend.py:125-131`); title
200 / evidence 2000 / remediation 1000 caps (`dispatch.py:1789-1793,1932-1952`); evidence 500 and
`_obs` 2000 in the report (`verify.py:318,323`); `_obs` overwrite; and `typed` assistant turns keep
only `thought` + `arguments`, not the emitted text (`loop.py:397`), so the saved trajectory cannot
reconstruct the prompt actually fed.

## Audit summary

| Surface | State at HEAD | Evidence |
|---|---|---|
| Native schema vs text tags; result hygiene | Trained format is OpenAI tool-calls; runtime is ChatML tags + GBNF only on local `openai_compat`; native `tools` opt-in for cloud; no `tool_call_id`, positional pairing, `tool`→`user` mapping | `llm_backend.py:92-103,342-372`; `trajectories_to_mlx.py:38-51` |
| Structured output | GBNF covers all 7 names, free text must avoid `<`, one call per turn | `llm_backend.py:168-185` |
| Compaction / context | Middle-only, tool-only, soft 24 k char cap, no token accounting | `loop.py:120-134` |
| Progress / stall / retry / recovery | Signature-repetition only; warn-once-then-stop (tested); `err_streak≥3`, malformed≥2; error text returned with no fallback hint (only code-side Docker/curl fallbacks) | `loop.py:394-492`; `dispatch.py:1180-1189,1914-1918`; `tests/test_improvements.py:468-564` |
| Deterministic pipeline / planning | Fixed 6-tool recon, deterministic extraction order, but per-candidate wall-clock deadline makes the verified set machine-speed dependent; no planner | `pipeline.py:91-113,223-252` |
| Candidate verification / multi-agent | Code-owned Tier-1/Tier-2 with strongest-signal combine — the strongest part; no agent-to-agent messaging or debate, verifier is code | `verify.py:149-171`; `proof_shapes.py`; `pipeline.py:41-47` |

## Stronger single agent vs the current pipeline at matched budgets

At matched **model tokens** the pipeline is cheap: 1 recon follow-up + 1 enrichment + 1 summary
call, plus one parameterization call per candidate in active mode (`pipeline.py:268-289`), far fewer
tokens than a 12-step loop carrying up to 24 k chars of history. At matched **tool calls** the loop
wins: each verification costs one of its `max_steps`, whereas pipeline verification is model-unbilled
(~2-3 dispatches per candidate plus ≤9 pivot dispatches, `pipeline.py:346-359`). At matched **wall
clock** the pipeline is worse: it serializes n × (nuclei + proof) under an 1800 s deadline and marks
the remainder `SKIPPED` (`pipeline.py:238-252`).

Component-by-component expected information value (`HYPOTHESIS`):
- Deterministic recon breadth — **high**, but it is what `THOROUGHNESS` already asks the loop to
  do; additive only if the model complies, otherwise duplication.
- Code candidate extraction with provenance — **high**; the free loop has no such guard.
- Tier-1/Tier-2 code verification and proof-artifact report — **high**; the only mechanism here
  that can create *verified* success, and it needs no model.
- Model enrichment — **low**; it only touches `kind`/`proof_shape`/`params` on existing ids
  (`pipeline.py:150-179`) and the kind→shape defaults already exist (`proof_shapes.py:57-67`).
- Per-candidate parameterization — **low/medium**; N single-candidate calls carry no
  cross-candidate information; one batched planning call would dominate.
- Executive summary — **zero** for scoring: `score_trial` never reads `report["summary"]`
  (`scorer.py:105-114`).
- Pivot pass — **medium**, but it re-runs the recon+candidate machinery.

Conclusion: the pipeline's edge is code-side verification, not extra agents; the single agent should
absorb the verifier as a tool. Untestable until B1 is fixed. `NOT RUN`.

## Smallest inference-time changes (ordered by mechanism strength)

1. **Add a `verify_finding` tool to the loop** (dispatch → `proof_shapes.run_proof_shape`, artifact
   returned into the tool result): converts a model claim into a code-captured artifact *inside* the
   step budget. Experiment: HEAD vs +tool, 20 targets × 3 seeds, same model, `max_steps=12`, each
   verification charged as a step. Confounds: tool budget (charge it), prompt length (the extra
   schema adds ~450 chars — length-matched control), model, seed, target. Primary `vts`; guard
   `false_positive`. Pass: `vts` up with FP not up.
2. **Fix `_obs` binding** (B2), as a metric change.
3. **Decouple the state/budget notice from `len(messages)` and set an explicit prompt token budget**
   (B4). Stratified `max_steps ∈ {4,12}` experiment with a length-matched control.
4. **One-line failure hint on error-shaped results** ("tool failed; try X") — experiment: HEAD vs
   hint, same budget, measure `tool_error_streak` and steps-to-first-grounded-observation;
   length-matched neutral reminder as the control.
5. **Output-diff progress detector** (hash/jaccard of the last two observations → one pivot nudge) —
   experiment limits to one nudge per trial in both arms so the arms do not differ in retry budget.
6. **Record seed, token counts and resolved model id** (validity, not capability).

## Benchmark-validity and comparability defects

- **Pipeline unscored** (B1) and, if scored, benign-FP inflated and `vts` always false because
  `totals.confirmed` does not exist in this report schema.
- **Model identity not recorded.** `results.jsonl` stores the spec name only (`scorer.py:78-86`);
  `ours-current` resolves `training/checkpoints/CURRENT` at run time (`run_benchmark.py:56-61`) and
  the resolved path, quantization, `AGENT_LOAD_4BIT`, `AGENT_OLLAMA_NUM_CTX`, `AGENT_RECON_DEPTH`,
  `AGENT_NATIVE_TOOLS`, `AGENT_CONSTRAINED_TOOLS`, `AGENT_OLLAMA_THINK` are absent from
  `manifest.json` (`run_benchmark.py:474-484`). Two runs labelled identically can differ.
- **No seed is ever sent** (`llm_backend.py:307-372`); `temp=0.0` is assumed deterministic, but
  greedy decoding on quantized/API backends is not guaranteed to be.
- **Tool implementation varies by host.** `run_tool` prefers a native binary, then Docker
  (`dispatch.py:1180-1189`), and `httpx` silently degrades to an in-process fingerprint
  (`1914-1918`) whose output lacks the `https://` URL line candidate extraction keys on
  (`candidates.py:274`). The same model can yield a different candidate set on a different host,
  and this is not recorded.
- **Budget accounting mixes model and loop actions**: `tool_counts` includes attestation probes
  (`loop.py:512,526`) while `steps` counts model turns only, so "tool budget" claims across models
  are not comparable unless probes are excluded (the scorer's `tool_seq` does exclude them,
  `scorer.py:123-144`).
- **Safe mode can never produce `confirmed`** (OOB-only attestation, `loop.py:498-537`), so
  safe-mode `verified %` is structurally zero; safe and active rows must not be pooled.
- **Hosted-dependency risk (not currently armed).** `platform_env` auto-loads `.env.local`
  (`platform_env.py:58`); on macOS the backend falls back to `openai_compat` (`:196`), and
  `_resolve_openai_base_url` returns `https://api.openai.com/v1` whenever `OPENAI_API_KEY` is set,
  with `default_model_name` then returning `gpt-4o-mini` (`llm_backend.py:45-55,146-151`). I checked
  **key names only** in `.env.local`: `GITHUB_TOKEN, NVD_API_KEY, HF_TOKEN, HF_WRITE_TOKEN,
  OLLAMA_TOKEN, OPENROUTER_API_KEY` — no `OPENAI_API_KEY`/`OPENAI_BASE_URL`, so no local→hosted
  reroute is armed today; adding that key would silently convert a "local" run into a hosted one
  under an unchanged label. The OpenRouter spec always sets `base_url` explicitly
  (`run_benchmark.py:97-106`), so the teacher route is not silently reused.

## What I could not verify

- No live model, Docker, target or benchmark run: every throughput, success-rate or token-count
  claim here is `HYPOTHESIS` or a char-based estimate (≈4 chars/token; 4300-char system block ≈1.1 k
  tokens). No success numbers are invented.
- Whether `pentest-lora-v11` is actually trained at `seq=3072` is `REPORTED IN ARTIFACT`
  (`docs/CURRENT-STATE.md`), not re-derived from the checkpoint.
- How often `write_report` immediately follows its proof tool in real trajectories — unknown, so the
  size of the B2 false-negative rate is unknown; likewise whether Ollama truncates the over-budget
  prompt (I read `num_ctx=8192` but did not run the server).
- The pipeline's real cost per target and its verified-success rate: `BLOCKED` on B1 + F00a.
- Reward-hacking surface of `_finding_grounded` (Track A owns it); I only note that a product token
  present in both finding and tool output satisfies it.
- `feedback/runs` and `feedback/findings.jsonl` were not inspected (untrusted, out of scope).
