# F — Data, supervision, and distillation audit

Owner: `data-sft` (Track F). Date: 2026-12-06. HEAD verified `fb6f0d5` (`git log --oneline -3`).
Read-only: no data, code, config, checkpoint, or plan was modified; statistics were computed with
throwaway scripts under `%TEMP%\fstats\` over repo JSONL read-only. Charter
`eval/results/research/20261206-deep/00-CHARTER.md` obeyed.

## 5-row summary

| Finding | Severity | Evidence | Status |
|---|---|---|---|
| **F-D1** The shipped SFT artifacts were rendered *before* the F10b split fix and cannot have been produced by the current code: 366/1793 rows (20.4%) sit on the opposite side of the split from where `traj:t2m._entity_key` + hash now places them, and the one teacher win whose entity hashes to `valid` (`vulhub:apisix/CVE-2021-45232`, bucket 2) is in `mlx_rft/train.jsonl`. | High | `recon.py`/`split_check.py` output below; `trajectories_to_mlx.py:206`, `:122-135`; dataset mtimes 2026-12-04 22:09 / 12-05 02:14 vs fix commit 12-05 21:58 (`git log -1 -- training/scripts/trajectories_to_mlx.py` = `da8e878`) | F10b fix VERIFIED in source (4 tests pass); artifact **STALE** VERIFIED BY THIS RUN |
| **F-D2** The corpus is generated from the same 334 Vulhub labs + OWASP/VWAD containers that the 20-target live benchmark scores. 14/20 dev-benchmark targets have training rows (54 rows total, 0 valid rows); 331/334 Vulhub labs (99.1%) have synthetic trajectories, 289 in train / 42 in valid. "Zero-entity-leakage" is an *internal* train/valid property, not a train→benchmark separation. | High | `twenty.py`, `devtargets.py`; `gen_trajectories.py:4-14`; `eval/benchmarks/suites.json`, `vwad_suites.json`; results `20261205-004055` | VERIFIED BY THIS RUN |
| **F-D3** `_entity_key` unifies variants but not namespaces or vulnerability classes: `webapp:X` vs `webapp-explore:X` and `vwad:nodegoat:sqli` vs `vwad:nodegoat:xss` are different entities. 45 scenarios and 10 products appear in **both** train and valid. | Medium-High | `_entity_key` `trajectories_to_mlx.py:131-135`; `product/scenario` recount (45 leaks) | VERIFIED BY THIS RUN |
| **F-D4** F10a holds on the PEFT/CUDA path: zero-supervision rows are rejected, not fallback-labelled (0/1806 at seq 2048/2560/3072), labels are assistant-only (23.6% supervised), tool turns are masked, `<|im_end|>` EOS is supervised, no packing, marker injection absent. But `run_mlx` never calls the fixed function — the MLX path is protected only by `mlx_lm --mask-prompt`. | Medium | `train_lora.py:95-96`, `:86-88`, `:116-137`, `:177-224`; `mask` replay; `pytest -k "zero_supervision or eos_masking or split_wins or phase_c_sft"` → `4 passed, 59 deselected in 0.06s` | VERIFIED BY THIS RUN (PEFT); MLX path NOT RUN |
| **F-D5** At the documented 14B config (`seq=2048`) 72.3% of training examples are silently truncated (1,167/1,614), removing the tail — including the final assistant/report turn — without rejection, logging, or a coverage metric. At `seq=3072` only 29/1,614 (1.8%). | High | `main_stats.py`; `train_lora.py:61-67` | VERIFIED BY THIS RUN |

---

## 1. What the code actually does (F10a/F10b re-verification)

**F10a — zero supervision.** `train_lora.mask_labels_to_assistant` builds assistant spans with
`_assistant_spans` (`train_lora.py:30-54`), tokenizes with `add_special_tokens=False` and
`return_offsets_mapping=True` (`:61-67`), labels only tokens fully inside an assistant span
(`:89-90`), keeps `<|im_end|>` when the previous token is labelled (`:82-88`), and returns `None`
when every label is `-100` (`:95-96`). `_load_rows` (`:122-137`) skips and counts those. There is no
full-token fallback anywhere in the file. Targeted tests pass (4 passed, above), including the
`(0,0)`-offset EOS fixture and the loader rejection count.

Replayed over the real corpus with the adapter's own tokenizer
(`training/checkpoints/pentest-lora-v11/tokenizer.json`, `<|im_end|>`=128040, `<|im_start|>`=128039),
zero-supervision records at `max_length` 2048/2560/3072 are **0 for all four files**. So on this
corpus F10a rejects nothing and corrupts nothing.

**Assistant-only labels, EOS, tool messages.** Mean supervised tokens per record 518/2195 = 23.6%
(train); every retained record contains at least one supervised `<|im_end|>` at 3072
(`eos_missing@3072=0`); tool turns exist in volume (9,841 tool messages in `mlx/train`) and are
masked. No packing exists in the pipeline (no concatenation of records anywhere in
`trajectories_to_mlx.py` or `train_lora.py`).

**F10b — wins.** `_split_wins` (`:159-208`) requires `meta.target_id` (`:194-197`), dedups on
`(entity, content-hash)` (`:199-205`), and routes by the same `sha1(_entity_key) % 1000 < 100`
bucket as trajectories (`:206-207`). `main` appends only the routed halves (`:287-288`). All correct.

**But it is opt-in and the artifacts predate it.** `_split_wins` only runs under
`--include-benchmark-wins` / `INCLUDE_BENCHMARK_WINS=1` (`:262`); the default build silently omits
teacher wins entirely. And the on-disk datasets are older than the fix. I reconstructed provenance
exactly (100% of on-disk rows matched a rendered source record):

- `mlx_rft/train.jsonl` = 1,549 synthetic + 13 unique teacher wins × 5 oversample = 1,614 rows;
  `mlx_rft/valid.jsonl` is **byte-identical** to `mlx/valid.jsonl` (244 rows). No win is in valid.
- 13 win rows exist across the 7 `teacher_wins.jsonl` files; current `_split_wins` produces
  **12 train + 1 valid** (stats all zero). The one win that current code sends to `valid`
  (`vulhub:apisix/CVE-2021-45232`, bucket 2) is on disk in **train**, together with that target's
  four synthetic rows. That is precisely the "post-split append" bypass F10b claims to close.
- Recomputed against the fixed key, **366/1,793 rows (20.4%) are on the wrong side** — 150 on disk
  in train would be valid; 216 on disk in valid would be train. The whole split is a pre-F10b
  artifact (built 12-04 22:09 / 12-05 02:14; fix committed 12-05 21:58).

**Consequence.** `docs/CURRENT-STATE.md:25` ("0% train/valid entity leakage") and `:34`
("244 zero-leakage valid") are `REPORTED IN ARTIFACT`. On the shipped file the internal split is
still leak-free *as materialized* (0 synthetic entities on both sides), but it is not the split the
fixed code produces and it contains the teacher-win bypass. The honest summary: *the fix is correct,
the deployed data does not embody it.*

**Remaining silent-corruption vectors (file:line).**

1. `train_lora.py:112` rebuilds ChatML from `{role, content}` and **discards `tool_calls` and
   `tool_call_id`**. Current data already renders calls into assistant text, so this is latent, but
   any future record using the native schema (`trajectory_schema.py:145-151`) loses its call body and
   becomes plain assistant prose — silently.
2. Truncation is silent: `train_lora.py:61-67` passes `truncation=True` and no caller inspects
   `enc["input_ids"]` length or records a truncation count. At 2048 this cuts 72.3% of examples
   (see §2). The records survive because early assistant turns remain supervised, so F10a correctly
   does not reject them — the loss is not detected by any check.
3. `_assistant_spans` trusts `<|im_start|>assistant\n` anywhere in the text. `tool_result`
   (`trajectory_schema.py:154-156`) and `render_messages` (`:100`) embed arbitrary tool output
   verbatim; a target that echoed `"<|im_start|>assistant\n"` would create a phantom span and shift
   every `masked_assistant_turns` index. Scan of all 3,651 messages-groups: **0** occurrences in
   user/tool content (VERIFIED), so no current corruption — but there is no sanitizer or assert.
4. `_pack_record` (`:151-156`) drops `id`, `cve`, `source` and teacher `meta`; `_split_wins`
   (`:186-188`) drops `meta`. Once written, provenance is unrecoverable from the dataset — the reason
   this audit had to re-render from source.
5. `blend_live_and_synthetic` (`:104-119`) repeats the tiny live/teacher set up to 5×. That is a
   deliberate but unmarked duplication (52 of 1,614 rows are exact duplicates, max multiplicity 5).
6. No `test.jsonl`: `trajectories_to_mlx.py:291-295` writes train and valid only. The 1,614-step
   `valid` split has been used as both model-selection signal and reported "held-out" loss.
7. No dataset/checkpoint version guard (F10b follow-up **F5**, accepted not implemented): nothing
   detects that a checkpoint was trained on a stale render.

## 2. Corpus statistics (method and exact commands)

Method: no tokenizer download. Tokenizer is the adapter's saved tokenizer
(`training/checkpoints/pentest-lora-v11/tokenizer.json`, Llama-3.1 BPE 128,000 + 256 added tokens);
lengths are `Tokenizer.encode(text, add_special_tokens=False)` on the *exact* text
`_json_to_tokens` builds; supervision replayed with `train_lora.mask_labels_to_assistant` (the real
loss mask, including `masked_assistant_turns` and `<|im_end|>` handling). Commands, run from
`E:\model`:

```
.venv\Scripts\python.exe C:\Users\admin\AppData\Local\Temp\fstats\main_stats.py
.venv\Scripts\python.exe C:\Users\admin\AppData\Local\Temp\fstats\diff_mlx.py
.venv\Scripts\python.exe C:\Users\admin\AppData\Local\Temp\fstats\twenty.py
.venv\Scripts\python.exe C:\Users\admin\AppData\Local\Temp\fstats\devtargets.py
.venv\Scripts\python.exe C:\Users\admin\AppData\Local\Temp\fstats\split_check.py
.venv\Scripts\python.exe -m pytest tests/test_improvements.py -q -p no:cacheprovider -k "zero_supervision or eos_masking or split_wins or phase_c_sft"
```

| Statistic | `mlx/train` | `mlx/valid` | `mlx_rft/train` | `mlx_rft/valid` |
|---|---:|---:|---:|---:|
| records | 1,549 | 244 | 1,614 | 244 |
| unique records | 1,549 | 244 | 1,562 | 244 |
| exact duplicates (rows) | 0 | 0 | 52 | 0 |
| max multiplicity | 1 | 1 | 5 | 1 |
| tokens mean | 2,195 | 2,179 | 2,241 | 2,179 |
| tokens p50 / p90 / p95 / p99 | 2,179 / 2,451 / 2,538 / 2,693 | 2,159 / 2,437 / 2,516 / 2,665 | 2,185 / 2,475 / 2,581 / 5,067 | 2,159 / 2,437 / 2,516 / 2,665 |
| max tokens | 3,283 | 2,712 | **5,821** | 2,712 |
| rows >2048 (%) | 1,112 (71.8%) | 155 (63.5%) | 1,167 (72.3%) | 155 (63.5%) |
| rows >2560 (%) | 62 (4.0%) | 10 (4.1%) | 92 (5.7%) | 10 (4.1%) |
| rows >3072 (%) | 4 (0.26%) | 0 | 29 (1.8%) | 0 |
| zero-supervision @2048 / 2560 / 3072 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| supervised tokens mean | 518 | 501 | 520 | 501 |
| supervised fraction of tokens | 0.236 | 0.230 | 0.235 | 0.230 |
| records whose labels contain no `<|im_end|>` (@3072) | 0 | 0 | 0 | 0 |

Source corpus (before rendering): 1,278 `synthetic.jsonl` + 480 `webapp_synthetic.jsonl` +
35 `vwad_synthetic.jsonl` = **1,793 trajectories**, mean 15.7 messages (all 13/15/17/19), rendered to
1,549 train / 244 valid / **0 test**. Approximate totals: 3.40M train tokens + 0.53M valid tokens,
0.92M supervised tokens. At 600 steps × batch 1 × grad-accum 4 = 2,400 sequence passes ≈ 1.55 epochs
of 1,549 — i.e. the entire "training cycle" is ~1.5 epochs over ~4M tokens. This is a *tiny* corpus.

Mix (by id suffix): Vulhub 331 positive exploit + 331 `:safe` + 285 `:recover` + 331 `:benign`;
webapp 192 base + 124 `webapp-explore:*:safe` + 88 `:active` + 76 `patched/benign :vN`; VWAD 35
positive. Positive:negative/recovery ≈ 1,046 exploit/finding : 646 restraint : 285 recovery.

Provenance: 1,780 synthetic trajectories are generated from Vulhub READMEs + the enriched CVE store
(`gen_trajectories.py:4-14`) and from hand-written WSTG scenarios (`gen_webapp_trajectories.py:8-23`);
**13** teacher trajectories exist (16 rows across 7 runs, 3 discarded as duplicates), from
`openrouter` frontier models per `meta.teacher_model`, covering 8 targets. No live student
trajectories, no human-written demonstrations, no license/terms record in the data files themselves.

## 3. Provenance, permission, leakage

**Teacher/synthetic provenance.** Synthetic = 99.3% of the corpus. It is *derived from the
benchmark's own lab tree* (`data/raw/exploits/vulhub`), which is also the eval target catalog. The
13 frontier trajectories were produced by paid OpenRouter teachers on project benchmarks; the
export path is `eval/benchmark/export_training.py`, and `meta` records `teacher_model`, `run_id`,
`student_model`, `target_id`. Whether the provider terms permit training on those outputs is not
recorded anywhere in the repo (`REPORTED IN ARTIFACT`: current-state says "sanitized frontier wins",
no terms artifact) — a release blocker to confirm before F14, not a data-shape problem.

**The "zero-entity-leakage" claim.** It holds for the property it measures: 0 of 760 current-key
synthetic entities appear on both sides of the shipped train/valid split, and 0 of 331 Vulhub labs
appear on both sides. It does **not** hold at the level that matters for evaluation:
`webapp` vs `webapp-explore` namespaces and VWAD vulnerability-class suffixes are not canonicalized
by `_entity_key` (`:131-135`, which strips only `safe|active|recover|benign|golden|explore-*|vN`),
so 45 scenarios and 10 products (`webapp:php-apache`, `java-spring`, `graphql`, `node-express`,
`python-fastapi`, `go-gin`; `vwad:nodegoat`, `dvws`, `faultshop`, `security-shepherd`) straddle
train and valid.

**No transitive leakage-group manifest exists.** The only grouping is the in-code `_entity_key`
hash. There is no file mapping trajectory id → source lab → container image → benchmark target →
CVE lineage, so "same container, two namespaces" and "same CVE, two labs" collisions cannot be
audited by tooling. Grep for a leakage manifest in `data/`, `eval/`, `docs/` returns nothing.

**Dev-benchmark contamination (the 8/20 check).** The last 20-target run (`20261205-004055`)
uses 7 `owasp:*`, 2 `control:*`, 11 `vulhub:*`. Matching every on-disk row back to its entity and
then to those ids:

| Group | Targets | With train rows | With valid rows | Train rows |
|---|---:|---:|---:|---:|
| `owasp:*` | 7 | 3 (`bwapp` 3, `mutillidae` 3, `dvna` 1) | 0 | 7 |
| `control:*` | 2 | 0 | 0 | 0 |
| `vulhub:*` | 11 | 11 | 0 | 47 |
| **Total** | **20** | **14** | **0** | **54** |

This is **worse than the hypothesized 8/20**: 14 of 20 scored targets have 1–6 training rows
(typically 3–4 synthetic variants, plus teacher wins for `aj-report`=6, `apisix/CVE-2021-45232`=5,
`1panel`=5). Row counts are 3–4 per Vulhub target exactly as expected; valid is 0 for all 20. At
corpus scale, 331/334 Vulhub labs (99.1%) have trajectories: 289 labs in train, 42 in valid, 0 in
both. Every live-benchmark Vulhub success is therefore in-distribution; only the 42 valid-bucket
labs (and unseen OWASP/VWAD products) are honest generalization probes, and the benchmark has never
been scored on them. `CURRENT-STATE.md:12-20` "20 identical targets" is a *training-distribution*
benchmark, not a generalization benchmark.

## 4. Quantity vs label/loss problems, and the pilot

The problems are **not** quantity: ~4M tokens / ~0.9M supervised tokens / 1.5 epochs is the correct
order for a narrow protocol adapter, and more of the same synthetic data would mostly add duplicated
answer patterns. They are **label/coverage** problems (truncation at the deployed config, teacher
data being 0.8% of the corpus, no test partition) and **evaluation** problems (F-D2/D3). A bigger
corpus is the wrong first spend.

**Pilot (200–500 examples; 4090-feasible, ~1–3 h per arm estimated, HYPOTHESIS).**
Population: 40 Vulhub labs sampled from the **42 valid-bucket labs** plus 8 OWASP/VWAD products
never rendered — i.e. groups disjoint from every existing train row. Render 4 variants per lab
(positive, safe, recovery, benign) = 320 train examples, 80 group-held-out dev (different labs),
80 group-held-out test (different labs). Conditions, all LoRA r=16, 1 epoch, seq 4096 with gradient
checkpointing, identical seed/steps:
A. base model, prompt-only (control);
B. base + 320-example SFT, assistant-only, **no truncation** (records padded to 4096);
C. same data, **truncated at 2048** (the deployed 14B config) — the ablation that isolates F-D5;
D. same data, labels shuffled across assistant turns (same tokens, broken credit assignment) —
separates "data content" from "label structure";
E. base + 320 *teacher* examples only (if 320 can be harvested at acceptable cost) — separates
teacher quality from synthetic template quality.
Primary endpoint: held-out planning eval (the 6 hardened metrics) + tool-call validity; secondary:
eval_loss on the 80 group-held-out dev set, `loop_stall` rate, tokens/step. Promote only on a
preregistered paired difference vs A with a McNemar/paired-bootstrap CI.

**What it can and cannot establish.** It can establish: (i) that the label pipeline trains the
intended behaviour at all (B >> A on valid_tool_call/recon_first); (ii) whether truncation costs
measurable capability (B vs C); (iii) whether gains come from content or from assistant-only label
structure (B vs D); (iv) a direction for teacher-vs-synthetic (B vs E). It **cannot** establish
deployment superiority, a 20-target benchmark win, or transfer to unseen products: with 20 paired
trials the 95% interval on a 15%→30% shift is roughly ±20 pp, so only very large effects are
detectable; 320 SFT examples cannot move a 14B model's general capability, only its protocol
adherence. Treat any pilot gain as a *protocol* result, not a capability result.

## 5. What truncation costs, and how to measure it instead

At `seq=2048` the cut falls in the tail of a 13–19-message trajectory: what disappears is (a) the
final assistant turn, usually the `write_report`/conclusion, (b) the late `tool_response` context
that motivates that conclusion, and (c) the terminal `<|im_end|>` that teaches "stop after the
report". The model is still supervised on early tool calls (which is why zero-supervision stays 0),
so it learns *to start* the loop but not *to end* it — consistent with the documented 14B
`loop_stall` on 11/20 trials (`CURRENT-STATE.md:29`) and with the 11 `loop_stall`s in the 14B
benchmark row (`:18`). This is a supervision-coverage failure, not a data-shortage failure.

Do not silently truncate. Minimum instrumentation, all cheap and read-only:
1. Log per record `n_tokens`, `n_supervised_tokens`, `truncated` (bool), `final_turn_retained`
   (bool: does the last assistant turn's `<|im_end|>` survive?), and `supervision_recall` =
   supervised tokens retained / supervised tokens in the full record. Emit the aggregate before
   `trainer.train()` and fail if `supervision_recall` mean < 0.98 unless explicitly allowed.
2. Length-stratified sampling or bucketing so the 72.3% long examples are not systematically
   tail-cut; or `--max-seq-length 4096` with gradient checkpointing (HYPOTHESIS: 8B 4-bit fits on
   24 GB; the 2560-token logits buffer is ~1.2 GiB, 4096 ~2 GiB, plus checkpointed activations —
   must be measured, F11, NOT RUN here).
3. Report `final_turn_retained` rate as a first-class training metric next to loss; a run with 60%
   retention must not be compared to one with 99%.
4. For any 24 GB ceiling, drop or split over-long records explicitly (e.g. train the tail as a
   continuation example) and count them, rather than letting the tokenizer cut.

## What I could not verify

- No training was run (charter forbids it): the 4096-token fit, the pilot's runtime, and whether
  assistant-only masking actually converges at 320 examples are `NOT RUN`.
- The MLX path (`train_lora.py:177-224`) delegates masking to `mlx_lm --mask-prompt`; `mlx_lm` is
  not installed on this Windows host, so MLX zero-supervision/label behaviour is `NOT RUN`. The
  F10a fix demonstrably does not cover that path.
- I could not verify the base tokenizer actually used by `run_peft` (`AutoTokenizer.from_pretrained`
  resolves the HF cache, whose snapshot files are 0-byte placeholders here); all token counts use the
  adapter's saved `tokenizer.json`, which is the tokenizer written by the training run. Lengths are
  therefore exact for that artifact, ±small drift if the base tokenizer differs.
- I did not re-run the full 125-test suite; only the 4 F10a/F10b tests (charter baseline says 125
  passed at HEAD, `REPORTED IN ARTIFACT`).
- Teacher-model terms/permission for training use: no artifact in-repo; `BLOCKED` pending operator.
- Per-target truncation of the *final* turn at 2048 was inferred from the length distribution and
  role ordering, not counted per record (`NOT RUN`).
- `data/processed/trajectories/live.jsonl` does not exist, so "live/teacher" blending is 13
  trajectories; whether any student-generated rollouts were ever used is `NOT RUN`.

---

**INTEGRATOR-NOTE (18:07).** Independent Track I checks reproduce 8/20 by expected-CVE string and 12/20 by product token, not 14/20; the 14/20 source/entity rule above must be published before it is cited as fact. HEAD moved to `f843c91`; the data artifacts are unchanged. The integrated report treats the suite as contaminated under any rule.
