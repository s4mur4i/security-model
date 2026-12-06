# TEACHER-rights: teacher-output usage rights and a versioned re-split proposal (v4)

**Status:** PROPOSAL, awaiting an operator/legal decision. Offline, read-only investigation, 2026-12-06.

**Scope and limits:**
- Nothing outside `eval/results/improvement/TEACHER-rights/` was written.
- No training was run, and nothing was committed.
- **This is not legal advice.** Section 2 collects evidence and flags items for an operator/legal decision.

**Files in this directory:**
- `inventory.py` is a read-only scan. It writes `inventory.json` (inventory v2) and `checkpoint-labels.proposed.json`, a sidecar that is **proposed only, never applied**.
  - `inventory.json` records the generator sha256, the sha256 of every artifact, a per-record ledger and adapter digests.
  - The sidecar holds proposed labels, keyed by checkpoint, together with each checkpoint's `adapter_model.safetensors` sha256.
- `resplit.py` (v4) produces the versioned re-split. It runs as a dry run by default.
  - `--write` exclusively reserves `out/<version>/` and writes the data files into it.
  - It writes `MANIFEST.json.partial`, fsyncs it, and renames it to `MANIFEST.json`. That rename is the commit marker. A version directory without `MANIFEST.json` is incomplete and must be ignored.
- `out/mlx_rft_v2_no_teacher/` holds `train.jsonl`, `valid.jsonl` and `MANIFEST.json`. It is the materialized output of the proposed version. Its `MANIFEST.script_sha256` matches `resplit.py` v4.
- `critic-prompt.md` and `review-gpt6.2astra-v*.md` hold the independent review.
- `teacher_resplit.py` came from an earlier, failed attempt (mtime 22:06). It is **superseded and not used**. It names output paths under `data/processed/`, so **do not run it**. The operator may delete it.

## 1. Inventory (verified by `inventory.py` -> `inventory.json`)

Row identity is the message hash: sha256 of `json.dumps(messages, sort_keys=True, ensure_ascii=False)`. All counts are multiset counts.

| Fact | Value |
|---|---|
| `data/processed/mlx/train.jsonl` | 1549 rows, sha256 `cf0ba007…22a7` |
| `data/processed/mlx_rft/train.jsonl` | 1614 rows, sha256 `2a2e0be2…c3e8`. This equals the F00-pinned value in `F00-offline/leakage/manifest.json`. |
| `mlx_rft/train` minus `mlx/train` | **65 rows = 13 unique wins × 5**. All 65 match a `teacher_wins.jsonl` record. **0 unattributed.** |
| Position of the teacher rows | Lines **1550–1614** of `mlx_rft/train`, in a 13-win cycle repeated 5 times. Each win's 5 line numbers are in `inventory.json` under `teacher_wins[].mlx_rft_train_line_numbers`. Lines 1–1549 are byte-identical to `mlx/train`. |
| `mlx_rft/valid` vs `mlx/valid` | Byte-identical: 244 rows, `49e814ca…0168`. **0 rows in either valid file match a benchmark teacher-win message hash.** All 244 rows match a synthetic source exactly when re-rendered. |
| Teacher rows in `mlx/train` and `mlx/valid` | 0 and 0 |
| Producer | `training/scripts/trajectories_to_mlx.py --include-benchmark-wins`. `_split_wins` reads `benchmark_*/teacher_wins.jsonl`, and `blend_live_and_synthetic` applies the ×5 cap. `resplit.py` re-derives the 1550–1614 sequence from the order of the wins files. The wins themselves are exported by `eval/benchmark/export_training.py`. |

### 1.1 Teacher wins consumed by `mlx_rft/train` (13 unique, ×5 each)

| run_id (benchmark_*) | teacher_model (`meta.teacher_model`) | backend / model id (run manifest) | target_id | rows |
|---|---|---|---|---|
| 20261129-153221 | ollama-qwen2.5-coder_14b | ollama `qwen2.5-coder:14b` (local) | owasp:bwapp | 5 |
| 20261129-153221 | ollama-qwen3_14b | ollama `qwen3:14b` (local) | owasp:mutillidae | 5 |
| 20261129-153221 | ollama-qwen3_14b | ollama `qwen3:14b` | vulhub:aj-report/CNVD-2024-15077 | 5 |
| 20261201-213805 | ollama-qwen3_14b | ollama `qwen3:14b` | vulhub:adminer/CVE-2021-43008 | 5 |
| 20261202-213106 | ollama-qwen2.5-coder_14b | ollama `qwen2.5-coder:14b` | owasp:bwapp | 5 |
| 20261202-213106 | ollama-qwen3_14b | ollama `qwen3:14b` | owasp:dvna | 5 |
| 20261202-213106 | ollama-qwen3_14b | ollama `qwen3:14b` | vulhub:1panel/CVE-2024-39907 | 5 |
| 20261204-235941 | ollama-pentest-v7 | ollama `pentest-v7`: our LoRA on **NousResearch/Hermes-3-Llama-3.1-8B** | owasp:mutillidae | 5 |
| 20261204-235941 | openrouter-qwen_qwen3-coder | openai_compat `qwen/qwen3-coder` via `https://openrouter.ai/api/v1` | vulhub:aj-report/CNVD-2024-15077 | 5 |
| 20261205-004055 | openrouter-openai_gpt-4.1-mini | openai_compat `openai/gpt-4.1-mini` via OpenRouter | owasp:bwapp | 5 |
| 20261205-004055 | openrouter-openai_gpt-4.1-mini | same | vulhub:adminer/CVE-2021-21311 | 5 |
| 20261205-004055 | openrouter-qwen_qwen3-coder | `qwen/qwen3-coder` via OpenRouter | owasp:mutillidae | 5 |
| 20261205-004055 | openrouter-qwen_qwen3-coder | same | vulhub:apisix/CVE-2021-45232 | 5 |

**Rows per teacher in `mlx_rft/train`:**
- qwen3:14b: 25
- qwen2.5-coder:14b: 10
- qwen/qwen3-coder: 15
- openai/gpt-4.1-mini: 10
- pentest-v7: 5

Every one of these wins has `meta.source` = `benchmark-teacher-win`.

### 1.2 Other teacher-derived artifacts (no direct match in any current split; historical use unknown where stated)

Each record in `inventory.json` has a `consumption` field. The values distinguish "consumed", "no direct match" and "use unknown".

**Preference pairs: `benchmark_*/preference_pairs.jsonl`**
- There are **13 DPO pairs**: 3, 1, 3, 2 and 4 across the five runs above.
- Each pair is recorded with its line, target, `chosen_model`, `rejected_model`, `prompt_sha256`, `chosen_sha256`, `rejected_sha256` and `record_sha256`. The `chosen_model` values equal the wins' teachers.
- The pairs have **no direct match in any `mlx*` split**. The schemas differ, so this does not exclude a transformed reuse.
- A substring probe searched for each `chosen` text in every message of every `mlx*` split. It found **0 hits across 183 pairs** (these 13 plus the 170 replay pairs).
- A possible consumer is `train_lora.py --dpo` (`scripts/run_phase.py:233`, `scripts/phase8_feedback.sh:51`, `commands.md:87`). **Actual use is UNKNOWN** because no training log exists.

**Hard cases: `benchmark_*/hard_cases.jsonl`**
- There are 8 non-empty files with **88 records** in total. The replay export adds 170 more.
- They hold student-failure metadata only (target ids and `solved_by_other_models` names). They contain **no teacher text**.
- Each record is listed per run, line, target and student in `inventory.json`. This includes the replay `hard_cases.jsonl`.

**Replay export: `eval/results/benchmarks/20261128-104158-replay/exported_training/`**
- The run's `created_at` is 2026-11-28T07:42Z. It contains `teacher_wins.jsonl` (170 records) and `preference_pairs.jsonl` (170 records).
- The teacher is `ours-pentest-lora` (163 records) or `ours-current` (7). Both are aliases of `checkpoints/CURRENT` at that time.
- That adapter predates every surviving checkpoint. The earliest surviving one is v4, with mtime 11-28 13:36 local.
- Its base is **probably** Hermes-3-Llama-3.1-8B, for two reasons: the run's baseline is `baseline-hermes3-base`, and every surviving 8B adapter has that base. This is **unverified**; see `replay_alias_note` in `inventory.json`.
- The wins use the legacy **text-only** format. They therefore match 0 rows in the `mlx*` splits, which are in messages format.
- They may have been the DPO input for `pentest-lora-v5-dpo`. This is **unknown**.

**Excluded from scope**
- Runs 20261129-094030, -095333 and -110312 have empty `teacher_wins` and `preference_pairs` files (0 rows).
- The synthetic sources (`synthetic.jsonl`, `webapp_synthetic.jsonl`, `vwad_synthetic.jsonl`) come from the template generators `training/scripts/gen_*trajectories*.py`. A grep of those scripts finds no LLM client, so the sources are **not teacher-derived**.
- The copies under `.state/tmp/pytest-*` are test fixtures.

**Ollama tag ids observed today with `ollama list`:**

| tag | id |
|---|---|
| `qwen3:14b` | `bdbd181c33f2` |
| `qwen2.5-coder:14b` | `9ec8897f747e` |
| `pentest-v7` | `66e9dea66c1a` |
| `pentest-hermes4-14b` | `f0fed0ea332a` |
| `pentest-v11` | `3f1fa5775133` |

The license header shown by `ollama show <tag> --license` for both Qwen tags is "Apache License Version 2.0". It is **not proven** that the same tag ids were served on the run dates.

### 1.3 Checkpoints and teacher exposure

The host time zone is **Europe/Istanbul (UTC+03:00)**. Dates in the table are local mtimes; the UTC values are in `inventory.json`.

Two UTC comparisons matter here:
- v11 is 2026-12-04T20:48:19Z and `merged-v11` is 20:59:00Z. Both precede the first hosted-run start at 20:59:41Z.
- `mlx_rft` is 23:14:37Z, which is later than both hosted-run starts.

The hosted-API teacher runs have these `created_at` values:
- 20261204-235941: 2026-12-04T20:59:41Z
- 20261205-004055: 2026-12-04T22:05:12Z

Lineage below comes from the documents and mtime ordering. It is **not cryptographic proof** of the training inputs.

| checkpoint | base (`adapter_config.json`) | training data (evidence) | teacher exposure |
|---|---|---|---|
| `hermes4-14b-v1` (12-05 04:55) | NousResearch/Hermes-4-14B | `mlx_rft` (docs/archive/CURRENT-STATE-2026-12-05.md L126-131; the `mlx_rft` mtime 02:14 is earlier than the checkpoint) | **All 65 rows**: gpt-4.1-mini, qwen3-coder (OpenRouter; serving provider unknown), pentest-v7 output (Llama-3.1-derived), qwen3 and qwen2.5-coder |
| `merged-hermes4-14b-v1`, Ollama `pentest-hermes4-14b` (`f0fed0ea332a`) | merge / GGUF of the above | inherited (doc L130-131) | same as above |
| `pentest-lora-v11` (CURRENT, 12-04 23:48), `merged-v11`, Ollama `pentest-v11` | Hermes-3-Llama-3.1-8B | `mlx` (doc L119-125; the `mlx` mtime 12-04 22:09 is earlier than the checkpoint) | **0 known win hashes in the inspected `mlx` snapshot**. The v11 mtime predates both hosted-API run starts. |
| `pentest-lora-v5-dpo` (11-29 11:29), `-v6-dpo` (11-29 20:09) | Hermes-3-Llama-3.1-8B | DPO on the pairs that existed then (v6-dpo used "7 pairs", per archive L140) | **Unknown inputs.** By date, only local teachers and our own adapters existed. |
| `pentest-lora-v4…v10`, `merged-v6…v9`, Ollama `pentest-v6`, `-v7`, `-v8` | Hermes-3-Llama-3.1-8B | historical `mlx` builds, not preserved | Local-teacher exposure is unknown. The latest of them (v10, 12-03 22:59) predates the first hosted-API run. |

The whole 8B line is itself a Llama 3.1 derivative. If any of these models is distributed, the Llama license terms for derivatives are a separate review item, whatever the model's teacher exposure. No legal conclusion is drawn here.

Discovery scope:
- I searched the repo for `teacher_wins`, `preference_pairs`, `hard_cases`, `*dpo*` and `*pref*` jsonl files, excluding `.venv`, `node_modules` and `.git`.
- No `data/processed/trajectories/live.jsonl` exists.

## 2. Rights evidence (fetched 2026-12-06)

Each classification is an evidence flag, not a legal conclusion. Two uses are assessed:
- **(a)** internal, research-only training
- **(b)** a distributed or made-available model

| teacher | governing terms | key clause (brief quote) | (a) research-only | (b) distributed |
|---|---|---|---|---|
| **openai/gpt-4.1-mini** via OpenRouter (10 rows) | **Contract:** OpenRouter ToS §5.1 requires compliance with the "Model Terms" of each model (it lists them). Here those would be OpenAI's terms. Which exact OpenAI document governs a call routed through OpenRouter was **not established**. **Candidates:** the OpenAI Services Agreement (effective 2026-01-01) and the Usage Policies (effective **2026-11-20**). The wins were generated after 2026-11-20 (run start 2026-12-04T22:05Z). | **OSA §3.3(e), via secondary sources:** the customer will not "except for a Permitted Exception, use Output to develop artificial intelligence models that compete with OpenAI's products and services". **OpenAI's summary of the 2026-11-20 policy update:** "Clarified our existing restrictions on using OpenAI models and outputs to train models intended as alternatives to or substitutes for OpenAI models or services". | **UNCLEAR.** No research carve-out was verified. The answer depends on whether this counts as "compete"/"substitute", and on the "Permitted Exception" definition, which was not retrieved. | **UNCLEAR, with a potential restriction.** The restriction would apply if the competition/substitute condition applies and no exception does. It is triggered by competition, not by distribution as such. |
| **qwen/qwen3-coder** via OpenRouter (15 rows) | **Weights:** Qwen3-Coder-480B-A35B-Instruct is **Apache-2.0**. **Serving:** the provider that served these calls **was not logged** in the manifests or results. The endpoints listed *today* are DeepInfra and Venice; they are **hypothetical** for the run dates. | **OpenRouter §5.1:** "You are solely responsible for reviewing the Model Terms … and for determining whether the applicable Model Terms allow you … to access and use the Service, Inputs, and Outputs as you intend." This is a responsibility clause; it does not name the contract. **DeepInfra (if it was the provider):** no use of the Services "in any manner that is competitive with any business of Provider". **Venice:** reportedly "solely for your personal, non-commercial use" (secondary source). | **UNCLEAR** | **UNCLEAR** |
| **ollama-pentest-v7** (5 rows; replay aliases `ours-pentest-lora`/`ours-current` would fall under the same license, but they are **UNCLEAR / UNCLEAR** until the adapter is identified) | Our own LoRA on Hermes-3-Llama-3.1-8B (HF card `license: llama3`, base `meta-llama/Llama-3.1-8B`). Its outputs fall under the **Llama 3.1 Community License** as "outputs or results of the Llama Materials". | **§1.a, grant:** "to use, reproduce, distribute, copy, create derivative works of, and make modifications to the Llama Materials". **§1.b.i, outputs:** "If you use the Llama Materials or any outputs or results of the Llama Materials to create, train, fine tune, or otherwise improve an AI model, which is distributed or made available, you shall also include 'Llama' at the beginning of any such AI model name." **§1.b.iv:** the AUP is incorporated. The separate "Built with Llama" and license-copy duties in §1.b.i apply to distributing Llama Materials, derivatives of them, or products that *contain* them. They do **not** follow from output use alone. Hermes-4-14B is not Llama-based. | **UNCLEAR, pending AUP review.** No output-use restriction was identified for internal training, but the AUP is incorporated (§1.b.iv) and has not been reviewed for offensive-security use. | **RESTRICTED (conditional evidence flag).** If §1.b.i applies, a distributed or made-available model would need "Llama" at the start of its name. |
| **qwen3:14b**, local Ollama `bdbd181c33f2` (25 rows) | Qwen/Qwen3-14B, **Apache-2.0** (HF `license:apache-2.0`). The Ollama tag also reports Apache 2.0. Inference was local, so no API terms apply. | **Apache-2.0 §2:** grants a license to "reproduce, prepare Derivative Works of, publicly display, publicly perform, sublicense, and distribute the Work". The reviewed license contains **no clause on the use of outputs**. Silence is not treated as an affirmative grant for outputs. | **UNCLEAR** (lowest-risk class). Finding: *no output-use restriction identified in the reviewed weight license*; this is not an affirmative grant for outputs, and the run-time weight identity is still pending. | **UNCLEAR**, same finding |
| **qwen2.5-coder:14b**, local Ollama `9ec8897f747e` (10 rows) | Qwen/Qwen2.5-Coder-14B-Instruct, **Apache-2.0**. Some other Qwen2.5 sizes use non-Apache licenses, so the size matters. | same as above | **UNCLEAR** (lowest-risk class; same finding) | **UNCLEAR** (same finding) |

**Not used as teachers, so not assessed:** Anthropic, Google, DeepSeek, and hosted Meta APIs. None appears in any `eval/results/benchmarks/*/manifest.json`. The replay-export teachers (probably Llama-derived) have no direct match in any current split and are **UNCLEAR / UNCLEAR**.

**Sources** (P = primary, S = secondary):
- **OpenAI Services Agreement** (P): https://openai.com/policies/business-terms/, which redirects to `/policies/services-agreement/` (effective 2026-01-01; the fetch was truncated before §3). PDF: https://cdn.openai.com/osa/openai-services-agreement.pdf
  - The §3.3(e) wording is taken from S sources: [ConductAtlas CA-P-059973](https://conductatlas.com/platform/openai/openai-business-terms/provision/CA-P-059973/prohibition-on-using-output-to-develop-competing-ai-models/) and [Licenseware](https://wiki.licenseware.io/catalog/rules/openai-output-and-rate-limit-restrictions/). **Verify this wording against the PDF.**
- **OpenAI usage policies** (P): the [policy update article](https://help.openai.com/en/articles/12092907-november-2026-usage-policies-update) and the [Usage Policies, effective 2026-11-20](https://openai.com/policies/usage-policies/). The fetch was truncated before the operative clause, so the full text has **not been verified**.
- **OpenRouter** (P): the [OpenRouter ToS §5, last updated 2026-08-31](https://openrouter.ai/terms) and the [qwen3-coder endpoints, today](https://openrouter.ai/api/v1/models/qwen/qwen3-coder/endpoints).
- **DeepInfra and Venice:** [DeepInfra terms](https://deepinfra.com/terms) (P; quoted from the search excerpt), [Venice ToS](https://venice.ai/legal/tos) (P, not quoted), and the [NotHoly reading](https://notholy.com/en/blog/venice-ai-for-professional-security-work) (S).
- **Qwen** (P): the [Qwen3-Coder-480B LICENSE](https://huggingface.co/Qwen/Qwen3-Coder-480B-A35B-Instruct/blame/1fbf7bef84e009fc262a03f7cb30b2e7c32c0ed0/LICENSE) and the HF API records for [Qwen3-14B](https://huggingface.co/api/models/Qwen/Qwen3-14B) and [Qwen2.5-Coder-14B-Instruct](https://huggingface.co/api/models/Qwen/Qwen2.5-Coder-14B-Instruct).
- **Hermes and Llama:** the HF API record for [Hermes-3-Llama-3.1-8B](https://huggingface.co/api/models/NousResearch/Hermes-3-Llama-3.1-8B) (P), and the [Llama 3.1 Community License text (ScanCode mirror)](https://scancode-licensedb.aboutcode.org/llama-3.1-license-2024.html) (S mirror; the original is at github.com/meta-llama/llama-models/blob/main/models/llama3_1/LICENSE).

## 3. Re-split proposal: `mlx_rft_v2_no_teacher` (recommended), alternative `mlx_rft_v2_apache_local`

**Exclusion rule for v2_no_teacher.** Drop every `mlx_rft/train` row whose message hash equals the message hash of any record in any `data/processed/trajectories/benchmark_*/teacher_wins.jsonl`. This covers all teachers, including our own pentest-v7.

Matching is exact on the content hash, **not on the target id**:
- Synthetic (non-teacher) rows for the same targets are kept.
- Those rows are still subject to the separate F00 target-overlap issue.
- `valid` is unchanged, because it contains no teacher rows.

```
E:\model\.venv\Scripts\python.exe eval\results\improvement\TEACHER-rights\resplit.py                         # dry run (default)
E:\model\.venv\Scripts\python.exe eval\results\improvement\TEACHER-rights\resplit.py --policy apache-local   # alternative, dry run
E:\model\.venv\Scripts\python.exe eval\results\improvement\TEACHER-rights\resplit.py --write                 # materialize
```

| version | train | valid | dropped | train sha256 (pinned + gated) | valid sha256 |
|---|---|---|---|---|---|
| `mlx_rft_v2_no_teacher` (materialized) | 1614 → **1549** | 244 → 244 | 65: all 13 wins | `cf0ba0075df9dd34616f06e78628f3dc6055e2cd841dba080fad51c8397a22a7`, which is **byte-identical to `data/processed/mlx/train.jsonl`** | `49e814ca70cba2001f92d15ba6b65d0b04dff7142b256c334cd8f9d233960168` |
| `mlx_rft_v2_apache_local` (dry run only) | 1614 → 1584 | 244 → 244 | 30: gpt-4.1-mini 10, qwen3-coder 15, pentest-v7 5. Keeps 35 rows (7 wins × 5). | `caeffdcce27016388944c5d04640633c5be498397124f0a7222d6a21c2283994` | same |

`exclude:<teacher_model,…>` is also supported and rejects unknown ids. For example, `exclude:openrouter-openai_gpt-4.1-mini` keeps 1604 train rows. Output from this option is not pinned.

### Release gates in `resplit.py` v4 (exit 2 on violation)

**Pinned reviewed snapshot**
- **All 17 input paths must match exactly**, and each sha256 must equal its pinned value. These inputs are the 4 split files, 8 `teacher_wins` files, 3 synthetic sources and 2 helper sources.
- This check runs **before** any helper code is executed.
- If another session edits `trajectories_to_mlx.py`, the check fails closed. The inputs must then be re-reviewed and re-pinned.
- Row counts are pinned: 1549 (`mlx/train`), 1614 (`mlx_rft/train`) and 244 (`valid`).
- There must be exactly 13 unique wins.

**Positional structure**
- Lines 1–1549 of `mlx_rft/train` must be byte-identical to `mlx/train`.
- Lines 1550–1614 must equal the 13 × 5 cycle that `blend_live_and_synthetic()` predicts from the file order of `teacher_wins`.
- No teacher row may appear in `mlx/train`, `mlx/valid` or `mlx_rft/valid`.
- Each win must occur exactly 5 times.
- The kept tail is the original tail rows, **filtered in place** in their original order. It must equal `blend_live_and_synthetic()` over the kept wins.
- The kept and dropped counts must add up to the original tail.

**Provenance**
- Wins must have messages, `teacher_model` and `target_id`.
- One message hash must never map to two teachers or two entities.
- A synthetic source that renders identically to a teacher win is rejected as ambiguous.
- Unknown `exclude:` ids are rejected.

**Disjointness**
- Train and valid must have 0 overlap by full-row sha256 **and** by message hash.
- **Every** row must be attributed to a non-empty source entity by an **exact** re-render: `_pack_record`, then `_entity_key`. For teacher rows the entity is `_entity_key(target_id)`. Body-only matching was removed.
- Result: 1549 + 244 rows matched exactly, with 665 train and 95 valid entities and **0** entity overlap.
- Not checked: overlap at the app or product level (another CVE of the same app). It already exists in `mlx`/`mlx_rft`. F00 and F-D1 cover it; the shipped split also predates the F10b split fix.

**Pinned outputs**
- Each named policy must produce its pinned output count and train sha256.
- `valid` must be byte-identical to **both** `mlx_rft/valid` and `mlx/valid`.
- For no-teacher, `train` must be byte-identical to `mlx/train`.

**Integrity of inputs and code**
- Each input is read once into a frozen snapshot, and all parsing uses that snapshot.
- `trajectory_schema.py` and `trajectories_to_mlx.py` are **executed from the hashed snapshot bytes**, not re-imported from disk. A grep of both files showed that their module-level code does no I/O.
- The script hashes itself at startup.
- At the end, the inputs are re-hashed and the globs are re-listed to detect added files. This runs before commit as well.
- `sys.dont_write_bytecode` is set before any project code runs. The count of `training/scripts/__pycache__` files was unchanged by the runs.
- Unexpected exceptions also exit with code 2.

### Write protocol (only with `--write`)

1. The version is reserved with an exclusive `os.mkdir(out/<version>)`. If it already exists, the run exits with code 2: versions are immutable.
2. The `out/` directory and the version directory must be plain, non-symlink, non-junction directories inside this folder.
3. `train.jsonl` and `valid.jsonl` are written with `'x'` (O_EXCL), fsynced, and re-hashed. The run checks that the inputs and the directory identity are unchanged.
4. `MANIFEST.json.partial` is written with `'x'` and fsynced. It is then renamed to `MANIFEST.json`, which is the commit marker. The rename never replaces an existing file on Windows.
   - Readers must re-hash `train.jsonl` and `valid.jsonl` against `outputs_sha256`.
5. On any failure, the run removes only the files it created and then its own empty directory.

Tested: a second `--write` exits 2.

`MANIFEST.json` records:
- the sha256 of all 17 inputs
- the sha256 of the helper code that was executed
- the script sha256
- the policy and the exclusion rule
- the counts, with pins
- the output sha256 values
- the equivalences
- the disjointness results
- the commit protocol

**Rollback.** No original is modified, so nothing in `data/` needs to be undone. Either never point a configuration at `out/<version>`, or delete that directory. A version without `MANIFEST.json` is ignored. `data/processed/mlx_rft` remains the reference.

**Promotion is outside this task's authorization.** It would be a separate, operator-gated step:
1. Copy the version to a *new* `data/processed/mlx_rft_v2_no_teacher/`.
2. Verify the sha256 values against the MANIFEST.

Because the bytes are identical, using `data/processed/mlx` directly is equivalent. Retraining is gated separately.

**Residual risks, accepted for a single-operator offline tool:**
- There is no OS-level sandboxing, no file locking, and no handle-based (reparse-safe) file operations. Checks resolve paths by name, so a replaced parent directory is not fully defended against.
- Directory metadata is not fsynced.
- Helper code runs in the same process. It is pinned by digest but is not sandboxed.
- There are no fixture-based negative tests yet.
- `inventory.json` and the label sidecar are regenerated in place inside this directory. They are evidence files, not versioned datasets.

## 4. Proposed checkpoint relabeling (sidecar only; no retraining; nothing applied)

All labels are in `checkpoint-labels.proposed.json`. Each label is keyed by checkpoint directory and carries its `adapter_model.safetensors` sha256 and UTC mtime. Apply a label to an artifact by its digest or by verified parentage, not by mutable tag.

**`hermes4-14b-v1`** (adapter sha256 `355d5922a2e4…`), `merged-hermes4-14b-v1`, and Ollama `pentest-hermes4-14b@f0fed0ea332a`
- Label: **"trained on restricted/unclear-rights teacher data"**.
- 65 teacher rows went into this checkpoint. **30 of them are flagged:**
  - gpt-4.1-mini: 10 rows, UNCLEAR with a potential restriction
  - qwen3-coder via an unknown provider: 15 rows, UNCLEAR
  - pentest-v7 Llama-3.1-derived output: 5 rows, conditional naming duty
- The other 35 rows come from local Apache-2.0 Qwen models (provisional).
- The merge and the Ollama tag are descendants per the docs. That parentage is not digest-verified.
- The re-split does not change this exposure. Do not distribute until legal sign-off.

**`pentest-lora-v5-dpo`, `-v6-dpo`**
- Label: "teacher exposure unknown (DPO inputs not recorded)".

**`pentest-lora-v4…v10`, `merged-v6…v9`**
- Label: "no evidence of exposure to the identified hosted-API runs (the mtime precedes them); local-teacher exposure unknown".
- Each checkpoint is listed separately in the sidecar.
- The Ollama tags `pentest-v6@7b3063ea99a6`, `pentest-v7@66e9dea66c1a` and `pentest-v8@882a5cc9c572` get the same label, but **their mapping to a checkpoint is unresolved**. It is per the docs only.

**`pentest-lora-v11` (`0731a7b7fc0c…`), `merged-v11`, and Ollama `pentest-v11@3f1fa5775133`**
- Label: "0 known teacher-win rows in the inspected `mlx` snapshot (lineage per docs and mtime)".
- The link from the merge and the tag to v11 is documented only; it is not digest-verified.
- If these models are distributed, the Llama 3.1 terms for derivatives are a separate review item.

## 5. Operator / legal open items

1. **gpt-4.1-mini.** Obtain the operative OpenAI text: the OSA PDF §3.3(e), the "Permitted Exception" definition, and the full 2026-11-20 Usage Policies clause. Then establish which OpenAI terms bind calls routed through OpenRouter, and decide whether internal research use is acceptable.
2. **qwen3-coder serving provider.** Identify the provider that served the calls on 2026-12-04/05, using the OpenRouter activity log or generation ids. Check that provider's terms as of that date. For future runs, log `provider`, and pin it with `provider.only` and `data_collection: deny`.
3. **Llama terms (for legal review).** These points need legal review before any distribution:
   - Whether the §1.b.i output-naming clause would apply if `hermes4-14b-v1` were distributed or made available. It was trained on 5 rows of pentest-v7 output.
   - Whether the derivative-distribution clauses ("Built with Llama", license copy, notice) would apply to the 8B line.
   - The AUP, for offensive-security use. Cite the dated primary license from meta-llama/llama-models, not the mirror.
4. **Missing evidence.** Identify the v5-dpo and v6-dpo DPO inputs, the exact 2026-11-28 replay `CURRENT` adapter, and the historical `mlx` snapshots behind v4–v10. These are recorded as missing evidence.
5. **Distribution status.** Confirm that no model has been distributed or made available. No push_to_hub or upload code was found; the models are registered in local Ollama only.
6. **Re-split choice.** Choose v2_no_teacher (recommended; equivalent to `mlx`) or v2_apache_local. Then authorize or decline a separate promotion into `data/processed/`.
7. **Superseded script.** Delete or ignore `teacher_resplit.py`.
8. **Verification before use.** Before any use, independently re-hash `out/mlx_rft_v2_no_teacher/*` against `MANIFEST.json`. If needed, add fixture-based negative tests covering missing or interleaved wins, conflicting provenance, and interrupted writes.

## 6. Review log

**v1:** `review-gpt6.2astra-v1.md` returned **OVERALL FAIL** (Inventory REVISE / Rights REVISE / Re-split FAIL). It was addressed in v2 by:
- a per-row ledger and a consumption status for each artifact
- corrected rights flags
- a frozen snapshot of the inputs
- mandatory attribution
- gated equivalences

**v2:** `review-gpt6.2astra-v2.md` returned **OVERALL FAIL** (Inventory REVISE / Rights REVISE / Re-split FAIL). It was addressed in v3 by:
- pinned input and output hashes
- an absolute-position gate on the 13 × 5 tail
- the conflicting-entity rejection
- removal of body-only attribution
- helper code executed from the hashed snapshot
- input-set re-listing
- an exclusive version reservation with the MANIFEST written last as a commit marker and a cleanup scoped to what the run created
- fsync
- exit 2 on unexpected errors
- UTC and time-zone normalization
- a `rejected_sha256` hash in the pair records
- a per-record hard-cases ledger
- an adapter-digest label sidecar
- softened Llama and replay flags (UNCLEAR, and RESTRICTED-conditional)

**Not adopted:**
- Local Qwen rows: reclassified to **UNCLEAR** as the reviewer asked, with the separate finding "no output-use restriction identified in the reviewed weight license" so the operator still sees them as the lowest-risk class.
- OS-level sandboxing and permission-confined writes: judged out of proportion. Noted as a residual risk.

**v3:** `review-gpt6.2astra-v3.md` returned **OVERALL FAIL** (Inventory REVISE / Rights REVISE / Re-split FAIL). This was the last review allowed. The remaining concrete findings were fixed in v4 **without a further review**:
- The exact path set and all 17 input digests are now pinned and checked before any helper runs.
- The tail is filtered in place, a ×5 multiplicity gate was added, and kept plus dropped counts must reconcile.
- A synthetic source that renders identically to a teacher win is now rejected as ambiguous.
- `MANIFEST.json.partial` is fsynced and then renamed into place as `MANIFEST.json`.
- Negative claims now name the split and the test they rest on, and the discovery scope is stated.
- Llama items are now phrased as review conditions, not as duties.
- The Ollama tags are enumerated, with unresolved mappings marked.

**Still open, not adopted:**
- Local Qwen rows are **UNCLEAR** with the finding above (integrator change after review v3).
- Handle-based, reparse-safe I/O; an isolated interpreter; filesystem-permission enforcement; and a versioned evidence bundle for `inventory.json`. These are left as residual risks for the operator.

