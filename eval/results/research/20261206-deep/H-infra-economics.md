# H — Training infrastructure and economics

Owner: `infra-econ`. HEAD `fb6f0d546e5937c65bfcefb9bbaf6c0a30f45588`, 2026-12-06. Read-only: nothing was trained, downloaded, provisioned, or benchmarked. All prices fetched **2026-12-06**. Throughput is **HYPOTHESIS** with formulas shown; none is a measurement.

**Throughput status: NOT RUN.** No tokens/s, step time, GPU wall-clock or Mac measurement exists in this report. Every such figure is a formula with stated assumptions, labelled **HYPOTHESIS**; unlabelled numbers are file sizes, memory sizes, token counts or prices that were actually read.

**VERIFIED BY THIS RUN:** RTX 4090, `memory.total` 24,564 MiB, reserved 422 MiB, display 2,068 MiB → **usable budget 21.56 GiB**; driver 621.01; sm_89; 10,501 MHz memory clock. Host RAM 31.7 GiB (16.2 free). E: 474.5 GiB free; `training/checkpoints/` already holds 149.8 GiB. Installed: `bitsandbytes 0.50.2`, `torch 2.6.0+cu124`, `peft 0.22.0`, `transformers 5.24.0`, `trl 1.18.2`, `accelerate 1.16.0`. `llama-server.exe`/`llama-quantize.exe` resolve from winget; `tools/llama.cpp/` is a **conversion-only** tree (no `src/`, no `build/`) — enough for `merge_and_export.py` step 1, not step 2 or serving.

**Dataset shape (measured**, tokenized locally with `merged-v11/tokenizer.json`**)**: `train.jsonl` n=1549, mean 2196, p50 2180, p95 2539, p99 2694, max 3284 — **1,113/1549 (72%) exceed 2048 tokens**; `valid.jsonl` n=244, p99 2666. This governs every sequence-length decision below.

**Measured artifacts:** `pentest-lora-v11` 160.1 MiB (r=16, α=32, 7 modules, Llama-3.1-8B); `hermes4-14b-v1` 122.6 MiB (r=8, α=16, `Qwen3ForCausalLM`); `merged-v11/model-q5_k_m.gguf` 5,467 MiB; `merged-hermes4-14b-v1/model-q4_k_m.gguf` 8,585 MiB. `CURRENT` = `pentest-lora-v11`.

---

## 1. Compute recommendation and total-cost scenarios

Identity used throughout: `peak ≈ NF4(N) + adapter + grads + 8-bit optimiser + activations(T·h·2·L) + logits(T·V·4) + ~0.8 GiB CUDA ctx`, with `NF4 ≈ N × 0.516 B` (0.5 B/param nf4 + 0.127 bit/param double-quant overhead). All memory figures **HYPOTHESIS** arithmetic against the measured 21.56 GiB.

| Workload (p99 = 2694 tok) | Fits 24 GB? | Compute | Est. GPU hours | Est. $ |
|---|---|---|---|---|
| 8B QLoRA r16, seq 2560–3072 | **YES**, 6.4–7.4 GiB (14.9 headroom) | **local 4090, no cloud** | 1.5–3.3 | **$0** |
| 14B QLoRA r8–16, seq 2560 | **YES**, 11.0–12.0 GiB (artifact used 2048, §2) | **local 4090** | 2.5–5.5 | **$0** |
| 24B QLoRA r16, seq 2560 | **YES, marginal** 15.5–16.5 GiB; seq 4096 ≈ 20.5 GiB (OOM) | local 4090 train; **CPU droplet for merge** | 4–8 | $0 + ~$1–2 |
| 32B QLoRA, seq ≥2048 | **NO** — 20.0–20.2 GiB = 94% of budget; seq 1024 fits but truncates ~everything | **L40S / RTX 6000 48 GB**; H200 only if export dominates | 8–16 (48 GB) / 0.8–1.4 (H200) | **$13–29** / **$9–15** |
| Qwen3-30B-A3B attn-only LoRA | **YES** 17.7 GiB, but weak intervention + bnb/MoE risk | local 4090 **shape probe only** | 3–6 | $0 |
| Mixtral-8×7B (46.7 B) | **NO** — NF4 weights alone 22.4 GiB | — | — | — |

**Scenarios** (60-s minimum billing; powering off does *not* stop billing — [DO pricing](https://docs.digitalocean.com/products/droplets/details/pricing/), page "Last verified 17 Nov 2026", accessed 2026-12-06):

| Scenario | Phases | Billable h | $ |
|---|---|---|---|
| **S0 — no cloud** (default) | 8B QLoRA @3072 + DPO + GGUF export + GBNF serving, all local | 4–8 h of a shared workstation | **$0** |
| **S1 — 24B split** | 4090 trains 4–8 h → destroy → 8 vCPU/64 GiB CPU droplet merges+quantizes 2–3 h @ $0.496/h (v5 rates: 8×$0.028 + 64×$0.0040411 + 100×$0.000137) | 2–3 | **$1.0–1.5** |
| **S2 — 32B on 48 GB** | setup 0.1 + train 8–16 + merge/quantize 1–2, one L40S/RTX 6000 @ $1.57/h | 9–18 | **$14–29** |
| **S3 — 32B on H200** | setup 0.1 + train 0.8–1.4 + merge 1–1.8 @ $4.47/h | 2–3.3 | **$9–15** |
| **S4 — sweep** (what actually decides quality) | 24 runs (4 seq × 2 bases × 3 seeds) at 8B: 60 h local vs ~6 h H200 | 6 | **~$27** |

One run is never worth renting for; a **sweep** is. Rent iff `N·(T_local − T_cloud)·value_of_workstation_hour > N·T_cloud·price`. At 8B, S0 costs 2.5 h of a shared 4090; an H200 run at ~10× (HYPOTHESIS) is 0.25 h × $4.47 = $1.12 — renting wins only if a blocked workstation-hour is worth > ~$0.50. That is a convenience purchase, not a capability one.

---

## 2. Q1 — Feasibility matrix

Measured columns are verified this run; memory rows are **HYPOTHESIS** arithmetic.

| | 8B Llama-3.1 | 14B Qwen3 | 24B Mistral-S | 32B Qwen3 | 30B-A3B MoE |
|---|---|---|---|---|---|
| L / hidden / vocab | 32 / 4096 / 128,256 *m* | 40 / 5120 / 151,936 *m* | 40 / 5120 / 131,072 | 64 / 5120 / 151,936 | 48 / 2048 / 151,936 |
| bf16 checkpoint on disk | 15,316 MiB *m* | 28,168 MiB *m* | ~47 GB | ~61 GB | ~57 GB |
| NF4 weights | 3.86 | 7.10 | 11.34 | 15.76 | 14.66 |
| Adapter+grads+optim (r16) | 0.16 *m* / 0.48 | 0.24 / 0.72 | 0.19 / 0.57 | 0.26 / 0.78 | 0.03 / 0.09 |
| Activations w/ ckpt @2560 | 0.62 | 0.98 | 0.98 | 1.25 @2048 | 0.47 |
| fp32 logits @2560 | 1.22 | 1.45 | 1.25 | 1.16 @2048 | 1.45 |
| CUDA ctx | 0.8 | 0.8 | 0.8 | 0.8 | 0.8 |
| **Est. peak @2560** | **7.0** | **10.9** | **15.1** | **20.0 @2048** | **17.5** |
| Fits 21.56 GiB | yes 3.1× | yes 2.0× | yes 1.4× | **no** (93% used) | yes 1.2× |
| Host RAM to merge (1×–2×) | 16–32 GB — **at the 31.7 limit** | 30–59 GB — **no** | 47–94 — **no** | 61–123 — **no** | 57–114 — **no** |
| Disk: base+merged+f16+q4 | 38 GB | 97 GB | 161 GB | 216 GB | 200 GB |
| Checkpointing | `save_strategy="no"`: **zero intermediate checkpoints** | same | same | same | same |

Batch adds no memory at batch 1 × grad-accum 4 (hard-coded, `train_lora.py:342`); it only adds wall-clock. LoRA's decisive economics: 64 GB (8B) / 118 GB (14B) / 189 GB (24B) / 262 GB (32B) of AdamW state avoided versus full fine-tuning.

**2.1 The 14B contradiction.** `docs/CURRENT-STATE.md:29` says the 14B was "Trained at `seq=2048` (to fit 24 GB VRAM with Qwen3's 151K-vocab `lm_head`)". My arithmetic puts 14B@2560 at 10.9 GiB and @3072 at ~12.4 GiB — it should have fitted. Unexplained candidates, none verified: WDDM reservation beyond the 2,068 MiB sampled; nf4 dequant scratch; SDPA materialising attention because flash-attn is absent on Windows; or reuse of a conservative value. **This is the most consequential unverified assumption here** — if 14B@2560 OOMs in practice, 24B@2560 is only ~1.4× further along the same wall.

**2.2 24B is the last local rung; its merge is blocked by RAM, not VRAM.** 24B@2560 fits at ~15.1 GiB; @4096 (~20.5 GiB) does not. Merging needs 47–94 GB of host RAM, which this machine lacks. The 29.5 GiB `merged-hermes4-14b-v1/model.safetensors` proves a 14B merge *did* complete, so the 2× bound is pessimistic for `peft.merge_and_unload` (in-place, module-at-a-time); even the 1× bound sits ~2 GB from total RAM. Local merge above 14B is **NOT RUN**.

---

## 3. Q2 — Local 4090 vs DigitalOcean

Prices verified from [DO Droplet pricing](https://docs.digitalocean.com/products/droplets/details/pricing/) (last verified 17 Nov 2026); shapes from [Droplet features](https://docs.digitalocean.com/products/droplets/details/features/) (20 Nov 2026); regions from [GPU availability](https://docs.digitalocean.com/products/droplets/details/gpu-availability/) (10 Aug 2026); all accessed 2026-12-06.

| GPU | VRAM | Droplet RAM | vCPU | Boot/scratch | $/h | Regions | Fit |
|---|---|---|---|---|---|---|---|
| **local RTX 4090** | 24,564 MiB *m* | 31.7 GiB *m* | — | 474.5 GiB free | **0** (sunk) | here | 8B/14B/24B train; no 32B |
| RTX 4000 Ada | 20 GB | 32 GiB | 8 | 500 GiB / none | **0.76** | TOR1 | **worse than local** — less VRAM, same RAM |
| L40S | 48 GB | 64 GiB | 8 | 500 GiB / none | **1.57** | TOR1 | 24B bf16 or 32B NF4; 32B merge likely RAM-blocked |
| RTX 6000 Ada | 48 GB | 64 GiB | 8 | 500 GiB / none | **1.57** | TOR1 | identical price/capacity to L40S |
| H100 | 80 GB | 240 GiB | 20 | 720 GiB / 5 TiB | **4.41** | NYC2, AMS3, TOR1 | dominated by H200 |
| **H200** | 141 GB | 240 GiB | 24 | 720 GiB / 5 TiB | **4.47** | NYC2, ATL1 | 32B bf16, batch 8+, **and** 32B merge in RAM |
| MI300X | 192 GB | 240 GiB | 20 | 720 GiB / 5 TiB | 2.59 | ATL1 | no evidenced bnb/PEFT/ROCm parity |
| MI325X | 256 GB | 164 GiB | 20 | 720 GiB / 5 TiB | 3.80 | NYC2, SFO3, TOR1, ATL1 | same caveat |

**Price discrepancies.** (a) H200 costs **$0.06/h more than H100** for 141 GB vs 80 GB — H100 is economically irrational. (b) L40S and RTX 6000 Ada are **identically priced at $1.57** for the same shape. (c) **No spot exists for any GPU we would use**: the spot table lists only MI350X ($3.00), MI355X ($4.50), B300 ($6.17), so the discount lever and the ≥2 h reclaim rule are moot. (d) RTX 4000 Ada at $0.76 is strictly worse than the local 4090.

**Billing while stopped — verified and decisive.** "You are still billed for GPU Droplets that are powered off… To end billing, destroy the GPU Droplet." Paired with `save_strategy="no"` (`train_lora.py:352`) — **no resumable checkpoint** — a rented run cannot be paused: stalled hours are paid in full and an interruption loses everything. Hence (i) destroy immediately after `save_pretrained`, (ii) transport the **adapter** (122–260 MiB measured), not the merged model, (iii) merge on a cheap CPU droplet.

**Persistent storage.** Boot disk is local NVMe (survives reboot, not destroy); scratch is non-persistent. The only durable output is what you download; a 20 GB GGUF fits inside the 10 TB (48 GB cards) / 15 TB (H200) allowance at $0.01/GiB overage. Volume pricing was **not** re-fetched, so no claim is made about persisting merged weights.

**Compatibility.** DO's AI/ML and vLLM images target NVIDIA but neither is a QLoRA image — setup means a fresh `pip install`. bnb 4-bit on Ada is the path already installed here (`sm_89`, 0.50.2), so L40S/RTX 6000 carries **lower** software risk than AMD, for which I found no evidence of a working bnb+PEFT QLoRA stack. AMD is excluded on absent evidence, not a failed test.

**Break-even (HYPOTHESIS).** Training FLOPs `6·N·T`; a v11-shaped run (600 × 4 × ~2560 = 6.14 M tokens) is 296 PFLOP (8B), 544 PFLOP (14B), 1.21 EFLOP (32B). At 25–45 effective TFLOPS for nf4 on both the 4090 and 48 GB Ada (dequant is ALU/bandwidth-bound, not tensor-bound) versus 250–450 TFLOPS for bf16 LoRA on H200: 8B = 1.8–3.3 h local vs 0.18–0.33 h; 32B = 7.5–13.4 h vs 0.75–1.34 h. **H200 must be ≥2.85× faster to beat 48 GB on price** — exact from the verified $4.47/$1.57. My 6–12× estimate would make H200 faster *and* cheaper for 32B, but it is the weakest number here.

**Where 48 GB genuinely wins:** fitting workloads dominated by non-GPU time — download, `pip install`, merge, GGUF convert, quantize — identical speed, billed at $1.57/h not $4.47/h. With export at ~40% of billable time, L40S totals $3.4–5.1 vs H200 $3.9–6.0.

---

## 4. Q3 — Mac inference (M5 Pro 128 GB unified; inference-only)

Out of scope for training by this commission *and* by the repo's guard rail (`train_lora.py:514-521` exits on macOS unless `ALLOW_MAC_TRAINING=1`, citing missing GBNF parity and NaN risk).

**Capacity is not the constraint.** The macOS GPU wired ceiling is ≈75% of RAM (~96 GB), raisable via `sudo sysctl iogpu.wired_limit_mb=N` ([mlx-lm README](https://github.com/ml-explore/mlx-lm), accessed 2026-12-06). Against 96 GB, every candidate fits alongside KV and macOS: 8B Q5_K_M 5.34 GiB, 14B Q4_K_M 8.38 GiB, 30B-A3B Q4 ≈17–18 GB, 32B Q4_K_M ≈19.5 GiB. **Weight-file size therefore proves nothing**; bandwidth and grammar decide.

**KV cache, f16, computed** (`2·n_kv·head_dim·2 B·L`, HYPOTHESIS):

| Model | KiB/token | 8K | 16K | 32K |
|---|---|---|---|---|
| 8B Llama-3.1 (8 kv×128, 32L) | 128 | 1.00 GiB | 2.00 | 4.00 |
| 14B Qwen3 (8 kv×128, 40L) | 160 | 1.25 | 2.50 | 5.00 |
| 30B-A3B (4 kv×128, 48L) | 96 | 0.75 | 1.50 | 3.00 |
| 32B Qwen3 (8 kv×128, 64L) | 256 | 2.00 | 4.00 | 8.00 |

`-ctk q8_0 -ctv q8_0` (allowed: `q8_0`, `q4_0`, `f8_e4m3`, … — [llama-server README](https://raw.githubusercontent.com/ggml-org/llama.cpp/master/tools/server/README.md), accessed 2026-12-06) cuts these to ~53%; at 8K–16K the cache is 1–4 GiB, irrelevant on 128 GB.

**Bandwidth decides decode:** `tok/s ≈ achieved_bandwidth / resident_weight_bytes`. Apple publishes no M5 Pro figure I could verify, so it must be measured. At 150/200/300 GB/s, 8B Q5_K_M (5.73 GB) decodes at **26/35/52 tok/s** and 32B Q4_K_M (20.9 GB) at **7/10/14 tok/s** — only the first is comfortable for a loop emitting up to 900 tokens per call.

**Prefill is the unmeasured risk:** compute-bound at `2·N·T` = 41.8 TFLOP for 8B × 2600 tokens, i.e. **2.8–8.4 s per fresh turn** at 5–15 effective Metal FP16 TFLOPS — minutes of pure prefill across a 20-turn trial. llama.cpp's prompt cache mitigates it (`cache_n` in the `/v1/chat/completions` timings; `--cache-ram` default 8192 MiB), but reuse must be measured, not assumed.

**MLX vs llama.cpp/GGUF.** Both cover the candidates: the vendored tree has `llama.py`, `qwen.py` and ~120 other handlers, and mlx-community ships Llama-3.1/Qwen3/Qwen3-MoE 4-bit builds. The decisive difference is **grammar**: `llama-server` exposes `--grammar`, `--grammar-file` and `-j/--json-schema`; MLX has no equivalent, and `docs/CURRENT-STATE.md:50-52` records MLX tool calls as unparseable for exactly that reason. Constrained JSON is load-bearing here → **GGUF + `llama-server` is the only comparable Mac backend**; MLX is a throughput cross-check only.

---

## 5. Q4 — Two approval-ready probes (designed, NOT RUN)

### 5.1 Local training probe — replaces the estimated intercept with a measured one in ≤30 GPU-minutes

```powershell
# Arm A — current default: NF4 QLoRA, seq 2560
.venv\Scripts\python.exe -I training/scripts/train_lora.py `
  --data data/processed/mlx --adapter-path training/checkpoints/probe-A `
  --iters 20 --batch-size 1 --max-seq-length 2560 --lora-r 16
# Arm B — seq 3072 (does p99 fit without OOM?)
# Arm C — bf16 LoRA, seq 1536 ($env:AGENT_LOAD_4BIT="0"): does dropping
#          quantisation buy step time at the cost of sequence length?
```

Instrumentation (scratch harness, no repo edit): `torch.cuda.reset_peak_memory_stats()` before `trainer.train()`, log `max_memory_allocated/reserved`, per-step wall-clock from `on_step_end`, plus `nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits -lms 500` and free host RAM.

**Gates:** peak allocated ≤ **20.5 GiB** (1 GiB under budget); median step 6–20 ≤ **1.25×** median step 1–5 (a rising trend means WDDM spill — `_CudaCacheTrimCallback`, `train_lora.py:326-331`, exists for exactly this); host free RAM ≥ **2 GiB**; loss finite, decreasing from ~2.0–2.6, no NaN; **and** `_adapter_has_nan()` on the saved adapter — **the CUDA path has no NaN guard**, since `_guard_mlx_collapse` is called only from `run_mlx` (`:223`) and never from `run_peft`, so CUDA can ship an all-NaN adapter exactly as v10 did. Record `tokens/s = 20×4×2560 / elapsed` — that is what §3's break-even turns on.
**Stop:** any OOM; reserved > 21.3 GiB; step time > 3× Arm A; NaN/Inf; free RAM < 2 GiB. Then repeat on synthetic 2- and 4-layer slices of the 14B/24B/32B configs at seq 512, batch 1, one fwd+bwd — measuring the *intercept* (weights + logits + optimiser) apart from the *slope* (activations), which settles §2.1 in minutes.

### 5.2 Mac serving probe (requires the Mac; not executed)

```bash
llama-server -m ~/models/model-q5_k_m.gguf -ngl 99 -fa on --jinja \
  -c 16384 -ctk q8_0 -ctv q8_0 -b 2048 -ub 512 --parallel 1 \
  --host 127.0.0.1 --port 8081 --metrics --cache-ram 8192
llama-bench -m ~/models/model-q5_k_m.gguf -ngl 99 -fa 1 -p 512,2048,4096 -n 128 -r 5
```

Metrics: `/metrics` gauges `llamacpp:prompt_tokens_seconds` and `llamacpp:predicted_tokens_seconds`; `/slots` for `n_ctx`; `timings.cache_n / prompt_n / predicted_per_second` for cache reuse; memory via `sysctl vm.swapusage` before/after, `ps -o rss=` and the server's Metal buffer lines; record `iogpu.wired_limit_mb`.

**Gates:** loads with expected `n_params` and a `chat_template` (no silent base fallback — `CURRENT-STATE.md:44-46` records one); **decode ≥ 25 tok/s at 16K**; **prefill ≥ 300 tok/s** at a 2.6K prompt with `cache_n` reuse ≥ 60% on turn 2+; **100%** of 50 greedy tool-call generations parse as JSON against the schema, 0 free-form; swap delta ≈ 0, peak wired ≤ 90 GB over 30 min; a full 20-trial benchmark inside a pre-declared wall-clock budget.
**Stop:** any grammar bypass, decode < 15 tok/s, swap > 1 GB, or per-trial latency > 3× the Windows baseline — then Mac is a demo target, not a measurement platform.

---

## 6. Q5 — Why a smaller pilot or simpler intervention may not be enough

1. **The two known 14B defects are not compute-bound.** `docs/CURRENT-STATE.md:28-30` root-causes `loop_stall` to seq=2048 truncation and a missing `observed_version` autofill — a state bug fixable in Python for $0. **Rent only after a local 8B@3072 + grammar run shows residual failures that are capability-shaped** (reasoning, tool selection), not harness-shaped.
2. **A short pilot would not catch the failure that shipped.** v10's collapse happened between iterations 300 and 400 (`CURRENT-STATE.md:62-66`), after a 50-step pilot would have declared success. A pilot needs a late-step divergence check, and CUDA needs the guard MLX already has.
3. **A smaller model misses the binding constraints:** the `T·V·4` logits term (vocabulary × sequence, not parameter count), the 47–123 GB merge peak, and MoE routing. A 4B probe at 1024 tokens measures none of them and returns a false green.
4. **No-cloud option (default):** local 8B QLoRA at seq 3072 (p99 = 2694 measured, ≤0.3% of records lost) + DPO once ≥50 pairs exist (currently 7, `CURRENT-STATE.md:214`) + `q5_k_m` export via the already-present `llama-quantize` + GBNF serving = **$0 and no new capability risk** — strictly better than any rental whose purpose is "more epochs at 8B".

---

## 7. Findings

**H-1 / infra-econ — 32B QLoRA does not fit the local GPU at this dataset's sequence length.**
Current behaviour: 24,564 MiB total but **21.56 GiB usable** after 422 MiB reserved + 2,068 MiB display (`nvidia-smi -q`, this run). 32B@2048 = 20.0–20.2 GiB (93% of budget); 32B@2560 ≈ 21.5 GiB (>100%); 32B@1024 fits but p50 is 2180 tokens, so it truncates essentially every record. Mechanism: the `T·V·4` logits term (1.16–1.45 GiB) and checkpointed activations scale linearly in `T`.
Change / alternatives: 48 GB (L40S or RTX 6000, $1.57/h) or H200 ($4.47/h); or stay at 24B (~15.1 GiB, fits); no-change option = keep 8B. Benefit (HYPOTHESIS): unlocks 32B at $13–29 or $9–15. Risks: 48 GB droplets exist **only in TOR1**, and 64 GiB RAM likely blocks a 32B merge. Confidence: high on arithmetic, medium on absolutes. Would flip the decision: a measured 32B@2048 peak below 19 GiB.

**H-2 / infra-econ — the CUDA path has no NaN gate and no resumable checkpoint.**
Evidence: `_adapter_has_nan`/`_guard_mlx_collapse` (`train_lora.py:140-174`) are called only from `run_mlx` (`:223`); `run_peft` (`:227-373`) calls `save_pretrained` (`:371`) unconditionally, and `"save_strategy": "no"` at `:352`/`:469`. Mechanism: the failure that produced an all-NaN v10 adapter is unguarded on CUDA, and without `save_steps` an interruption loses the run — paid-for loss on a rented GPU.
Change: call `_adapter_has_nan` after `save_pretrained` in `run_peft`; set `save_strategy="steps"`, `save_steps=iters//4`, `save_total_limit=1` under CUDA. ~10 lines, zero compute. Minimal experiment: probe A with injected `lr=1.0`; pass = the gate rejects the adapter.

**H-3 / infra-econ — H200 must be ≥2.85× faster than 48 GB Ada to win on price; for 32B it likely is, for 8B it is not.**
Evidence: $4.47 vs $1.57/h (verified 2026-12-06); 2.85× is exact. Benefit (HYPOTHESIS): 32B 0.75–1.34 h vs 7.5–13.4 h → H200 faster *and* cheaper ($9–15 vs $14–29); 8B 0.25 h vs 1.8–3.3 h → GPU-only $1.12 vs $2.8–5.2, but export dominates and narrows it to $3.4–6.0 vs $3.9–6.0. Counterevidence: the ratios are unmeasured; nf4 dequant may be less penalised on Ada, and batch-1 skinny GEMMs may cap H200 well below 6×. Minimal experiment: one 20-step 8B QLoRA on a $1.57/h L40S versus the same run locally; refuse any 32B rental until that ratio exists.

**H-4 / infra-econ — Mac deployability must be decided on grammar and prefill, not model size.**
Evidence: `llama-server` supports `--grammar`/`-j`; MLX has no equivalent; `CURRENT-STATE.md:50-52` ties unparseable tool calls to that gap. 16K KV is only 1.25–5 GiB (computed), so capacity is a non-issue on 128 GB. Hypothesis: the risk is prefill (2.8–8.4 s per fresh 2.6K turn), not decode, and prompt caching is what makes the loop viable. Change: Mac = `llama-server` + GGUF + GBNF only; MLX for cross-checks. Gates in §5.2. Confidence: high on grammar, unmeasured on throughput.

**H-5 / infra-econ — merge/export is host-RAM- and CPU-bound, so phase-splitting beats upsizing the GPU.**
Evidence: `merge_and_export.py:189-194` loads the base on CPU (`device_map="cpu"`, bf16) and `:198` merges; peak is 1×–2× the bf16 checkpoint (16–123 GB across 8B–32B) versus 31.7 GiB here and 64 GiB on a 48 GB droplet. The f16 GGUF intermediate adds 16–65 GB of disk. Change: train on the GPU droplet → save the **adapter only** (122–260 MiB measured) → destroy → merge/quantize on a v5 CPU droplet (8 vCPU/64 GiB/100 GiB ≈ **$0.496/h**) → download the GGUF. Benefit (HYPOTHESIS): removes 1–2 h of $4.47/h idle GPU per run (~$5–9) and de-risks OOM. Risk: 32B needs ~215 GB disk (300 GiB boot, +$0.041/h). Confidence: high on arithmetic; the 1× vs 2× peak is unverified — settle with the 1-layer dry run.

---

## 8. What I could not verify

- **No throughput was measured.** Every step time, tokens/s and wall-clock is arithmetic or **HYPOTHESIS**; no training, benchmark or GPU microbenchmark ran.
- **NVIDIA spec numbers** (bandwidth; FP16/BF16 TFLOPS for L40S, RTX 6000 Ada, H100, H200) could not be extracted — the L40S and RTX 4090 product pages returned navigation chrome only. The 4090's 10,501 MHz clock and 24,564 MiB are measured; the 384-bit bus (→ 1,008 GB/s) is published spec, not re-read here. L40S and RTX 6000 Ada are treated as interchangeable because DO prices them identically, **not** because I confirmed their silicon.
- **The 14B-at-2048 contradiction (§2.1)** is unresolved; my estimate says it should have fitted at 3072. **Host-RAM peak of `peft.merge_and_unload`** (1× vs 2×) is likewise unmeasured — the 29.5 GiB 14B merge proves it can complete, not what it peaked at.
- **bnb-NF4 support for Qwen3-30B-A3B expert tensors** is unproven; if experts are stored fused, bnb cannot quantise them and the 30B-A3B row is wrong.
- **DO GPU quotas, account limits and live capacity** for NYC2/ATL1/TOR1 were not checked (Limits page not fetched); "available in region" is documentation, not a provisioning guarantee, and the "newer customers may be charged partway through the cycle" clause applies. **Volume pricing** not re-fetched, so no claim is made about persisting merged weights beyond droplet lifetime.
- **Apple M5 Pro memory bandwidth** is unpublished in anything I could fetch; every Mac tok/s figure is a formula parameterised on bandwidth, not a prediction. **Mac was not measured at all** — M5 Pro/128 GB is prompt-supplied only and no command in §5.2 ran.
- **AMD MI300X/MI325X** compatibility with this QLoRA stack: no evidence either way; excluded on absence of evidence. **Spot substitution** (B300/MI350X) untested.
- **Worktree observation (not caused by this track):** `git status` shows `M eval/benchmark/fail_closed.py` and `M tests/test_improvements.py`, contradicting the charter's "tracked worktree clean". I only read files; the integrator should attribute these.
