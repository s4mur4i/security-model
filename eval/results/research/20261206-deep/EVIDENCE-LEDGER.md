# Evidence ledger — 2026-12-06 deep research

Every entry records source, date/access, status, and limits. No implementer claim is promoted to
`VERIFIED BY THIS RUN` without independent inspection. All URLs accessed 2026-12-06 unless stated.

| ID | Claim / fact | Source | Status | Limits |
|---|---|---|---|---|
| S01 | Repo HEAD moved `fb6f0d5` → `f843c91` at 18:03; tracked tree clean; 125 tests pass | local `git`, `pytest` | VERIFIED BY THIS RUN | Epoch guard committed but unreviewed |
| S02 | `STATUS.md` is stale on HEAD/test count/F00a | `eval/results/improvement/STATUS.md` vs S01 | VERIFIED BY THIS RUN | Dashboard not authoritative |
| S03 | F00a last independent review FAIL at `ed0063f` | `F00a-step3/review-gpt6.2astra-v12.md` | REPORTED IN ARTIFACT (v12) | Reviewer did not run Docker |
| S04 | HEAD has unreviewed F00a fixes | `git diff ed0063f..HEAD` | VERIFIED BY THIS RUN | Static diff only |
| S05 | Empty fence is cleared by reconcile | local reproduction, `fail_closed._reconcile_fence` | VERIFIED BY THIS RUN | Does not prove live daemon failure |
| S06 | Timeout path clears fence on one-instant "gone" | `eval/benchmark/fail_closed.py` lines 176-192 | VERIFIED BY THIS RUN (static) | Interleaving not live-reproduced |
| S07 | Per-lab gate only under `if use_net`; 11/20 suite targets are compose | `run_benchmark.py:308-315`; `catalog.load_catalog` count | VERIFIED BY THIS RUN | Top-level gate still runs once |
| S08 | `detection_pct` ORs `cve_matched`/`vuln_class_matched` | `eval/benchmark/scorer.py:373-375` | VERIFIED BY THIS RUN | Impact quantified on stored artifact |
| S09 | Benign FP counts explicit `false_positive` findings | `scorer.py:178,226` vs `146-149` | VERIFIED BY THIS RUN | No current benign trial uses that verdict |
| S10 | Benign success ignores stalls/coverage | `scorer.py:229-230`; trial artifact | VERIFIED BY THIS RUN | Two stored examples |
| S11 | Any-solved-challenge oracles are not expected-identity bound | `eval/benchmark/oracles.py:137-172`; `scorer.py:182,245` | VERIFIED BY THIS RUN (static) | No fixture run yet |
| S12 | 8/20 dev targets appear in SFT train (3–4 rows each); valid has 0 | `data/processed/mlx/train.jsonl`; CVD counts | VERIFIED BY THIS RUN | Mentions are target-specific trajectories; exact hash overlap 0 |
| S13 | 60-trial artifact lacks VTS/RVS/unsupported fields | `eval/results/benchmarks/20261205-051442/results.jsonl` | VERIFIED BY THIS RUN | Older metric version |
| S14 | Current `CURRENT` = `pentest-lora-v11` (Hermes-3-8B Q5_K_M 5.34 GiB) | `training/checkpoints/CURRENT`; file inventory | VERIFIED BY THIS RUN | No inference validation |
| S15 | 4090 24,564 MiB, 22,108 MiB free; host 31.7 GiB, 16.2 GiB free | `nvidia-smi`; Win32 OS | VERIFIED BY THIS RUN | Sample, not sustained |
| S16 | OpenRouter catalog has `openai/gpt-6.2-astra` at $10/$50 per M | `/api/v1/models` snapshot | VERIFIED BY THIS RUN | Mutable availability/price |
| S17 | DSH subagent route is only `deepseek-account/deepseek-flash` | `list_subagent_models` | VERIFIED BY THIS RUN | No GPT route in DSH |
| S18 | Qwen3.5-9B: 9B, Apache-2.0, thinking, 262K, tool use | https://huggingface.co/Qwen/Qwen3.5-9B | VERIFIED BY THIS RUN (primary card) | Vendor benchmarks not transferred |
| S19 | Qwen3.5-9B GGUF Q4_K_M 5.68 GB, Q5_K_M 6.58 GB, Q8 9.53 GB | https://huggingface.co/unsloth/Qwen3.5-9B-GGUF | VERIFIED BY THIS RUN (file sizes) | Quant quality not measured |
| S20 | Qwen3.8-27B: 27B, Apache-2.0, thinking, 262K, agentic | https://huggingface.co/Qwen/Qwen3.8-27B | VERIFIED BY THIS RUN (primary card) | Vendor benchmarks not transferred |
| S21 | Qwen3.8-27B GGUF Q4_K_M 16.56 GB, Q5_K_M 19.87 GB, Q6 21.98 GB | https://huggingface.co/unsloth/Qwen3.8-27B-GGUF | VERIFIED BY THIS RUN (file sizes) | Fits 24GB only at Q4 + modest context |
| S22 | Qwen4-35B-A3B: 35B total/3B active + 20B n-gram, Apache-2.0, 1M context, thinking | https://huggingface.co/Qwen/Qwen4-35B-A3B | VERIFIED BY THIS RUN (primary card) | Released 2026-12-03; tooling young |
| S23 | Qwen4-35B-A3B has official GGUF and MLX ecosystem support | Qwen4 card; https://huggingface.co/unsloth/Qwen4-35B-A3B-GGUF | VERIFIED BY THIS RUN (links) | No local run |
| S24 | Gemma 4 31B: 30.7B, Apache-2.0, thinking, 256K, function calling | https://huggingface.co/google/gemma-4-31B-it | VERIFIED BY THIS RUN (primary card) | Vendor benchmarks not transferred |
| S25 | Gemma 4 31B GGUF exists | https://huggingface.co/unsloth/gemma-4-31B-it-GGUF | VERIFIED BY THIS RUN (catalog) | Quant sizes not yet checked |
| S26 | DigitalOcean on-demand: H200 $4.47/h, H100 $4.41/h, L40S/RTX 6000 Ada $1.57/h, MI300X $2.59/h | https://docs.digitalocean.com/products/droplets/details/pricing/ (page last verified 17 Nov 2026) | VERIFIED BY THIS RUN | List price, not account quote |
| S27 | GPU availability: H200 NYC2/ATL1; H100 NYC2/AMS3/TOR1; L40S/RTX 6000 TOR1; MI300X ATL1 | https://docs.digitalocean.com/products/droplets/details/gpu-availability/ (last verified 10 Aug 2026) | VERIFIED BY THIS RUN | Capacity/quota not checked |
| S28 | Powered-off GPU Droplets still bill; destroy to stop | S26 page, billing section | VERIFIED BY THIS RUN | — |
| S29 | Zero-FP upper bound `1-0.05^(1/G)`: 13.91% at G=20, 4.95% at G=59, 4.87% at G=60 | arithmetic/plan section 2.2 | VERIFIED BY THIS RUN | Assumes independent Bernoulli units |
| S30 | 20-target paired design cannot detect a 10pp effect; even 3 vs 1 discordant gives McNemar p=0.625 | exact McNemar calculation | VERIFIED BY THIS RUN | Assumes discordant counts; no clustering correction |
| S31 | Only Hermes verified row is Juice Shop any-solved oracle with detection false | `20261205-051442/results.jsonl` | VERIFIED BY THIS RUN | No live challenge identity |
| S32 | 8/20 dev targets are in SFT train (3–4 rows each); valid 0 | exact CVE counts + row inspection | VERIFIED BY THIS RUN | CVE mention proves exposure, not memorization |
| S33 | F00a v14 independent review FAIL on `0e80e32` | `F00a-step3/review-gpt6.2astra-v14.md` | REPORTED IN ARTIFACT | Packet-only; pre-`cb62ecc` |
| S34 | `cb62ecc` committed 18:13: timeout epoch revocation, atomic fence, durable epoch, bare COMMIT | `git show cb62ecc` | VERIFIED BY THIS RUN | Unreviewed; no v15 |
| S35 | Qwen4-35B-A3B: 35B/3B active, Apache-2.0, 1M ctx, thinking effort | https://huggingface.co/Qwen/Qwen4-35B-A3B (created 2026-12-03) | VERIFIED BY THIS RUN (primary card) | Three days old; tooling immature |
| S36 | Qwen4-35B-A3B official GGUF | https://huggingface.co/unsloth/Qwen4-35B-A3B-GGUF | VERIFIED BY THIS RUN (catalog) | No run |
| S37 | DigitalOcean: H100 $4.41 dominated by H200 $4.47 for 141GB; 48GB $1.57; MI300X $2.59 | S26 | VERIFIED BY THIS RUN | List price |
| S38 | 48GB cards only TOR1; H200 NYC2/ATL1 | S27 | VERIFIED BY THIS RUN | Capacity not checked |
| S39 | `save_strategy="no"` and no CUDA NaN guard | `train_lora.py:223,352,371` | VERIFIED BY THIS RUN (Track H) | Static code |
| S40 | 72% of train rows >2048 tokens; p99 2694 | Track H measured tokenization | REPORTED IN ARTIFACT (Track H) | Tokenizer-specific; no independent recount |
| S41 | Invalid mode falls through to LabSession; resume overwrites manifest; no provenance | `run_benchmark.py`; critic v1 | VERIFIED BY THIS RUN (static) / REPORTED | Needs fixture |
| S42 | `alpine:latest` unpinned; policy install undocumented | `fail_closed.py`; `run_benchmark.py:161-171` | VERIFIED BY THIS RUN (static) | Pull/offline behavior not tested |
| S43 | Scorer/oracle false-success findings A1–A10 | `A-eval-integrity.md` | REPORTED IN ARTIFACT (Track A, independent context) | No live reproduction; static + in-memory probes |
| S44 | Pipeline unscored; `_obs` misattribution; report-severity erasure; parser coercions | `B-agent-architecture.md` | REPORTED IN ARTIFACT (Track B) | Static/in-process probes; no live model |
| S45 | Log4Shell unreachable; candidate cut recency-biased; unknown applicability invisible; stale/missing corpus | `D-retrieval.md` | REPORTED IN ARTIFACT (Track D) | FTS-only probes; dense path not loaded |
| S46 | 14/20 dev targets in train (54 rows); 366/1,793 wrong split; 72.3% truncated at 2048 | `F-data-sft.md` | REPORTED IN ARTIFACT (Track F) | Exact tokenizer, no training |
| S47 | DPO reference is base; 13 pairs; RFT is teacher distillation; no RL | `G-rl-decision.md` | REPORTED IN ARTIFACT (Track G) | Static; no training |
| S48 | 21.56 GiB usable; 32B no; Mac grammar/prefill; DO prices | `H-infra-economics.md` | REPORTED IN ARTIFACT (Track H) | Estimates; no throughput measured |
| S49 | Model shortlist and refusal/reasoning design | `E-model-shortlist.md` | REPORTED IN ARTIFACT (Track E) | No model run; Qwen4 added by lead from primary card |
| S50 | Independent critic v1: F00a FAIL; E-01/E-02/E-05 ACCEPT FOR TESTING; E-08/E-09 REVISE | `critic-review-deep-v1.md` | REPORTED IN ARTIFACT (GPT-6.2 Astra, packet-only) | No Docker/repo access |
| S51 | F00a v13 independent review FAIL | `eval/results/improvement/F00a-step3/review-gpt6.2astra-v13.md` | REPORTED IN ARTIFACT | Pre-epoch snapshot; packet-only |
| S51b | F00a v14 independent review FAIL on `0e80e32` | `eval/results/improvement/F00a-step3/review-gpt6.2astra-v14.md` | REPORTED IN ARTIFACT | Packet-only; `cb62ecc` newer |
| S52 | All three models 1/18 on vulnerable targets; 15% vs 10% is one benign control; McNemar p=1.00 | `I-statistics.md` | REPORTED IN ARTIFACT (Track I, exact re-analysis) | Stored artifact only; no live run |
| S53 | 20-target suite is the alphabetical head (11 Vulhub = first 11 of 319; 9/9 docker_image) | `I-statistics.md` | REPORTED IN ARTIFACT (Track I) | Catalog-order inference |
| S54 | Track F 14/20 source mapping; independent 8/20 CVE-level, 12/20 product-level | `F-data-sft.md`; `I-statistics.md` | REPORTED IN ARTIFACT | 14/20 rule unreconciled |
| S55 | Integrated plan v2 critic FAIL: model/data/compute/stats/batch REVISE, no-RL ACCEPT | `critic-review-deep-v2.md` | REPORTED IN ARTIFACT (GPT-6.2 Astra, packet-only) | No live/repo access |
| S56 | Revision check v3 FAIL on residual wording/gate inconsistencies; fixed in this revision | `critic-review-deep-v3.md` | REPORTED IN ARTIFACT (GPT-6.2 Astra, packet-only) | No fourth review; plan is for testing only |
| S57 | v15 critic request for `cb62ecc` exists; no v15 verdict | `F00a-step3/critic-system-v15.md` | REPORTED IN ARTIFACT | Verdict pending at final check |

## Source-quality notes

- Model cards and GGUF repositories are vendor/community artifacts; they establish identity,
  license, architecture, and file sizes, not task performance in this harness.
- DigitalOcean pages establish list prices/availability, not account quota, capacity at booking,
  throughput, or total cost.
- The v12 critic reviewed supplied source only; it did not run Docker. Its FAIL is evidence of an
  unresolved static requirement, not a live escape.
- GSPO/DAPO/GRPO claims must be tied to the actual objective and estimator; headline results from
  other settings are not transfer evidence.
