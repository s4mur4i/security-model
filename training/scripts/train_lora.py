#!/usr/bin/env python3
"""Cross-platform LoRA fine-tuning wrapper (Phase 3 & Phase 8).

Auto-detects the platform training backend:
  * macOS Apple Silicon (mlx)   : invokes `mlx_lm lora` (with --mask-prompt when
                                  training on messages/chat format or supported).
  * Windows / Linux CUDA (peft) : runs PyTorch + transformers + PEFT LoRA (4-bit
                                  QLoRA when bitsandbytes is installed, else
                                  bf16/fp16) with assistant-only loss masking.

Usage:
  python -I training/scripts/train_lora.py \
      --data data/processed/mlx \
      --adapter-path training/checkpoints/pentest-lora-v4 \
      [--iters 400] [--max-seq-length 2560] [--batch-size 1] [--lr 2e-4]
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO_ROOT, "agent"))

from platform_env import detect_training_backend, has_module, is_mac, venv_python  # noqa: E402


def _assistant_spans(text: str, masked_turns: set[int] | None = None) -> list[tuple[int, int]]:
    """Return character ranges belonging to unmasked assistant turns in ChatML text so
    loss is computed ONLY on valid assistant responses (skipping system/user/tool outputs
    AND any SRFT-masked mistake assistant turns in `masked_turns`)."""
    spans = []
    marker = "<|im_start|>assistant\n"
    end_marker = "<|im_end|>"
    idx = 0
    turn_i = 0
    skip = set(masked_turns or ())
    while True:
        start = text.find(marker, idx)
        if start == -1:
            break
        body_start = start + len(marker)
        end = text.find(end_marker, body_start)
        if end == -1:
            if turn_i not in skip:
                spans.append((body_start, len(text)))
            break
        if turn_i not in skip:
            spans.append((body_start, end + len(end_marker)))
        idx = end + len(end_marker)
        turn_i += 1
    return spans


def mask_labels_to_assistant(text: str, tokenizer, max_length: int,
                             masked_turns: list[int] | set[int] | None = None) -> dict:
    """Tokenize ChatML text and set labels=-100 for all non-assistant (and
    SRFT-masked) tokens while preserving `<|im_end|>` EOS stop tokens."""
    enc = tokenizer(
        text,
        truncation=True,
        max_length=max_length,
        return_offsets_mapping=True,
        add_special_tokens=False,
    )
    input_ids = enc["input_ids"]
    offsets = enc["offset_mapping"]
    spans = _assistant_spans(text, masked_turns=set(masked_turns or ()))

    im_end_id = None
    try:
        tid = tokenizer.convert_tokens_to_ids("<|im_end|>")
        if isinstance(tid, int) and tid >= 0:
            im_end_id = tid
    except Exception:
        im_end_id = None
    eos_ids = {x for x in (getattr(tokenizer, "eos_token_id", None), im_end_id) if x is not None}

    labels = [-100] * len(input_ids)
    for i, (s, e) in enumerate(offsets):
        if s == e:
            # Fast tokenizers can emit (0, 0) offsets for added special tokens like <|im_end|>.
            # If the immediately preceding token was inside an unmasked assistant span, keep EOS labeled.
            if input_ids[i] in eos_ids and i > 0 and labels[i - 1] != -100:
                labels[i] = input_ids[i]
            continue
        if any(a <= s and e <= b for a, b in spans):
            labels[i] = input_ids[i]
    # Reject zero-supervision examples instead of silently falling back to full-token
    # labels. A record whose assistant turns are all SRFT-masked, were truncated away by
    # max_length, or have no <|im_start|>assistant marker would otherwise be trained as
    # full-prompt autoregression (supervising system/user/tool text and masked mistakes).
    if all(x == -100 for x in labels):
        return None
    return {
        "input_ids": input_ids,
        "attention_mask": enc["attention_mask"],
        "labels": labels,
    }


def _json_to_tokens(obj: dict, tokenizer, max_length: int):
    """Convert one JSONL record ({text} or {messages}) into a tokenized training
    example, or None when the record is empty or has zero supervised assistant tokens
    (all-masked / truncated / malformed). Callers must skip None records."""
    txt = obj.get("text")
    if not txt and obj.get("messages"):
        parts = []
        for m in obj["messages"]:
            parts.append(f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>")
        txt = "\n".join(parts)
    if not txt:
        return None
    return mask_labels_to_assistant(
        txt, tokenizer, max_length,
        masked_turns=obj.get("masked_assistant_turns"),
    )


def _load_rows(path: str, tokenizer, max_seq_length: int):
    """Load a JSONL file into tokenized examples. Returns (rows, rejected_count);
    rejected = empty records + zero-supervision records (all-masked/truncated/malformed)."""
    rows = []
    rejected = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = _json_to_tokens(json.loads(line), tokenizer, max_seq_length)
            if rec is None:
                rejected += 1
                continue
            rows.append(rec)
    return rows, rejected


def _adapter_has_nan(path: str) -> bool:
    """True if any tensor in a .safetensors adapter is non-finite (NaN/Inf).
    A late-step gradient blowup in mlx_lm leaves the SAVED final adapter all-NaN
    (observed on pentest-lora-v10), yet mlx_lm still exits 0 — so the caller must
    check the artifact, not just the return code."""
    try:
        from safetensors.numpy import load_file
        import numpy as np
        for v in load_file(path).values():
            v = v.astype(np.float32)
            if np.isnan(v).any() or np.isinf(v).any():
                return True
    except Exception:
        return False
    return False


def _guard_mlx_collapse(adapter_path: str) -> None:
    """mlx_lm saves the LAST step as adapters.safetensors even when that step
    collapsed to NaN. If it did, fall back to the newest clean 0000NNN_*.safetensors
    checkpoint (save_every) so a single blown step doesn't ship a dead adapter."""
    import glob
    import shutil
    final = os.path.join(adapter_path, "adapters.safetensors")
    if not os.path.exists(final) or not _adapter_has_nan(final):
        return
    ckpts = sorted(glob.glob(os.path.join(adapter_path, "[0-9]*_adapters.safetensors")))
    for c in reversed(ckpts):
        if not _adapter_has_nan(c):
            shutil.copyfile(c, final)
            print(f"[train_lora: mlx] WARNING final step collapsed to NaN — "
                  f"fell back to clean checkpoint {os.path.basename(c)}.", flush=True)
            return
    raise SystemExit("[train_lora: mlx] ERROR training collapsed to NaN and no "
                     "clean checkpoint exists — lower --lr or --iters and retrain.")


def run_mlx(args):
    py = venv_python(REPO_ROOT)
    model = args.model or "mlx-community/Hermes-3-Llama-3.1-8B-4bit"
    # MLX wants a gentler LR than CUDA/PEFT: it collapses to NaN at higher rates.
    mlx_lr = args.lr if args.lr is not None else 1e-5
    # mlx_lm's `lora` CLI has --learning-rate but no rank flag; rank/scale come
    # from a YAML config. Write one so --lr and --lora-r are actually honored
    # (previously both were silently dropped on this backend).
    os.makedirs(args.adapter_path, exist_ok=True)
    cfg_path = os.path.join(args.adapter_path, "_mlx_train_config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(
            f"learning_rate: {mlx_lr}\n"
            f"lora_parameters:\n"
            f"  rank: {args.lora_r}\n"
            f"  scale: 20.0\n"
            f"  dropout: 0.0\n"
        )
    cmd = [
        py, "-m", "mlx_lm", "lora",
        "--model", model,
        "--train",
        "--data", args.data,
        "--iters", str(args.iters),
        "--batch-size", str(args.batch_size),
        "--num-layers", str(args.num_layers),
        "--max-seq-length", str(args.max_seq_length),
        "--learning-rate", str(mlx_lr),
        "-c", cfg_path,
        "--adapter-path", args.adapter_path,
    ]
    # Auto-enable --mask-prompt on MLX when train.jsonl uses chat `messages` format
    auto_mask = False
    tp = os.path.join(args.data, "train.jsonl")
    if os.path.exists(tp):
        try:
            first = json.loads(open(tp, encoding="utf-8").readline() or "{}")
            auto_mask = isinstance(first.get("messages"), list)
        except Exception:
            pass
    if args.mask_prompt or auto_mask:
        cmd.append("--mask-prompt")
    print("[train_lora: mlx]", " ".join(cmd), flush=True)
    p = subprocess.run(cmd)
    if p.returncode != 0:
        sys.exit(p.returncode)
    _guard_mlx_collapse(args.adapter_path)
    sys.exit(0)


def run_peft(args):
    import torch
    from datasets import Dataset
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, Trainer, TrainingArguments

    model_name = args.model or os.environ.get("AGENT_HF_MODEL", "NousResearch/Hermes-3-Llama-3.1-8B")
    train_path = os.path.join(args.data, "train.jsonl")
    valid_path = os.path.join(args.data, "valid.jsonl")
    if not os.path.exists(train_path):
        print(f"ERROR: missing {train_path}", file=sys.stderr)
        sys.exit(1)

    use_cuda = torch.cuda.is_available()
    # Auto-enable gradient checkpointing on CUDA: the 128k-vocab logits of a
    # 2560-token sequence (1.2 GiB fp32) plus activations OOM a 24 GB GPU
    # without it. Set AGENT_NO_GRAD_CHECKPOINT=1 to opt out on larger GPUs.
    if use_cuda and os.environ.get("AGENT_NO_GRAD_CHECKPOINT", "0") != "1":
        args.gradient_checkpointing = True
    print(f"[train_lora: peft] model={model_name} cuda={use_cuda} "
          f"grad_checkpoint={args.gradient_checkpointing}", flush=True)
    tok = AutoTokenizer.from_pretrained(model_name)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    def _report_rejected(count, path):
        if count:
            print(f"[train_lora: peft] rejected {count} zero-supervision example(s) "
                  f"from {os.path.basename(path)} (all-masked/truncated/malformed)", flush=True)

    train_rows, train_rejected = _load_rows(train_path, tok, args.max_seq_length)
    _report_rejected(train_rejected, train_path)
    train_ds = Dataset.from_list(train_rows)
    if os.path.exists(valid_path):
        valid_rows, valid_rejected = _load_rows(valid_path, tok, args.max_seq_length)
        _report_rejected(valid_rejected, valid_path)
        valid_ds = Dataset.from_list(valid_rows)
    else:
        valid_ds = None

    load_kw = {}
    use_4bit = use_cuda and has_module("bitsandbytes") and os.environ.get("AGENT_LOAD_4BIT", "1") == "1"
    if use_4bit:
        from transformers import BitsAndBytesConfig
        load_kw["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_compute_dtype=torch.bfloat16,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
        )
        load_kw["device_map"] = {"": 0}
    elif use_cuda:
        load_kw["torch_dtype"] = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
        load_kw["device_map"] = {"": 0}

    model = AutoModelForCausalLM.from_pretrained(model_name, **load_kw)
    if use_4bit:
        model = prepare_model_for_kbit_training(
            model,
            use_gradient_checkpointing=args.gradient_checkpointing,
            gradient_checkpointing_kwargs={"use_reentrant": False} if args.gradient_checkpointing else None,
        )
    if args.gradient_checkpointing:
        model.config.use_cache = False

    lora_cfg = LoraConfig(
        r=args.lora_r,
        lora_alpha=args.lora_r * 2,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    model = get_peft_model(model, lora_cfg)
    model.print_trainable_parameters()

    def collate(features):
        raw_max = max(len(f["input_ids"]) for f in features)
        # Bucket sequence length to multiples of 256 (capped at max_seq_length)
        # so PyTorch's CUDA caching allocator reuses the same ~1GB lm_head
        # logits buffer instead of fragmenting across hundreds of unique lengths.
        bucket = 256
        max_len = min(args.max_seq_length, ((raw_max + bucket - 1) // bucket) * bucket)
        pad_id = tok.pad_token_id
        batch = {"input_ids": [], "attention_mask": [], "labels": []}
        for f in features:
            ids = f["input_ids"][:max_len]
            att = f["attention_mask"][:max_len]
            lbl = f["labels"][:max_len]
            pad = max_len - len(ids)
            batch["input_ids"].append(ids + [pad_id] * pad)
            batch["attention_mask"].append(att + [0] * pad)
            batch["labels"].append(lbl + [-100] * pad)
        return {k: torch.tensor(v, dtype=torch.long) for k, v in batch.items()}

    os.makedirs(args.adapter_path, exist_ok=True)
    optim_name = "paged_adamw_8bit" if (use_cuda and has_module("bitsandbytes")) else "adamw_torch"
    from transformers import TrainerCallback

    class _CudaCacheTrimCallback(TrainerCallback):
        """Trim fragmented CUDA reserved blocks after each optimizer step so
        Windows WDDM never spills past physical VRAM into slow system RAM."""
        def on_step_end(self, _args, _state, _control, **kwargs):
            if use_cuda:
                torch.cuda.empty_cache()

    import inspect
    ta_sig = inspect.signature(TrainingArguments.__init__).parameters
    eval_key = "eval_strategy" if "eval_strategy" in ta_sig else "evaluation_strategy"
    has_val = valid_ds is not None and len(valid_ds) > 0
    ta_kw = {
        "output_dir": args.adapter_path,
        "max_steps": args.iters,
        "per_device_train_batch_size": args.batch_size,
        "per_device_eval_batch_size": 1,
        "gradient_accumulation_steps": 4,
        "learning_rate": (args.lr if args.lr is not None else 2e-4),
        "lr_scheduler_type": "cosine",
        "warmup_ratio": 0.05,
        "bf16": use_cuda and torch.cuda.is_bf16_supported(),
        "fp16": use_cuda and not torch.cuda.is_bf16_supported(),
        "tf32": use_cuda and torch.cuda.is_bf16_supported(),
        "optim": optim_name,
        "dataloader_pin_memory": False,
        "logging_steps": 20,
        "save_strategy": "no",
        "report_to": "none",
        "remove_unused_columns": False,
        "gradient_checkpointing": args.gradient_checkpointing,
        "gradient_checkpointing_kwargs": {"use_reentrant": False} if args.gradient_checkpointing else None,
    }
    if has_val and eval_key in ta_sig:
        ta_kw[eval_key] = "steps"
        ta_kw["eval_steps"] = max(50, min(100, args.iters // 4 or 50))
    targs = TrainingArguments(**{k: v for k, v in ta_kw.items() if k in ta_sig})
    trainer = Trainer(
        model=model,
        args=targs,
        train_dataset=train_ds,
        eval_dataset=valid_ds,
        data_collator=collate,
        callbacks=[_CudaCacheTrimCallback()] if use_cuda else None,
    )
    trainer.train()
    model.save_pretrained(args.adapter_path)
    tok.save_pretrained(args.adapter_path)
    print(f"[train_lora: peft] saved adapter -> {args.adapter_path}", flush=True)


def run_dpo(args):
    """DPO preference tuning on benchmark `preference_pairs.jsonl` ({prompt, chosen, rejected})
    using `trl.DPOTrainer` on CUDA/PEFT."""
    import torch
    from datasets import Dataset
    from peft import LoraConfig, PeftModel, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer
    from trl import DPOConfig, DPOTrainer

    pairs_path = args.dpo_data
    if not pairs_path or not os.path.exists(pairs_path):
        print(f"ERROR: DPO preference pairs file missing: {pairs_path}", file=sys.stderr)
        sys.exit(1)

    rows = []
    with open(pairs_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if obj.get("prompt") and obj.get("chosen") and obj.get("rejected"):
                rows.append({
                    "prompt": obj["prompt"],
                    "chosen": obj["chosen"],
                    "rejected": obj["rejected"],
                })
    if not rows:
        print(f"ERROR: no valid preference pairs in {pairs_path}", file=sys.stderr)
        sys.exit(1)

    # Guard against overfitting: DPO on a handful of pairs (e.g. 7) collapses the
    # model's general tool-calling ability. Refuse to run below MIN_DPO_PAIRS.
    min_pairs = int(os.environ.get("MIN_DPO_PAIRS", "50"))
    if len(rows) < min_pairs:
        print(f"ERROR: only {len(rows)} preference pairs (< MIN_DPO_PAIRS={min_pairs}); "
              f"refusing DPO to avoid overfit/catastrophic forgetting. "
              f"Run a larger live benchmark first, or override with MIN_DPO_PAIRS.", file=sys.stderr)
        sys.exit(2)

    model_name = args.model or os.environ.get("AGENT_HF_MODEL", "NousResearch/Hermes-3-Llama-3.1-8B")
    use_cuda = torch.cuda.is_available()
    print(f"[train_lora: dpo] pairs={len(rows)} model={model_name} cuda={use_cuda}", flush=True)

    tok = AutoTokenizer.from_pretrained(model_name)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    load_kw = {}
    use_4bit = use_cuda and has_module("bitsandbytes") and os.environ.get("AGENT_LOAD_4BIT", "1") == "1"
    if use_4bit:
        from transformers import BitsAndBytesConfig
        load_kw["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_compute_dtype=torch.bfloat16,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
        )
        load_kw["device_map"] = {"": 0}
    elif use_cuda:
        load_kw["torch_dtype"] = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
        load_kw["device_map"] = {"": 0}

    model = AutoModelForCausalLM.from_pretrained(model_name, **load_kw)
    if use_4bit:
        model = prepare_model_for_kbit_training(model)

    peft_cfg = None
    if args.init_adapter and os.path.isdir(args.init_adapter):
        model = PeftModel.from_pretrained(model, args.init_adapter, is_trainable=True)
    else:
        peft_cfg = LoraConfig(
            r=args.lora_r,
            lora_alpha=args.lora_r * 2,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
        )

    import inspect
    os.makedirs(args.adapter_path, exist_ok=True)
    dpo_sig = inspect.signature(DPOConfig.__init__).parameters
    dpo_kw = {
        "output_dir": args.adapter_path,
        "max_steps": args.iters,
        "per_device_train_batch_size": args.batch_size,
        "gradient_accumulation_steps": 4,
        "learning_rate": args.lr if args.lr is not None else 5e-6,
        "beta": args.dpo_beta,
        "bf16": use_cuda and torch.cuda.is_bf16_supported(),
        "fp16": use_cuda and not torch.cuda.is_bf16_supported(),
        "logging_steps": 10,
        "save_strategy": "no",
        "report_to": "none",
        "max_length": args.max_seq_length,
        "max_prompt_length": min(2400, (args.max_seq_length * 3) // 4),
        "gradient_checkpointing": args.gradient_checkpointing,
    }
    dpo_cfg = DPOConfig(**{k: v for k, v in dpo_kw.items() if k in dpo_sig})
    trainer = DPOTrainer(
        model=model,
        args=dpo_cfg,
        train_dataset=Dataset.from_list(rows),
        processing_class=tok,
        peft_config=peft_cfg,
    )
    trainer.train()
    trainer.model.save_pretrained(args.adapter_path)
    tok.save_pretrained(args.adapter_path)
    print(f"[train_lora: dpo] saved DPO adapter -> {args.adapter_path}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="", help="SFT dataset dir (train.jsonl/valid.jsonl)")
    ap.add_argument("--adapter-path", required=True)
    ap.add_argument("--model", default="")
    ap.add_argument("--iters", type=int, default=400)
    ap.add_argument("--batch-size", type=int, default=1)
    ap.add_argument("--num-layers", type=int, default=8)
    ap.add_argument("--max-seq-length", type=int, default=3072)
    ap.add_argument("--lora-r", type=int, default=16)
    ap.add_argument("--lr", type=float, default=None,
                    help="Adam learning rate. Default depends on backend: "
                         "2e-4 on CUDA/PEFT, 1e-5 on MLX (higher MLX LRs risk "
                         "late-step NaN collapse).")
    ap.add_argument("--mask-prompt", action="store_true",
                    help="MLX: mask loss on prompt/non-assistant turns")
    ap.add_argument("--gradient-checkpointing", action="store_true",
                    help="Trade compute for lower activation memory (helps when VRAM is contended)")
    ap.add_argument("--dpo", action="store_true", help="Run DPO preference tuning via trl.DPOTrainer")
    ap.add_argument("--dpo-data", default="", help="Path to preference_pairs.jsonl")
    ap.add_argument("--dpo-beta", type=float, default=0.1)
    ap.add_argument("--init-adapter", default="", help="Optional starting SFT LoRA adapter for DPO")
    ap.add_argument("--backend", default="", choices=("", "mlx", "cuda_peft", "cpu_peft"))
    args = ap.parse_args()

    if is_mac() and os.environ.get("ALLOW_MAC_TRAINING") != "1":
        raise SystemExit(
            "[train_lora] Local training is disabled on macOS (run-only mode).\n"
            "  Reason: MLX training lacks GBNF parity and risks NaN collapse on Apple Silicon.\n"
            "  Workflow: train & export a GGUF on Windows/Linux CUDA via merge_and_export.py --gguf,\n"
            "            then copy model-*.gguf to macOS and serve with `llama-server`.\n"
            "  Override (dev only): ALLOW_MAC_TRAINING=1 python training/scripts/train_lora.py ..."
        )

    if args.dpo:
        run_dpo(args)
        return
    if not args.data:
        ap.error("--data is required for SFT mode (or pass --dpo --dpo-data <pairs.jsonl>)")

    backend = args.backend or detect_training_backend()
    if backend == "unsupported":
        raise SystemExit(
            "[train_lora] No supported training backend detected (training_backend=unsupported). "
            "Train on a CUDA workstation or set ALLOW_MAC_TRAINING=1 / --backend."
        )
    if backend == "mlx":
        run_mlx(args)
    else:
        run_peft(args)


if __name__ == "__main__":
    main()
