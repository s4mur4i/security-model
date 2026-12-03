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

from platform_env import detect_training_backend, has_module, venv_python  # noqa: E402


def _assistant_spans(text: str) -> list[tuple[int, int]]:
    """Return character ranges belonging to assistant turns in ChatML text so
    loss is computed ONLY on assistant responses (not system/user/tool outputs)."""
    spans = []
    marker = "<|im_start|>assistant\n"
    end_marker = "<|im_end|>"
    idx = 0
    while True:
        start = text.find(marker, idx)
        if start == -1:
            break
        body_start = start + len(marker)
        end = text.find(end_marker, body_start)
        if end == -1:
            spans.append((body_start, len(text)))
            break
        spans.append((body_start, end + len(end_marker)))
        idx = end + len(end_marker)
    return spans


def mask_labels_to_assistant(text: str, tokenizer, max_length: int) -> dict:
    """Tokenize ChatML text and set labels=-100 for all non-assistant tokens."""
    enc = tokenizer(
        text,
        truncation=True,
        max_length=max_length,
        return_offsets_mapping=True,
    )
    input_ids = enc["input_ids"]
    offsets = enc["offset_mapping"]
    spans = _assistant_spans(text)

    labels = [-100] * len(input_ids)
    for i, (s, e) in enumerate(offsets):
        if s == e:
            continue
        if any(a <= s and e <= b for a, b in spans):
            labels[i] = input_ids[i]
    # Fallback: if no assistant spans matched (e.g., plain text), train on all tokens
    if all(x == -100 for x in labels):
        labels = list(input_ids)
    return {
        "input_ids": input_ids,
        "attention_mask": enc["attention_mask"],
        "labels": labels,
    }


def run_mlx(args):
    py = venv_python(REPO_ROOT)
    model = args.model or "mlx-community/Hermes-3-Llama-3.1-8B-4bit"
    cmd = [
        py, "-m", "mlx_lm", "lora",
        "--model", model,
        "--train",
        "--data", args.data,
        "--iters", str(args.iters),
        "--batch-size", str(args.batch_size),
        "--num-layers", str(args.num_layers),
        "--max-seq-length", str(args.max_seq_length),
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
    sys.exit(p.returncode)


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

    def load_rows(path):
        rows = []
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                txt = obj.get("text")
                if not txt and obj.get("messages"):
                    parts = []
                    for m in obj["messages"]:
                        parts.append(f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>")
                    txt = "\n".join(parts)
                if txt:
                    rows.append(mask_labels_to_assistant(txt, tok, args.max_seq_length))
        return rows

    train_ds = Dataset.from_list(load_rows(train_path))
    valid_ds = Dataset.from_list(load_rows(valid_path)) if os.path.exists(valid_path) else None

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

    targs = TrainingArguments(
        output_dir=args.adapter_path,
        max_steps=args.iters,
        per_device_train_batch_size=args.batch_size,
        gradient_accumulation_steps=4,
        learning_rate=args.lr,
        bf16=use_cuda and torch.cuda.is_bf16_supported(),
        fp16=use_cuda and not torch.cuda.is_bf16_supported(),
        tf32=use_cuda and torch.cuda.is_bf16_supported(),
        optim=optim_name,
        dataloader_pin_memory=False,
        logging_steps=20,
        save_strategy="no",
        report_to="none",
        remove_unused_columns=False,
        gradient_checkpointing=args.gradient_checkpointing,
        gradient_checkpointing_kwargs={"use_reentrant": False} if args.gradient_checkpointing else None,
    )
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
        "learning_rate": args.lr,
        "beta": args.dpo_beta,
        "bf16": use_cuda and torch.cuda.is_bf16_supported(),
        "fp16": use_cuda and not torch.cuda.is_bf16_supported(),
        "logging_steps": 10,
        "save_strategy": "no",
        "report_to": "none",
        "max_length": args.max_seq_length,
        "max_prompt_length": min(1024, args.max_seq_length // 2),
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
    ap.add_argument("--max-seq-length", type=int, default=2560)
    ap.add_argument("--lora-r", type=int, default=16)
    ap.add_argument("--lr", type=float, default=2e-4)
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

    if args.dpo:
        run_dpo(args)
        return
    if not args.data:
        ap.error("--data is required for SFT mode (or pass --dpo --dpo-data <pairs.jsonl>)")

    backend = args.backend or detect_training_backend()
    if backend == "mlx":
        run_mlx(args)
    else:
        run_peft(args)


if __name__ == "__main__":
    main()
