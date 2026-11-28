#!/usr/bin/env python3
"""Merge a PEFT LoRA adapter into its base HuggingFace model for portable export.

Enables training fast on Windows/Linux CUDA (RTX 4090) and deploying anywhere:
  * Standalone merged HF safetensors model (Transformers / vLLM)
  * GGUF conversion for Ollama (llama.cpp convert_hf_to_gguf.py + Ollama Modelfile)
  * MLX 4-bit conversion for macOS Apple Silicon (`python -m mlx_lm convert -q`)

Usage:
  python -I training/scripts/merge_and_export.py \
      --adapter training/checkpoints/pentest-lora-v4 \
      --out training/checkpoints/merged-v4 \
      [--model NousResearch/Hermes-3-Llama-3.1-8B] [--write-modelfile]
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO_ROOT, "agent"))
import platform_env  # noqa: F401,E402 — auto-loads .env.local HF_TOKEN


def write_ollama_modelfile(out_dir: str, gguf_name: str = "model-q4_k_m.gguf") -> str:
    mf_path = os.path.join(out_dir, "Modelfile")
    content = (
        f"FROM ./{gguf_name}\n"
        'PARAMETER temperature 0.0\n'
        'PARAMETER stop "<|im_end|>"\n'
        'PARAMETER stop "<|im_start|>"\n'
    )
    with open(mf_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return mf_path


def merge_peft_adapter(base_model: str, adapter_dir: str, out_dir: str, write_modelfile: bool = True) -> str:
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    if not os.path.exists(os.path.join(adapter_dir, "adapter_config.json")):
        raise FileNotFoundError(f"No PEFT adapter_config.json found in {adapter_dir}")

    print(f"[merge] Loading base model {base_model} (fp16/bf16 on CPU/GPU)...", flush=True)
    dtype = torch.bfloat16 if (torch.cuda.is_available() and torch.cuda.is_bf16_supported()) else torch.float16
    tok = AutoTokenizer.from_pretrained(base_model)
    base = AutoModelForCausalLM.from_pretrained(base_model, torch_dtype=dtype, device_map="auto" if torch.cuda.is_available() else None)

    print(f"[merge] Applying PEFT adapter {adapter_dir} and merging weights...", flush=True)
    model = PeftModel.from_pretrained(base, adapter_dir)
    merged = model.merge_and_unload()

    os.makedirs(out_dir, exist_ok=True)
    merged.save_pretrained(out_dir, safe_serialization=True)
    tok.save_pretrained(out_dir)
    if write_modelfile:
        write_ollama_modelfile(out_dir)
    print(f"[merge] Saved merged HF checkpoint -> {out_dir}", flush=True)
    print("\nNext-step export commands:")
    print(f"  macOS MLX 4-bit : python -m mlx_lm convert --hf-path {out_dir} --mlx-path {out_dir}-mlx-4bit -q")
    print(f"  GGUF / Ollama   : python convert_hf_to_gguf.py {out_dir} --outtype q8_0 --outfile {out_dir}/model-q8_0.gguf")
    print(f"                    ollama create pentest-agent -f {out_dir}/Modelfile")
    print(f"  llama.cpp fast  : llama-server -m {out_dir}/model-q8_0.gguf -ngl 99 --port 8081")
    print(f"                    # then run agent with: OPENAI_BASE_URL=http://127.0.0.1:8081/v1 AGENT_CONSTRAINED_TOOLS=1 --backend openai_compat")
    return out_dir


def main():
    ap = argparse.ArgumentParser(description="Merge PEFT LoRA adapter into standalone HF checkpoint")
    ap.add_argument("--adapter", required=True, help="Path to PEFT adapter directory")
    ap.add_argument("--out", required=True, help="Output directory for merged HF checkpoint")
    ap.add_argument("--model", default=os.environ.get("AGENT_HF_MODEL", "NousResearch/Hermes-3-Llama-3.1-8B"))
    ap.add_argument("--no-modelfile", action="store_true")
    args = ap.parse_args()
    merge_peft_adapter(args.model, args.adapter, args.out, write_modelfile=not args.no_modelfile)


if __name__ == "__main__":
    main()
