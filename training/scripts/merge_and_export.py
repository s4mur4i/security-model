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
      [--model NousResearch/Hermes-3-Llama-3.1-8B] [--quant q8_0] \
      [--gguf] [--ollama-register pentest-agent]
"""
import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO_ROOT, "agent"))
import platform_env  # noqa: F401,E402 — auto-loads .env.local HF_TOKEN

# Quantizations supported by the VENDORED llama.cpp convert_hf_to_gguf.py.
# (Newer llama.cpp dropped the legacy k-quants q4_k_m/q5_k_m/q6_k; the 8-bit
# option is q8_0, and tq1_0/tq2_0 are ternary 1.5/2-bit.)
GGUF_QUANTS = ("q8_0", "f16", "bf16", "f32", "tq1_0", "tq2_0", "auto")


def write_ollama_modelfile(out_dir: str, gguf_name: str) -> str:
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


def find_convert_script() -> str | None:
    """Locate llama.cpp's `convert_hf_to_gguf.py`, else None."""
    cands = []
    lcpp = os.environ.get("LLAMA_CPP_DIR")
    if lcpp:
        cands.append(os.path.join(lcpp, "convert_hf_to_gguf.py"))
    cands += [
        os.path.join(REPO_ROOT, "tools", "llama.cpp", "convert_hf_to_gguf.py"),
        os.path.join(REPO_ROOT, "llama.cpp", "convert_hf_to_gguf.py"),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return os.path.abspath(c)
    return None


def convert_to_gguf(out_dir: str, quant: str, auto: bool) -> str:
    """Convert a merged HF checkpoint to GGUF. Returns the GGUF path (may not
    exist yet when llama.cpp is unavailable)."""
    if quant not in GGUF_QUANTS:
        raise SystemExit(f"unknown --quant {quant!r}; choose from {', '.join(GGUF_QUANTS)}")
    gguf_name = f"model-{quant}.gguf"
    outfile = os.path.join(out_dir, gguf_name)
    script = find_convert_script()
    if auto:
        if script:
            print(f"[gguf] Converting {out_dir} -> {outfile} via {script}...", flush=True)
            subprocess.run(
                [sys.executable, script, out_dir, "--outtype", quant, "--outfile", outfile],
                check=True,
            )
        else:
            print("[gguf] llama.cpp convert_hf_to_gguf.py not found — set LLAMA_CPP_DIR to auto-run.", flush=True)
            print(f"       Manual: python convert_hf_to_gguf.py {out_dir} --outtype {quant} --outfile {outfile}", flush=True)
    return outfile


def register_ollama(out_dir: str, gguf_name: str, model_name: str) -> None:
    mf = write_ollama_modelfile(out_dir, gguf_name)
    if not shutil.which("ollama"):
        print(f"[ollama] 'ollama' not on PATH — run later: ollama create {model_name} -f {mf}", flush=True)
        return
    print(f"[ollama] Registering {model_name} from {mf}...", flush=True)
    subprocess.run(["ollama", "create", model_name, "-f", mf], check=True)


def print_launch_commands(out_dir: str, gguf_name: str, model_name: str) -> None:
    print("\nExact launch commands for the generated GGUF:")
    print(f"  # Option A — llama-server (GBNF constrained decoding):")
    print(f"  llama-server -m {os.path.join(out_dir, gguf_name)} -ngl 99 --port 8081")
    print(f"  $env:OPENAI_BASE_URL=\"http://127.0.0.1:8081/v1\"")
    print(f"  $env:AGENT_CONSTRAINED_TOOLS=\"1\"")
    print(f"  # Option B — Ollama:")
    print(f"  ollama create {model_name} -f {os.path.join(out_dir, 'Modelfile')}")


def merge_peft_adapter(base_model: str, adapter_dir: str, out_dir: str,
                       quant: str = "q8_0", auto_gguf: bool = False,
                       ollama_name: str | None = None) -> str:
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
    print(f"[merge] Saved merged HF checkpoint -> {out_dir}", flush=True)

    gguf_name = f"model-{quant}.gguf"
    gguf_path = convert_to_gguf(out_dir, quant, auto_gguf)

    model_name = ollama_name or "pentest-agent"
    if ollama_name:
        register_ollama(out_dir, gguf_name, ollama_name)
    else:
        write_ollama_modelfile(out_dir, gguf_name)

    print_launch_commands(out_dir, gguf_name, model_name)
    print(f"\n  macOS MLX 4-bit : python -m mlx_lm convert --hf-path {out_dir} --mlx-path {out_dir}-mlx-4bit -q")
    return out_dir


def main():
    ap = argparse.ArgumentParser(description="Merge PEFT LoRA adapter into standalone HF checkpoint")
    ap.add_argument("--adapter", required=True, help="Path to PEFT adapter directory")
    ap.add_argument("--out", required=True, help="Output directory for merged HF checkpoint")
    ap.add_argument("--model", default=os.environ.get("AGENT_HF_MODEL", "NousResearch/Hermes-3-Llama-3.1-8B"))
    ap.add_argument("--quant", default="q8_0", choices=GGUF_QUANTS, help="GGUF quantization (default q8_0)")
    ap.add_argument("--gguf", action="store_true", help="Auto-run llama.cpp convert_hf_to_gguf.py if LLAMA_CPP_DIR is set")
    ap.add_argument("--ollama-register", metavar="NAME", help="Write Modelfile + run `ollama create NAME`")
    args = ap.parse_args()
    merge_peft_adapter(args.model, args.adapter, args.out,
                       quant=args.quant, auto_gguf=args.gguf, ollama_name=args.ollama_register)


if __name__ == "__main__":
    main()
