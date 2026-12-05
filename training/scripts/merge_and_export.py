#!/usr/bin/env python3
"""Merge a PEFT LoRA adapter into its base HuggingFace model for portable export.

Enables training fast on Windows/Linux CUDA (RTX 4090) and deploying anywhere:
  * Standalone merged HF safetensors model (Transformers / vLLM)
  * GGUF conversion for `llama-server` (macOS/Windows/Linux with GBNF grammar)
    and Ollama — supports direct quants (`q8_0`, `f16`, `bf16`, `f32`, `tq1_0`,
    `tq2_0`, `auto`) AND 2-step K-quants (`q4_k_m`, `q5_k_m`, `q6_k`, `q4_0`)
    via `convert_hf_to_gguf.py` + `llama-quantize`.

Usage:
  python -I training/scripts/merge_and_export.py \
      --adapter training/checkpoints/pentest-lora-v10 \
      --out training/checkpoints/merged-v10 \
      [--model NousResearch/Hermes-3-Llama-3.1-8B] [--quant q8_0|q5_k_m|q4_k_m] \
      [--gguf] [--keep-f16] [--ollama-register pentest-agent]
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

# Direct outtypes emitted by llama.cpp's Python convert_hf_to_gguf.py.
DIRECT_GGUF_QUANTS = ("q8_0", "f16", "bf16", "f32", "tq1_0", "tq2_0", "auto")
# K-quants / 4-bit quants require the 2-step pipeline:
#   1) convert_hf_to_gguf.py --outtype f16  ->  model-f16.gguf
#   2) llama-quantize model-f16.gguf model-<quant>.gguf <QUANT_UPPER>
K_GGUF_QUANTS = ("q4_k_m", "q5_k_m", "q6_k", "q4_0")
GGUF_QUANTS = DIRECT_GGUF_QUANTS + K_GGUF_QUANTS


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


def find_quantize_bin() -> str | None:
    """Locate llama.cpp's `llama-quantize` executable (needed for Q4_K_M/Q5_K_M/Q6_K)."""
    env_bin = os.environ.get("LLAMA_QUANTIZE_BIN", "").strip()
    if env_bin and os.path.isfile(env_bin):
        return os.path.abspath(env_bin)
    on_path = shutil.which("llama-quantize")
    if on_path:
        return os.path.abspath(on_path)
    exe = "llama-quantize.exe" if os.name == "nt" else "llama-quantize"
    cands = []
    lcpp = os.environ.get("LLAMA_CPP_DIR")
    if lcpp:
        cands += [
            os.path.join(lcpp, "build", "bin", exe),
            os.path.join(lcpp, "build", "bin", "Release", exe),
            os.path.join(lcpp, exe),
        ]
    cands += [
        os.path.join(REPO_ROOT, "tools", "llama.cpp", "build", "bin", exe),
        os.path.join(REPO_ROOT, "tools", "llama.cpp", "build", "bin", "Release", exe),
        os.path.join(REPO_ROOT, "tools", "llama.cpp", exe),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return os.path.abspath(c)
    return None


def convert_to_gguf(out_dir: str, quant: str, auto: bool, keep_f16: bool = False) -> str:
    """Convert a merged HF checkpoint to GGUF. Returns the GGUF path (may not
    exist yet when llama.cpp or llama-quantize is unavailable)."""
    if quant not in GGUF_QUANTS:
        raise SystemExit(f"unknown --quant {quant!r}; choose from {', '.join(GGUF_QUANTS)}")
    gguf_name = f"model-{quant}.gguf"
    outfile = os.path.join(out_dir, gguf_name)
    script = find_convert_script()
    if not auto:
        return outfile

    if not script:
        print("[gguf] llama.cpp convert_hf_to_gguf.py not found — set LLAMA_CPP_DIR to auto-run.", flush=True)
        if quant in K_GGUF_QUANTS:
            f16 = os.path.join(out_dir, "model-f16.gguf")
            print(f"       Manual step 1: python convert_hf_to_gguf.py {out_dir} --outtype f16 --outfile {f16}", flush=True)
            print(f"       Manual step 2: llama-quantize {f16} {outfile} {quant.upper()}", flush=True)
        else:
            print(f"       Manual: python convert_hf_to_gguf.py {out_dir} --outtype {quant} --outfile {outfile}", flush=True)
        return outfile

    if quant in DIRECT_GGUF_QUANTS:
        print(f"[gguf] Converting {out_dir} -> {outfile} via {script}...", flush=True)
        subprocess.run(
            [sys.executable, script, out_dir, "--outtype", quant, "--outfile", outfile],
            check=True,
        )
        return outfile

    # 2-step K-quant path: HF -> f16 GGUF -> llama-quantize -> model-<quant>.gguf
    qbin = find_quantize_bin()
    f16_path = os.path.join(out_dir, "model-f16.gguf")
    if not qbin:
        print(
            f"[gguf] --quant {quant} requires `llama-quantize` (not found on PATH or LLAMA_QUANTIZE_BIN).\n"
            "       Install prebuilt llama.cpp binaries:\n"
            "         Windows: winget install ggml.llamacpp  (or GitHub Releases -> add to PATH)\n"
            "         macOS  : brew install llama.cpp\n"
            f"       Then run:\n"
            f"         python {script} {out_dir} --outtype f16 --outfile {f16_path}\n"
            f"         llama-quantize {f16_path} {outfile} {quant.upper()}",
            flush=True,
        )
        return outfile

    print(f"[gguf] Step 1/2: Converting {out_dir} -> {f16_path} (f16)...", flush=True)
    subprocess.run(
        [sys.executable, script, out_dir, "--outtype", "f16", "--outfile", f16_path],
        check=True,
    )
    print(f"[gguf] Step 2/2: Quantizing {f16_path} -> {outfile} ({quant.upper()}) via {qbin}...", flush=True)
    subprocess.run([qbin, f16_path, outfile, quant.upper()], check=True)
    if not keep_f16 and os.path.isfile(f16_path):
        try:
            os.remove(f16_path)
            print(f"[gguf] Removed intermediate {f16_path} (pass --keep-f16 to preserve).", flush=True)
        except OSError:
            pass
    return outfile


def register_ollama(out_dir: str, gguf_name: str, model_name: str) -> None:
    mf = write_ollama_modelfile(out_dir, gguf_name)
    if not shutil.which("ollama"):
        print(f"[ollama] 'ollama' not on PATH — run later: ollama create {model_name} -f {mf}", flush=True)
        return
    print(f"[ollama] Registering {model_name} from {mf}...", flush=True)
    subprocess.run(["ollama", "create", model_name, "-f", mf], check=True)


def print_launch_commands(out_dir: str, gguf_name: str, model_name: str) -> None:
    gguf_path = os.path.join(out_dir, gguf_name)
    print("\nExact launch commands for the generated GGUF:")
    print("  # Option A — llama-server (recommended on macOS/Windows/Linux; GBNF grammar):")
    print(f"  llama-server -m {gguf_path} -ngl 99 --host 127.0.0.1 --port 8081 -c 8192")
    print("  # macOS / Linux:")
    print('  export AGENT_BACKEND=openai_compat OPENAI_BASE_URL=http://127.0.0.1:8081/v1 AGENT_CONSTRAINED_TOOLS=1')
    print("  # Windows PowerShell:")
    print('  $env:AGENT_BACKEND="openai_compat"; $env:OPENAI_BASE_URL="http://127.0.0.1:8081/v1"; $env:AGENT_CONSTRAINED_TOOLS="1"')
    print("  # Option B — Ollama:")
    print(f"  ollama create {model_name} -f {os.path.join(out_dir, 'Modelfile')}")


def merge_peft_adapter(base_model: str, adapter_dir: str, out_dir: str,
                       quant: str = "q8_0", auto_gguf: bool = False,
                       ollama_name: str | None = None,
                       keep_f16: bool = False) -> str:
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    if not os.path.exists(os.path.join(adapter_dir, "adapter_config.json")):
        raise FileNotFoundError(f"No PEFT adapter_config.json found in {adapter_dir}")

    print(f"[merge] Loading base model {base_model} (bf16/fp16 on CPU for clean LoRA merge)...", flush=True)
    dtype = torch.bfloat16 if (torch.cuda.is_available() and torch.cuda.is_bf16_supported()) else torch.float16
    tok = AutoTokenizer.from_pretrained(base_model)
    base = AutoModelForCausalLM.from_pretrained(
        base_model, torch_dtype=dtype, device_map="cpu", low_cpu_mem_usage=True
    )

    print(f"[merge] Applying PEFT adapter {adapter_dir} and merging weights...", flush=True)
    model = PeftModel.from_pretrained(base, adapter_dir)
    merged = model.merge_and_unload()

    os.makedirs(out_dir, exist_ok=True)
    merged.save_pretrained(out_dir, safe_serialization=True)
    tok.save_pretrained(out_dir)
    print(f"[merge] Saved merged HF checkpoint -> {out_dir}", flush=True)

    gguf_name = f"model-{quant}.gguf"
    convert_to_gguf(out_dir, quant, auto_gguf, keep_f16=keep_f16)

    model_name = ollama_name or "pentest-agent"
    if ollama_name:
        register_ollama(out_dir, gguf_name, ollama_name)
    else:
        write_ollama_modelfile(out_dir, gguf_name)

    print_launch_commands(out_dir, gguf_name, model_name)
    return out_dir


def main():
    ap = argparse.ArgumentParser(description="Merge PEFT LoRA adapter into standalone HF checkpoint")
    ap.add_argument("--adapter", required=True, help="Path to PEFT adapter directory")
    ap.add_argument("--out", required=True, help="Output directory for merged HF checkpoint")
    ap.add_argument("--model", default=os.environ.get("AGENT_HF_MODEL", "NousResearch/Hermes-3-Llama-3.1-8B"))
    ap.add_argument("--quant", default="q8_0", choices=GGUF_QUANTS, help="GGUF quantization (default q8_0; q4_k_m/q5_k_m/q6_k use llama-quantize)")
    ap.add_argument("--gguf", action="store_true", help="Auto-run llama.cpp convert_hf_to_gguf.py (and llama-quantize for k-quants)")
    ap.add_argument("--keep-f16", action="store_true", help="Keep intermediate model-f16.gguf when building k-quants")
    ap.add_argument("--ollama-register", metavar="NAME", help="Write Modelfile + run `ollama create NAME`")
    args = ap.parse_args()
    merge_peft_adapter(args.model, args.adapter, args.out,
                       quant=args.quant, auto_gguf=args.gguf,
                       ollama_name=args.ollama_register, keep_f16=args.keep_f16)


if __name__ == "__main__":
    main()
