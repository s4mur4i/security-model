#!/usr/bin/env python3
r"""Cross-platform Phase 0 — Environment Setup (Windows / Linux build + macOS run-only).

Auto-detects OS, CPU/GPU (NVIDIA CUDA, CPU, macOS run-only), creates `.venv`
if missing, installs platform-appropriate dependencies, checks Docker + security
tools, and optionally pre-pulls agent runner images.

Platform behavior:
  * macOS         : lightweight RUN-ONLY setup (`requirements-runtime.txt`, or
                    `requirements-runtime-lite.txt` with `--fts-only` / `MAC_RAG_MODE=fts`).
                    Skips local MLX/PyTorch training packages & llama.cpp source build;
                    checks `llama-server` / Ollama + copied GGUF & RAG snapshot.
  * Windows/Linux : full workstation stack (`requirements.txt`, CUDA PyTorch,
                    PEFT/TRL/bitsandbytes, vendored `tools/llama.cpp` for GGUF export).

Env knobs:
  SKIP_PIP=1                    skip pip installs (offline / check-only)
  SKIP_TRAINING_DEPS=1          skip PEFT/TRL training packages
  MAC_RAG_MODE=hybrid|fts       macOS RAG mode (fts = zero-torch FTS5-only)
  AGENT_SKIP_LLAMACPP=1         skip vendoring tools/llama.cpp on build boxes
  AGENT_SKIP_IMAGE_PULL=1       skip Docker image pre-pull
  AGENT_SKIP_TOOLCHAIN_PULL=1   pull only core Docker images
"""
import argparse
import os
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "agent"))

from platform_env import (  # noqa: E402
    detect_nvidia_gpu,
    is_arm,
    is_linux,
    is_mac,
    is_windows,
    os_name,
    platform_summary,
    venv_python,
)

SECURITY_TOOLS = [
    ("nmap", "winget install Insecure.Nmap | choco install nmap | brew install nmap"),
    ("nuclei", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ("httpx", "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ("subfinder", "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ("dnsx", "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    ("sqlmap", "pip install sqlmap | choco install sqlmap | brew install sqlmap"),
    ("ffuf", "go install github.com/ffuf/ffuf/v2@latest"),
]


def _run(cmd, check=False):
    print("  [cmd]", " ".join(cmd), flush=True)
    return subprocess.run(cmd, check=check)


def ensure_venv(skip_pip: bool = False) -> str:
    venv_dir = os.path.join(REPO_ROOT, ".venv")
    py = os.path.join(venv_dir, "Scripts", "python.exe") if is_windows() else os.path.join(venv_dir, "bin", "python")
    if os.path.exists(py):
        print(f"  [ok] venv exists: {py}")
        return py
    if not ((3, 9) <= sys.version_info[:2] <= (3, 12)):
        print(f"  [!!] Python {sys.version_info.major}.{sys.version_info.minor} detected; 3.10–3.12 recommended for PyTorch/Chroma.")
    print(f"  [..] Creating venv in {venv_dir} ({sys.executable})...")
    _run([sys.executable, "-m", "venv", venv_dir], check=True)
    if not skip_pip:
        _run([py, "-m", "pip", "install", "--quiet", "--upgrade", "pip"])
    return py


def install_deps(py: str, skip_pip: bool, skip_training: bool, fts_only: bool = False):
    if skip_pip:
        print("  [..] SKIP_PIP=1 — skipping pip installations.")
        return

    # macOS run-only: lightweight runtime requirements (no MLX/PEFT training bloat)
    if is_mac() and os.environ.get("MAC_FULL_DEV", "0") != "1":
        rag_mode = "fts" if fts_only else os.environ.get("MAC_RAG_MODE", "hybrid").lower()
        req_name = "requirements-runtime-lite.txt" if rag_mode == "fts" else "requirements-runtime.txt"
        req = os.path.join(REPO_ROOT, req_name)
        print(f"  [..] macOS run-only mode — installing {req_name} (skipping local training stack)...")
        if os.path.exists(req):
            _run([py, "-m", "pip", "install", "-r", req])
        return

    # 1. PyTorch (Windows / Linux build boxes; torch only — torchvision/torchaudio unused)
    has_torch = subprocess.run([py, "-c", "import torch"], capture_output=True).returncode == 0
    if has_torch:
        ver = subprocess.run(
            [py, "-c", "import torch; print(torch.__version__, 'cuda=' + str(torch.cuda.is_available()))"],
            capture_output=True, text=True,
        ).stdout.strip()
        print(f"  [ok] PyTorch present: {ver}")
    else:
        nv = detect_nvidia_gpu()
        if nv.get("available"):
            print(f"  [..] NVIDIA GPU detected ({nv.get('name')}) — installing CUDA PyTorch...")
            r = _run([py, "-m", "pip", "install", "torch",
                      "--index-url", "https://download.pytorch.org/whl/cu124"])
            if r.returncode != 0:
                _run([py, "-m", "pip", "install", "torch",
                      "--index-url", "https://download.pytorch.org/whl/cu121"])
        else:
            print("  [..] Installing CPU PyTorch...")
            _run([py, "-m", "pip", "install", "torch"])

    # 2. Core workstation requirements
    req = os.path.join(REPO_ROOT, "requirements.txt")
    if os.path.exists(req):
        print("  [..] Installing core requirements.txt...")
        _run([py, "-m", "pip", "install", "-r", req])

    # 3. Platform training stack (Windows / Linux CUDA)
    if skip_training:
        print("  [..] SKIP_TRAINING_DEPS=1 — skipping platform training stack.")
        return
    if is_windows() or is_linux():
        nv = detect_nvidia_gpu()
        print(f"  [..] {os_name().capitalize()} detected — installing PEFT + TRL...")
        _run([py, "-m", "pip", "install", "peft>=0.14.0", "trl>=0.8.0"])
        if nv.get("available"):
            r = _run([py, "-m", "pip", "install", "bitsandbytes>=0.43.0"])
            if r.returncode != 0:
                print("  [!!] bitsandbytes optional install failed (bf16/fp16 training still works).")


def ensure_llamacpp():
    """Vendor llama.cpp on build boxes (Windows/Linux) for GGUF export."""
    if is_mac() and os.environ.get("MAC_FULL_DEV", "0") != "1":
        return
    if os.environ.get("AGENT_SKIP_LLAMACPP", "0") == "1":
        print("  [..] AGENT_SKIP_LLAMACPP=1 — skipping tools/llama.cpp vendor.")
        return
    lcpp_dir = os.path.join(REPO_ROOT, "tools", "llama.cpp")
    conv = os.path.join(lcpp_dir, "convert_hf_to_gguf.py")
    if os.path.isfile(conv):
        print(f"  [ok] llama.cpp converter present: {conv}")
        return
    if not shutil.which("git"):
        print("  [!!] git not found — cannot vendor tools/llama.cpp (needed for GGUF export).")
        return
    print("  [..] Vendoring llama.cpp into tools/llama.cpp (for GGUF export)...")
    os.makedirs(os.path.dirname(lcpp_dir), exist_ok=True)
    r = _run(["git", "clone", "--depth", "1", "https://github.com/ggml-org/llama.cpp", lcpp_dir])
    if r.returncode != 0:
        print("  [!!] llama.cpp clone failed (GGUF export unavailable until cloned).")


def check_mac_runtime_artifacts():
    """On macOS run-only, verify llama-server/Ollama + pre-built GGUF + RAG snapshot."""
    print("\n=== macOS Run-Only Runtime Check ===")
    ls = shutil.which("llama-server")
    ol = shutil.which("ollama")
    print(f"  llama-server : {'[OK] ' + ls if ls else '[MISSING] -> brew install llama.cpp'}")
    print(f"  ollama       : {'[OK] ' + ol if ol else '[optional] -> brew install ollama'}")
    gguf_env = os.environ.get("AGENT_GGUF_PATH", "")
    gguf_found = gguf_env if (gguf_env and os.path.isfile(gguf_env)) else None
    if not gguf_found:
        ckpt_dir = os.path.join(REPO_ROOT, "training", "checkpoints")
        if os.path.isdir(ckpt_dir):
            for root, _dirs, files in os.walk(ckpt_dir):
                for f in sorted(files):
                    if f.endswith(".gguf"):
                        gguf_found = os.path.join(root, f)
                        break
                if gguf_found:
                    break
    print(f"  GGUF model   : {'[OK] ' + gguf_found if gguf_found else '[MISSING] -> copy model-*.gguf from CUDA box'}")
    rag_dir = os.path.join(REPO_ROOT, "data", "processed", "rag")
    has_fts = os.path.isfile(os.path.join(rag_dir, "fts.sqlite"))
    has_chroma = os.path.isdir(os.path.join(rag_dir, "chroma"))
    rag_status = (
        "[OK] hybrid (fts.sqlite + chroma/)" if (has_fts and has_chroma)
        else ("[OK] FTS5-only (fts.sqlite)" if has_fts else "[MISSING] -> copy data/processed/rag/ snapshot from build box")
    )
    print(f"  RAG snapshot : {rag_status}")


def check_docker(py: str):
    if not shutil.which("docker"):
        hint = "Install Docker Desktop for Windows" if is_windows() else "Install Docker"
        print(f"  [!!] Docker not found ({hint}). Containerized tools will remain unavailable until installed.")
        return
    if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        print("  [!!] Docker daemon not running — skipping image pre-pull.")
        return
    print("  [ok] Docker daemon running.")
    if os.environ.get("AGENT_SKIP_IMAGE_PULL", "0") == "1":
        print("  [..] AGENT_SKIP_IMAGE_PULL=1 — skipping image pre-pull.")
        return
    inc = "False" if os.environ.get("AGENT_SKIP_TOOLCHAIN_PULL", "0") == "1" else "True"
    code = f"import sys; sys.path.insert(0, r'{os.path.join(REPO_ROOT, 'agent')}'); import runner; print('\\n'.join(runner.prepull_images(include_toolchain={inc})))"
    res = subprocess.run([py, "-I", "-c", code], capture_output=True, text=True)
    for img in [x.strip() for x in res.stdout.splitlines() if x.strip()]:
        if subprocess.run(["docker", "image", "inspect", img], capture_output=True).returncode == 0:
            print(f"  [ok] image present: {img}")
        else:
            print(f"  [..] docker pull {img}...")
            r = subprocess.run(["docker", "pull", img])
            if r.returncode != 0 and is_mac() and is_arm():
                subprocess.run(["docker", "pull", "--platform", "linux/amd64", img])


def check_tools():
    print("\n=== Security Tools ===")
    missing = 0
    for tool, hint in SECURITY_TOOLS:
        path = shutil.which(tool)
        if path:
            print(f"  {tool:<12} [OK] {path}")
        else:
            print(f"  {tool:<12} [MISSING] -> {hint}")
            missing += 1
    if missing and is_windows():
        print(f"  [!!] {missing} native tool(s) missing. On Windows you can install via scoop/choco/go or run via Docker Desktop.")


def main():
    ap = argparse.ArgumentParser(description="Cross-platform Phase 0 environment setup")
    ap.add_argument("--check-only", action="store_true", help="Print detected platform & exit")
    ap.add_argument("--skip-pip", action="store_true", help="Skip pip installs")
    ap.add_argument("--skip-training", action="store_true", help="Skip training stack install")
    ap.add_argument("--fts-only", action="store_true", help="macOS: install zero-torch FTS5-only runtime")
    args = ap.parse_args()

    print("\n=== Phase 0 — Environment Setup (Cross-Platform Auto-Detect) ===")
    summary = platform_summary()
    print(f"  OS/Arch           : {summary['os']} / {summary['arch']}")
    print(f"  Python            : {summary['python']}")
    nv = summary["nvidia_gpu"]
    if nv.get("available"):
        print(f"  NVIDIA GPU        : {nv.get('name')} ({nv.get('memory')})")
    print(f"  Inference backend : {summary['inference_backend']}")
    print(f"  Training backend  : {summary['training_backend']}")

    if args.check_only:
        if is_mac():
            check_mac_runtime_artifacts()
        return

    skip_pip = args.skip_pip or os.environ.get("SKIP_PIP") == "1"
    py = ensure_venv(skip_pip=skip_pip)
    install_deps(
        py,
        skip_pip=skip_pip,
        skip_training=args.skip_training or os.environ.get("SKIP_TRAINING_DEPS") == "1",
        fts_only=args.fts_only,
    )
    ensure_llamacpp()
    check_docker(py)
    check_tools()
    if is_mac():
        check_mac_runtime_artifacts()

    if not os.path.exists(os.path.join(REPO_ROOT, ".env.local")):
        print("\n  [!!] No .env.local found (optional; copy .env.example for API keys / OPENAI_BASE_URL).")
        if is_windows():
            print("       Copy-Item .env.example .env.local")
        else:
            print("       cp .env.example .env.local")

    print("\n=== Phase 0 complete ===")
    if is_windows():
        print("  Activate venv : .\\.venv\\Scripts\\Activate.ps1")
        print("  Run phases    : python scripts\\run_phase.py list")
    elif is_mac():
        print("  Activate venv : source .venv/bin/activate")
        print("  Serve GGUF    : make serve-gguf")
        print("  Start chat    : make chat")
    else:
        print("  Activate venv : source .venv/bin/activate")
        print("  Run phases    : make list")


if __name__ == "__main__":
    main()
