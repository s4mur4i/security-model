#!/usr/bin/env python3
"""Cross-platform environment auto-detection (macOS run-only, Windows/Linux CUDA).

Single source of truth for:
  * OS & architecture detection
  * GPU / accelerator detection (MPS, CUDA via torch or nvidia-smi, CPU)
  * Inference backend selection (macOS run-only: llama-server `openai_compat` or
    `ollama`; Windows/Linux: `transformers`/CUDA or `ollama`/`openai_compat`)
  * Training backend selection (Windows/Linux CUDA `cuda_peft`; macOS is run-only
    unless `ALLOW_MAC_TRAINING=1`)
  * Cross-platform venv Python path (.venv/Scripts/python.exe vs .venv/bin/python)
  * Cross-platform tool discovery (excluding .venv shims such as pip's httpx)
"""
import importlib.util
import os
import platform
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_env_local(repo_root: str = REPO_ROOT) -> dict[str, bool]:
    """Load key=value secrets from `.env.local` into `os.environ` without
    overwriting values already set in the process environment. Mirrors
    `scripts/lib.sh` so standalone Python scripts (training, eval, chat, TUI)
    automatically pick up `HF_TOKEN`, `NVD_API_KEY`, `GITHUB_TOKEN`, etc."""
    loaded: dict[str, bool] = {}
    env_file = os.path.join(repo_root, ".env.local")
    if not os.path.exists(env_file):
        return loaded
    try:
        with open(env_file, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and v:
                    if not os.environ.get(k):
                        os.environ[k] = v
                        loaded[k] = True
                    else:
                        loaded[k] = False
        # Keep legacy huggingface_hub alias in sync when HF_TOKEN is present.
        if os.environ.get("HF_TOKEN") and not os.environ.get("HUGGING_FACE_HUB_TOKEN"):
            os.environ["HUGGING_FACE_HUB_TOKEN"] = os.environ["HF_TOKEN"]
    except OSError:
        pass
    return loaded


load_env_local()


def ensure_safe_tempdir(repo_root: str = REPO_ROOT) -> str | None:
    """On Windows, redirect TEMP/TMP to `<repo>/.state/tmp` unless explicitly
    disabled (`AGENT_KEEP_SYSTEM_TEMP=1`). Prevents Chroma's Rust SQLite engine
    from hitting `code 14: unable to open database file` when the system user
    TEMP directory is congested or has broken ACLs."""
    if os.environ.get("AGENT_KEEP_SYSTEM_TEMP") == "1":
        return None
    if os.name != "nt" and not sys.platform.startswith("win"):
        return None
    safe_tmp = os.path.join(repo_root, ".state", "tmp")
    try:
        os.makedirs(safe_tmp, exist_ok=True)
        for var in ("TEMP", "TMP", "TMPDIR"):
            cur = os.environ.get(var, "")
            # Redirect default Windows AppData\Local\Temp or empty/repo-root TEMP
            if not cur or "appdata\\local\\temp" in cur.lower() or os.path.normcase(cur) == os.path.normcase(repo_root):
                os.environ[var] = safe_tmp
        import tempfile
        tempfile.tempdir = os.environ.get("TEMP", safe_tmp)
        return os.environ.get("TEMP", safe_tmp)
    except OSError:
        return None


ensure_safe_tempdir()


def os_name() -> str:
    """Return normalized OS name: 'darwin', 'windows', or 'linux'."""
    if sys.platform == "darwin":
        return "darwin"
    if os.name == "nt" or sys.platform.startswith(("win", "msys", "cygwin")):
        return "windows"
    return "linux"


def is_mac() -> bool:
    return os_name() == "darwin"


def is_windows() -> bool:
    return os_name() == "windows"


def is_linux() -> bool:
    return os_name() == "linux"


def is_arm() -> bool:
    return platform.machine().lower() in ("arm64", "aarch64")


def venv_python(repo_root: str = REPO_ROOT) -> str:
    """Return the project venv Python executable for the current OS."""
    venv = os.path.join(repo_root, ".venv")
    if is_windows():
        cand = os.path.join(venv, "Scripts", "python.exe")
        if os.path.exists(cand):
            return cand
    cand_unix = os.path.join(venv, "bin", "python")
    if os.path.exists(cand_unix):
        return cand_unix
    return sys.executable


def has_module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except Exception:
        return False


def detect_nvidia_gpu() -> dict:
    """Query nvidia-smi if present (works even before torch is installed)."""
    smi = shutil.which("nvidia-smi")
    if not smi:
        return {"available": False}
    try:
        p = subprocess.run(
            [smi, "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader"],
            capture_output=True, text=True, timeout=5,
        )
        if p.returncode == 0 and p.stdout.strip():
            first = p.stdout.strip().splitlines()[0]
            parts = [x.strip() for x in first.split(",")]
            return {
                "available": True,
                "name": parts[0] if len(parts) > 0 else "NVIDIA GPU",
                "memory": parts[1] if len(parts) > 1 else "",
                "driver": parts[2] if len(parts) > 2 else "",
            }
    except Exception:
        pass
    return {"available": False}


def detect_torch_device() -> str:
    """Return best PyTorch device: 'mps', 'cuda', or 'cpu'."""
    try:
        import torch
        if hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
            return "mps"
        if torch.cuda.is_available():
            return "cuda"
    except Exception:
        pass
    return "cpu"


def detect_inference_backend() -> str:
    """Auto-select LLM inference backend unless overridden via AGENT_BACKEND.

    Priority:
      1. Explicit AGENT_BACKEND env var (openai_compat | ollama | transformers | mlx)
      2. macOS (run-only):
           - OPENAI_BASE_URL set or `llama-server` on PATH -> 'openai_compat'
           - `ollama` on PATH or OLLAMA_HOST set           -> 'ollama'
           - legacy `mlx_lm` explicitly installed on arm64 -> 'mlx'
           - fallback                                      -> 'openai_compat'
      3. Windows / Linux:
           - CUDA / PyTorch transformers available         -> 'transformers'
           - Ollama CLI/server available                   -> 'ollama'
           - OPENAI_BASE_URL set or `llama-server` present -> 'openai_compat'
           - fallback                                      -> 'transformers'
    """
    forced = os.environ.get("AGENT_BACKEND", "").strip().lower()
    if forced in ("mlx", "transformers", "ollama", "openai_compat"):
        return forced
    if is_mac():
        if os.environ.get("OPENAI_BASE_URL") or shutil.which("llama-server"):
            return "openai_compat"
        if shutil.which("ollama") or os.environ.get("OLLAMA_HOST"):
            return "ollama"
        if is_arm() and has_module("mlx_lm"):
            return "mlx"
        return "openai_compat"
    if has_module("transformers") and has_module("torch"):
        return "transformers"
    if shutil.which("ollama") or os.environ.get("OLLAMA_HOST"):
        return "ollama"
    if os.environ.get("OPENAI_BASE_URL") or shutil.which("llama-server"):
        return "openai_compat"
    return "transformers"


def detect_training_backend() -> str:
    """Auto-select LoRA training backend: 'cuda_peft', 'cpu_peft', 'unsupported', or 'mlx'.

    macOS is configured as a run-only platform (train & export GGUF on Windows/Linux
    CUDA, serve GGUF on macOS via `llama-server`). Set `ALLOW_MAC_TRAINING=1` to
    explicitly opt back into legacy MLX training.
    """
    forced = os.environ.get("AGENT_TRAIN_BACKEND", "").strip().lower()
    if forced in ("mlx", "cuda_peft", "cpu_peft", "unsupported"):
        return forced
    if is_mac():
        if os.environ.get("ALLOW_MAC_TRAINING") == "1" and is_arm():
            return "mlx"
        return "unsupported"
    if detect_torch_device() == "cuda" or detect_nvidia_gpu().get("available"):
        return "cuda_peft"
    return "cpu_peft"


def which_outside_venv(binary: str) -> str | None:
    """Locate a binary on PATH while skipping shims inside any .venv directory."""
    path_env = os.environ.get("PATH", "")
    venv_markers = (f"{os.sep}.venv{os.sep}", "/.venv/", "\\.venv\\")
    filtered = []
    for entry in path_env.split(os.pathsep):
        norm = entry.replace("/", os.sep).lower()
        if any(m.lower() in norm or norm.endswith(f"{os.sep}.venv{os.sep}bin")
               or norm.endswith(f"{os.sep}.venv{os.sep}scripts") for m in venv_markers):
            continue
        filtered.append(entry)
    return shutil.which(binary, path=os.pathsep.join(filtered))


def platform_summary() -> dict:
    """Return a structured environment report for diagnostics, setup, and /health."""
    nv = detect_nvidia_gpu()
    return {
        "os": os_name(),
        "platform": platform.platform(),
        "arch": platform.machine(),
        "python": platform.python_version(),
        "venv_python": venv_python(),
        "torch_device": detect_torch_device(),
        "nvidia_gpu": nv,
        "has_mlx": has_module("mlx_lm"),
        "has_transformers": has_module("transformers"),
        "has_peft": has_module("peft"),
        "has_docker": shutil.which("docker") is not None,
        "has_ollama": shutil.which("ollama") is not None,
        "has_llama_server": shutil.which("llama-server") is not None,
        "openai_base_url": os.environ.get("OPENAI_BASE_URL", ""),
        "inference_backend": detect_inference_backend(),
        "training_backend": detect_training_backend(),
    }


def _main():
    import json
    print(json.dumps(platform_summary(), indent=2))


if __name__ == "__main__":
    _main()
