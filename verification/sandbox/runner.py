#!/usr/bin/env python3
"""Phase 7 — Hardened Docker sandbox runner for read-only verification scripts.

Runs an operator-supplied or template-based Python check inside an ephemeral,
locked-down container:
  * --rm, --read-only root filesystem, --tmpfs /tmp:rw,noexec,nosuid,size=32m
  * --cap-drop ALL, --security-opt no-new-privileges
  * --pids-limit 64, --memory 256m, --cpus 1
  * Explicit Docker network (default: none — caller must opt into a scoped lab net)
  * Script mounted read-only at /code/check.py; argv-only invocation (no shell)

Cross-platform (Windows Docker Desktop, macOS Docker Desktop, Linux Docker).
"""
import os
import shutil
import subprocess
import tempfile

SANDBOX_IMAGE = os.environ.get("VERIFICATION_SANDBOX_IMAGE", "python:3.12-slim")
MAX_CODE_BYTES = 32768
MAX_OUTPUT_CHARS = 8000


def build_docker_cmd(script_host_path: str, target_arg: str = "",
                     network: str = "none", image: str = SANDBOX_IMAGE) -> list[str]:
    """Construct the hardened docker run argv list (exported for unit tests)."""
    cmd = [
        "docker", "run",
        "--rm",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "64",
        "--memory", "256m",
        "--cpus", "1",
        "--network", network or "none",
        "-v", f"{os.path.abspath(script_host_path)}:/code/check.py:ro",
        image,
        "python", "-I", "/code/check.py",
    ]
    if target_arg:
        cmd.append(str(target_arg))
    return cmd


def run_sandboxed_python(code: str, target_arg: str = "",
                         network: str = "none", timeout: int = 30,
                         image: str = SANDBOX_IMAGE) -> dict:
    """Execute `code` in a hardened ephemeral Python container. Never raises."""
    if not code or not isinstance(code, str):
        return {"ok": False, "returncode": -1, "output": "[sandbox: empty code]"}
    if len(code.encode("utf-8", errors="ignore")) > MAX_CODE_BYTES:
        return {"ok": False, "returncode": -1, "output": "[sandbox: code exceeds size limit]"}
    if not shutil.which("docker"):
        return {"ok": False, "returncode": 127, "output": "[sandbox: docker not installed]"}

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", encoding="utf-8", delete=False
        ) as fh:
            fh.write(code)
            tmp_path = fh.name
        cmd = build_docker_cmd(tmp_path, target_arg=target_arg, network=network, image=image)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout + p.stderr).strip()
        if len(out) > MAX_OUTPUT_CHARS:
            out = out[:MAX_OUTPUT_CHARS] + " …[truncated]"
        return {"ok": p.returncode == 0, "returncode": p.returncode, "output": out}
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": 124, "output": f"[sandbox: timeout after {timeout}s]"}
    except Exception as e:
        return {"ok": False, "returncode": -1, "output": f"[sandbox error: {e}]"}
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
