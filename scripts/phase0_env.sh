#!/bin/bash
# Phase 0 — Environment Setup
# Idempotent: safe to re-run. Does NOT activate the venv (a child process
# can't change the parent shell). Use `source setup.sh` for auto-activation.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

phase_banner "Phase 0 — Environment Setup"

# --- Ollama model ----------------------------------------------------------
OLLAMA_MODEL="hf.co/NousResearch/Hermes-3-Llama-3.1-8B-GGUF"
if command -v ollama &>/dev/null; then
    if ollama list 2>/dev/null | grep -q "Hermes-3-Llama-3.1-8B-GGUF"; then
        log "Ollama model present ($OLLAMA_MODEL)"
    else
        info "Pulling model via Ollama ($OLLAMA_MODEL)..."
        ollama pull "$OLLAMA_MODEL"
    fi
else
    warn "Ollama not installed — skipping model pull (install: brew install ollama)"
fi

# --- Python venv -----------------------------------------------------------
ensure_venv

# --- PyTorch (platform-specific, must precede transformers/peft) ------------
if "$PY" -c "import torch" &>/dev/null; then
    log "PyTorch already installed ($("$PY" -c 'import torch; print(torch.__version__)'))"
else
    info "Installing PyTorch ($OS/$ARCH)..."
    if is_mac; then
        is_arm && info "Apple Silicon — MPS backend will be used."
        pip_install torch torchvision torchaudio || \
        pip_install --pre torch torchvision torchaudio \
            --index-url https://download.pytorch.org/whl/nightly/cpu
    elif is_linux; then
        pip_install torch torchvision torchaudio \
            --index-url https://download.pytorch.org/whl/cu121
    fi
fi

# --- Core requirements -----------------------------------------------------
if [ -f "$REPO_ROOT/requirements.txt" ]; then
    info "Installing core requirements..."
    pip_install -r "$REPO_ROOT/requirements.txt"
else
    warn "No requirements.txt — skipping."
fi

# --- Platform training stack ----------------------------------------------
if is_mac && is_arm; then
    info "Installing MLX for Apple Silicon training..."
    pip_install mlx mlx-lm
    log "MLX available: $PY -m mlx_lm.lora --help"
elif is_linux; then
    info "Linux — installing CUDA training stack..."
    [ -f "$REPO_ROOT/requirements-training.txt" ] && pip_install -r "$REPO_ROOT/requirements-training.txt"
else
    warn "macOS Intel — CPU only, no training stack. Use cloud GPU for fine-tuning."
fi

# --- Docker ----------------------------------------------------------------
# Pre-pull the agent's tool-runner images so Phase 5 never blocks on a multi-GB
# download mid-engagement. Image names come from agent/runner.py (single source
# of truth). Set AGENT_SKIP_IMAGE_PULL=1 to skip (CI / offline / slow link).
# Core runner images are always pulled; the broader toolchain (recon/web/AD/
# cloud/SAST tool containers) is pulled too unless AGENT_SKIP_TOOLCHAIN_PULL=1.
# The toolchain set is many GB total — skip it on a slow link and Phase 5 will
# pull each on first use.
pull_agent_images() {
    local imgs img inc="True"
    [ "${AGENT_SKIP_TOOLCHAIN_PULL:-0}" = "1" ] && inc="False"
    imgs=$("$PY" -I -c "import sys; sys.path.insert(0,'$REPO_ROOT/agent'); import runner; print('\n'.join(runner.prepull_images(include_toolchain=$inc)))" 2>/dev/null)
    [ -z "$imgs" ] && { warn "could not read runner image list — skipping pre-pull"; return; }
    [ "$inc" = "False" ] && info "AGENT_SKIP_TOOLCHAIN_PULL=1 — pulling core images only."
    while IFS= read -r img; do
        [ -z "$img" ] && continue
        if docker image inspect "$img" &>/dev/null; then
            log "image present: $img"
        else
            info "docker pull $img ..."
            # Some images are amd64-only (no arm64 in their manifest list);
            # retry pinned to linux/amd64 so they run under emulation on Apple Silicon.
            docker pull "$img" \
                || docker pull --platform linux/amd64 "$img" \
                || warn "pull failed for $img (continuing; Phase 5 will pull on first use)"
        fi
    done <<< "$imgs"
}
if ! command -v docker &>/dev/null; then
    warn "Docker not installed (needed for sandboxed tool execution)."
elif ! docker info &>/dev/null 2>&1; then
    warn "Docker daemon not running or missing permissions — skipping image pre-pull."
else
    log "Docker OK."
    if [ "${AGENT_SKIP_IMAGE_PULL:-0}" = "1" ]; then
        info "AGENT_SKIP_IMAGE_PULL=1 — skipping tool-image pre-pull."
    else
        pull_agent_images
    fi
fi

# --- Security tools --------------------------------------------------------
# Format: "binary|version_flag|install_hint"
SECURITY_TOOLS=(
    "nmap|--version|brew install nmap"
    "nuclei|-version|go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest  OR  brew install nuclei"
    "httpx|-version|go install github.com/projectdiscovery/httpx/cmd/httpx@latest  OR  brew install httpx"
    "subfinder|-version|go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest  OR  brew install subfinder"
    "dnsx|-version|go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest  OR  brew install dnsx"
    "masscan|--version|brew install masscan"
    "nikto|--version|brew install nikto"
)
# Extended Mac-installable tools whose docs Phase 1 collects (sqlmap/ffuf/…).
# Linux-only offensive tools are NOT here — they run via Dockerized MCP (Phase 5).
EXTENDED_TOOLS=(
    "sqlmap|--version|brew install sqlmap"
    "ffuf|-V|brew install ffuf"
    "gobuster|version|brew install gobuster"
    "amass|-version|brew install amass"
    "feroxbuster|--version|brew install feroxbuster"
    "rustscan|--version|brew install rustscan"
)
# Auto-install any missing brew tools (idempotent, non-fatal). Set
# INSTALL_TOOLS=0 to skip (e.g. CI without brew).
brew_install_missing() {
    command -v brew &>/dev/null || { warn "brew not found — skipping tool install"; return; }
    local entry tool
    for entry in "$@"; do
        IFS='|' read -r tool _ _ <<< "$entry"
        command -v "$tool" &>/dev/null && continue
        if brew list "$tool" &>/dev/null; then continue; fi
        info "brew install $tool"
        brew install "$tool" || warn "failed to install $tool (continuing)"
    done
}
phase_banner "Security Tools"
if [ "${INSTALL_TOOLS:-1}" = "1" ]; then
    brew_install_missing "${SECURITY_TOOLS[@]}" "${EXTENDED_TOOLS[@]}"
fi
missing=0
for entry in "${SECURITY_TOOLS[@]}" "${EXTENDED_TOOLS[@]}"; do
    IFS='|' read -r tool flag hint <<< "$entry"
    check_tool "$tool" "$flag" "$hint" || missing=$((missing + 1))
done
[ "$missing" -gt 0 ] && warn "$missing tool(s) still missing (see hints above; need brew or manual install)." || log "All security tools present."

# httpx collision guard — pip's httpx CLI shadows ProjectDiscovery httpx in venv.
if [ -x "$VENV_DIR/bin/httpx" ]; then
    warn "pip 'httpx' CLI at $VENV_DIR/bin/httpx shadows the ProjectDiscovery recon tool when venv is active."
    warn "Agent must call recon httpx by absolute path (e.g. \$(command -v -a httpx | grep -v .venv | head -1))."
fi

# --- secrets / direnv ------------------------------------------------------
# .envrc is committed (venv + dotenv loader). Secrets go in .env.local.
if [ ! -f "$REPO_ROOT/.env.local" ]; then
    warn "No .env.local — tokens (GITHUB_TOKEN, NVD_API_KEY) unset. Phase 1 full scope needs them."
    info "Set up:  cp .env.example .env.local && \$EDITOR .env.local && direnv allow"
fi
if command -v direnv &>/dev/null; then
    log "direnv present — 'direnv allow' loads .venv + .env.local on cd."
else
    warn "direnv not installed (brew install direnv) — load secrets manually or 'source setup.sh'."
fi

phase_banner "Phase 0 complete"
echo "Activate venv:  source .venv/bin/activate   (or: source setup.sh)"
echo "Start Ollama:   ollama serve"
