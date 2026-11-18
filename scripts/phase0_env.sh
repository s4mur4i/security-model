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
if ! command -v docker &>/dev/null; then
    warn "Docker not installed (needed for sandboxed code execution)."
elif ! docker info &>/dev/null 2>&1; then
    warn "Docker daemon not running or missing permissions."
else
    log "Docker OK."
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
phase_banner "Security Tools Check"
missing=0
for entry in "${SECURITY_TOOLS[@]}"; do
    IFS='|' read -r tool flag hint <<< "$entry"
    check_tool "$tool" "$flag" "$hint" || missing=$((missing + 1))
done
[ "$missing" -gt 0 ] && warn "$missing security tool(s) missing (see hints above)." || log "All security tools present."

# httpx collision guard — pip's httpx CLI shadows ProjectDiscovery httpx in venv.
if [ -x "$VENV_DIR/bin/httpx" ]; then
    warn "pip 'httpx' CLI at $VENV_DIR/bin/httpx shadows the ProjectDiscovery recon tool when venv is active."
    warn "Agent must call recon httpx by absolute path (e.g. \$(command -v -a httpx | grep -v .venv | head -1))."
fi

# --- .envrc for direnv -----------------------------------------------------
if [ ! -f "$REPO_ROOT/.envrc" ]; then
    echo "source .venv/bin/activate" > "$REPO_ROOT/.envrc"
    info "Created .envrc (run 'direnv allow' to enable auto-activation)."
fi

phase_banner "Phase 0 complete"
echo "Activate venv:  source .venv/bin/activate   (or: source setup.sh)"
echo "Start Ollama:   ollama serve"
