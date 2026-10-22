#!/bin/bash

# Detect if script is being sourced (source setup.sh) or executed (bash setup.sh)
(return 0 2>/dev/null) && SOURCED=1 || SOURCED=0

# set -e safe to use when sourced (won't kill terminal; exits script only)
set -e
VENV_DIR=".venv"

## Pull model
echo "Pulling model via Ollama..."
ollama pull hf.co/NousResearch/Hermes-3-Llama-3.1-8B-GGUF

echo "Checking for Python..."

# PyTorch supports Python 3.9–3.12. 3.13+ has no wheels yet.
# Prefer python3.12 > python3.11 > python3.10 > python3.9
PYTHON_BIN=""
for candidate in python3.12 python3.11 python3.10 python3.9; do
    if command -v "$candidate" &> /dev/null; then
        PYTHON_BIN="$candidate"
        break
    fi
done

if [ -z "$PYTHON_BIN" ]; then
    echo "No compatible Python found (3.9–3.12). Installing Python 3.12 via Homebrew..."
    if ! command -v brew &> /dev/null; then
        echo "Error: Homebrew not installed. Install from https://brew.sh then re-run." >&2
        exit 1
    fi
    brew install python@3.12
    # Re-check after install
    if command -v python3.12 &> /dev/null; then
        PYTHON_BIN="python3.12"
    else
        # Homebrew may put it in a versioned path
        PYTHON_BIN="$(brew --prefix python@3.12)/bin/python3.12"
    fi
fi

PY_VER=$("$PYTHON_BIN" --version)
echo "Using $PY_VER ($PYTHON_BIN)"

# Create the virtual environment if it doesn't exist
if [ ! -d "$VENV_DIR" ]; then
    echo "Creating virtual environment in $VENV_DIR..."
    "$PYTHON_BIN" -m venv "$VENV_DIR"
fi
# Ensure venv binaries are executable (can be missing on some macOS setups)
chmod +x "$VENV_DIR/bin/"*

# Upgrade pip first
"$VENV_DIR/bin/python" -m pip install --upgrade pip

OS=$(uname -s)
ARCH=$(uname -m)

# Install torch FIRST — must precede peft/trl/transformers
echo "Installing PyTorch..."
if [ "$OS" = "Darwin" ]; then
    # macOS — check Python version compatibility
    PY_VERSION=$("$VENV_DIR/bin/python" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
    echo "Python $PY_VERSION on $OS/$ARCH"
    if [ "$ARCH" = "arm64" ]; then
        echo "Apple Silicon detected — PyTorch MPS backend will be used."
        echo "Also installing mlx-lm for native Apple Silicon fine-tuning."
    fi
    # Try stable first, fall back to nightly if fails
    "$VENV_DIR/bin/python" -m pip install torch torchvision torchaudio || \
    "$VENV_DIR/bin/python" -m pip install --pre torch torchvision torchaudio \
        --index-url https://download.pytorch.org/whl/nightly/cpu
elif [ "$OS" = "Linux" ]; then
    # Linux with CUDA
    "$VENV_DIR/bin/python" -m pip install torch torchvision torchaudio \
        --index-url https://download.pytorch.org/whl/cu121
fi

# Install core requirements
if [ -f "requirements.txt" ]; then
    echo "Installing core requirements..."
    "$VENV_DIR/bin/python" -m pip install -r requirements.txt
else
    echo "No requirements.txt found, skipping."
fi

# Platform-specific training stack
if [ "$OS" = "Darwin" ] && [ "$ARCH" = "arm64" ]; then
    echo "Installing MLX for Apple Silicon training..."
    "$VENV_DIR/bin/python" -m pip install mlx mlx-lm
    echo "MLX fine-tuning available: python -m mlx_lm.lora --help"
elif [ "$OS" = "Linux" ]; then
    echo "Linux detected — installing CUDA training stack..."
    if [ -f "requirements-training.txt" ]; then
        "$VENV_DIR/bin/python" -m pip install -r requirements-training.txt
    fi
else
    echo "macOS Intel — CPU only, no training stack. Use cloud GPU for fine-tuning."
fi

# Docker check
if ! command -v docker &> /dev/null; then
    echo "Warning: Docker is not installed (needed for sandboxed code execution)."
else
    if ! docker info &> /dev/null 2>&1; then
        echo "Warning: Docker daemon not running or missing permissions."
    else
        echo "Docker OK."
    fi
fi

# ---------------------------------------------------------------------------
# Security tools check
# Add new tools here: "binary_name|install_hint"
# ---------------------------------------------------------------------------
# Format: "binary_name|version_flag|install_hint"
# version_flag: flag to get version string (use - or -- per tool convention)
SECURITY_TOOLS=(
    "nmap|--version|brew install nmap"
    "nuclei|-version|go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest  OR  brew install nuclei"
    "httpx|-version|go install github.com/projectdiscovery/httpx/cmd/httpx@latest  OR  brew install httpx"
    "subfinder|-version|go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest  OR  brew install subfinder"
    "dnsx|-version|go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest  OR  brew install dnsx"
    "masscan|--version|brew install masscan"
    "nikto|--version|brew install nikto"
)

echo ""
echo "=== Security Tools Check ==="
MISSING_TOOLS=()

for entry in "${SECURITY_TOOLS[@]}"; do
    IFS='|' read -r tool ver_flag hint <<< "$entry"
    if command -v "$tool" &> /dev/null; then
        # Merge stderr+stdout (Go tools write version to stderr), filter noise, grab version line
        VERSION=$("$tool" "$ver_flag" 2>&1 | grep -v '^WARNING' | grep -iE 'version|v[0-9]+\.[0-9]+' | head -1 || echo "installed")
        printf "  %-12s [OK] %s\n" "$tool" "$VERSION"
    else
        printf "  %-12s [MISSING]\n" "$tool"
        MISSING_TOOLS+=("$tool  →  $hint")
    fi
done

if [ ${#MISSING_TOOLS[@]} -gt 0 ]; then
    echo ""
    echo "Install missing tools:"
    for item in "${MISSING_TOOLS[@]}"; do
        echo "  $item"
    done
else
    echo ""
    echo "All security tools present."
fi
echo "==========================="

# Create .envrc for direnv auto-activation (optional but recommended)
if [ ! -f ".envrc" ]; then
    echo "source .venv/bin/activate" > .envrc
    echo "Created .envrc for direnv auto-activation."
    echo "Run 'direnv allow' to enable (install direnv: brew install direnv)"
fi

echo ""
echo "Setup complete."

# Auto-activate if sourced; print instructions if executed as subprocess
if [ "$SOURCED" = "1" ]; then
    # shellcheck disable=SC1091
    source "$VENV_DIR/bin/activate"
    echo "Venv activated. Python: $(which python)"
else
    echo ""
    echo "To activate venv, run one of:"
    echo "  source $VENV_DIR/bin/activate     ← manual, this session only"
    echo "  source setup.sh                   ← re-run + auto-activate"
    echo "  direnv allow                       ← auto on every cd (after brew install direnv)"
fi
echo "Start Ollama:  ollama serve"
