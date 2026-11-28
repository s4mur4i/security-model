#!/bin/bash
# Shared helpers for phase scripts. Source this: `. scripts/lib.sh`
# Safe to source multiple times.

set -euo pipefail

# --- platform --------------------------------------------------------------
OS="$(uname -s)"
ARCH="$(uname -m)"
is_mac()     { [ "$OS" = "Darwin" ]; }
is_linux()   { [ "$OS" = "Linux" ]; }
is_windows() {
    case "$OS" in
        MINGW*|MSYS*|CYGWIN*) return 0 ;;
        *) return 1 ;;
    esac
}
is_arm()     { [ "$ARCH" = "arm64" ] || [ "$ARCH" = "aarch64" ]; }

# --- paths -----------------------------------------------------------------
# Repo root = parent of this scripts/ dir, regardless of caller cwd.
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$LIB_DIR/.." && pwd)"
VENV_DIR="$REPO_ROOT/.venv"
STATE_DIR="$REPO_ROOT/.state"
if is_windows; then
    PY="$VENV_DIR/Scripts/python.exe"
else
    PY="$VENV_DIR/bin/python"
fi

# --- secrets ---------------------------------------------------------------
# Load .env.local (KEY=VALUE) so phases get tokens even when the calling shell
# has no direnv hook (plain terminal, IDE, CI). Values already set in the
# environment win; empty values in the file never clobber them.
load_env_local() {
    local f="$REPO_ROOT/.env.local" line key val
    [ -f "$f" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
        key="${BASH_REMATCH[2]}"; val="${BASH_REMATCH[3]}"
        val="${val%\"}"; val="${val#\"}"; val="${val%\'}"; val="${val#\'}"
        [ -n "$val" ] || continue
        [ -n "${!key:-}" ] && continue
        export "$key=$val"
    done < "$f"
    if [ -n "${HF_TOKEN:-}" ] && [ -z "${HUGGING_FACE_HUB_TOKEN:-}" ]; then
        export HUGGING_FACE_HUB_TOKEN="$HF_TOKEN"
    fi
}
load_env_local

# --- logging ---------------------------------------------------------------
log()  { printf '  \033[32m[ok]\033[0m %s\n' "$*"; }
info() { printf '  \033[36m[..]\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m[!!]\033[0m %s\n' "$*" >&2; }
err()  { printf '  \033[31m[xx]\033[0m %s\n' "$*" >&2; }
phase_banner() { printf '\n=== %s ===\n' "$*"; }

# --- python / venv ---------------------------------------------------------
# Echo first compatible python (3.9–3.12; PyTorch has no 3.13+ wheels yet).
detect_python() {
    local c
    for c in python3.12 python3.11 python3.10 python3.9 python3 python; do
        if command -v "$c" &>/dev/null; then
            if "$c" -c 'import sys; raise SystemExit(0 if (3,9) <= sys.version_info[:2] <= (3,12) else 1)' 2>/dev/null; then
                echo "$c"; return 0
            fi
        fi
    done
    return 1
}

ensure_venv() {
    if [ -x "$PY" ]; then return 0; fi
    local pybin
    pybin="$(detect_python || true)"
    if [ -z "$pybin" ]; then
        if is_windows; then
            err "No compatible Python (3.9–3.12) found. Install Python 3.12 (winget install Python.Python.3.12) and re-run."
        else
            err "No compatible Python (3.9–3.12) found. Install python@3.12 (brew install python@3.12) and re-run."
        fi
        return 1
    fi
    info "Creating venv in $VENV_DIR ($("$pybin" --version))"
    "$pybin" -m venv "$VENV_DIR"
    if ! is_windows; then
        chmod +x "$VENV_DIR/bin/"* 2>/dev/null || true
    fi
    "$PY" -m pip install --quiet --upgrade pip
}

# require that the venv exists before a phase that needs python
require_venv() {
    if [ ! -x "$PY" ]; then
        err "venv missing. Run 'make phase0' first."
        return 1
    fi
}

pip_install() { "$PY" -m pip install "$@"; }

# --- tool checks -----------------------------------------------------------
# check_tool <binary> <version_flag> <install_hint>; returns 1 if missing.
check_tool() {
    local tool="$1" ver_flag="$2" hint="$3" version
    if command -v "$tool" &>/dev/null; then
        version="$("$tool" "$ver_flag" 2>&1 | grep -v '^WARNING' | grep -iE 'version|v[0-9]+\.[0-9]+' | head -1 || echo installed)"
        printf '  %-12s \033[32m[OK]\033[0m %s\n' "$tool" "$version"
        return 0
    fi
    printf '  %-12s \033[31m[MISSING]\033[0m  → %s\n' "$tool" "$hint"
    return 1
}

# --- state markers (Make also writes these as file targets) ----------------
mark_done() { mkdir -p "$STATE_DIR"; touch "$STATE_DIR/$1.done"; }
is_done()   { [ -f "$STATE_DIR/$1.done" ]; }

# --- fetch helpers (idempotent) --------------------------------------------
require_cmd() { command -v "$1" &>/dev/null || { err "missing command: $1 ($2)"; return 1; }; }

# git_sync <url> <dest> [depth] — clone if absent, else update cleanly.
# Shallow mirrors (--depth 1) use fetch+reset so upstream force-pushes or
# shallow history divergence (e.g. ExploitDB / trickest) never fail fast-forward.
# On Windows, enables core.longpaths=true so repos like HackTricks (>260-char
# image filenames) check out cleanly. Set SKIP_GIT_PULL=1 to skip pulling.
git_sync() {
    local url="$1" dest="$2" depth="${3:-}"
    local gflags=()
    is_windows && gflags=(-c core.longpaths=true)
    if [ -d "$dest/.git" ]; then
        if [ "${SKIP_GIT_PULL:-0}" = "1" ]; then
            log "exists   $(basename "$dest") (SKIP_GIT_PULL=1)"
            return 0
        fi
        info "git sync  $(basename "$dest")"
        if [ -n "$depth" ]; then
            git "${gflags[@]}" -C "$dest" fetch --depth "$depth" --quiet origin \
                && git "${gflags[@]}" -C "$dest" reset --hard --quiet FETCH_HEAD \
                || { warn "sync failed: $dest"; return 1; }
        else
            git "${gflags[@]}" -C "$dest" pull --ff-only --quiet \
                || { warn "pull failed: $dest"; return 1; }
        fi
    else
        info "git clone $(basename "$dest")"
        mkdir -p "$(dirname "$dest")"
        if [ -n "$depth" ]; then git "${gflags[@]}" clone --depth "$depth" --quiet "$url" "$dest"
        else git "${gflags[@]}" clone --quiet "$url" "$dest"; fi
    fi
}

# download <url> <dest> — skip if already present and non-empty.
# Writes to <dest>.part and renames only on success, so a failed/interrupted
# transfer never leaves a truncated file that later runs would treat as done.
download() {
    local url="$1" dest="$2" part="$2.part"
    if [ -s "$dest" ]; then log "exists   $(basename "$dest")"; return 0; fi
    mkdir -p "$(dirname "$dest")"
    info "download  $(basename "$dest")"
    rm -f "$part"
    if curl -fSL --retry 3 --retry-delay 2 -o "$part" "$url" && [ -s "$part" ]; then
        mv "$part" "$dest"
    else
        rm -f "$part"
        return 1
    fi
}
