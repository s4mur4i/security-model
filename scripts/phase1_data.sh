#!/bin/bash
# Phase 1 — Data Collection
# Idempotent fetchers. Scope is additive: smoke ⊂ core ⊂ full.
#   SCOPE=smoke  one small file + man page (validate plumbing, no big downloads)
#   SCOPE=core   git-clone sources, no API tokens (several GB)
#   SCOPE=full   core + NVD feed + GHSA + MITRE ATT&CK (needs tokens; default)
# Tokens: GITHUB_TOKEN (required for GHSA in full scope), NVD_API_KEY (optional, rate limit).
# Loaded from .env.local automatically (lib.sh).

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv

SCOPE="${SCOPE:-full}"
RAW="$REPO_ROOT/data/raw"
SCRIPT_DIR="$(dirname "${BASH_SOURCE[0]}")"
FAILED=()

# scope_at <min> — true if current SCOPE is >= the given level.
scope_at() {
    case "$1:$SCOPE" in
        smoke:*) return 0 ;;
        core:core|core:full) return 0 ;;
        full:full) return 0 ;;
        *) return 1 ;;
    esac
}

# run <label> <min_scope> <cmd...> — gated, failure-tolerant.
run() {
    local label="$1" min="$2"; shift 2
    scope_at "$min" || return 0
    printf '\n— %s\n' "$label"
    if ! "$@"; then warn "source failed: $label"; FAILED+=("$label"); fi
}

phase_banner "Phase 1 — Data Collection (SCOPE=$SCOPE)"
require_cmd git "brew install git" || exit 1
require_cmd curl "preinstalled" || exit 1

# --- smoke: tiny, no auth, proves download + dir plumbing ------------------
fetch_nist() {
    download "https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf" \
             "$RAW/books/nist-sp-800-115.pdf"
}
fetch_nmap_docs() {
    mkdir -p "$RAW/tools/nmap"
    if command -v man &>/dev/null && command -v nmap &>/dev/null; then
        man nmap 2>/dev/null | col -b > "$RAW/tools/nmap/nmap-man.txt" || true
        log "wrote nmap-man.txt"
    fi
    # Copy local NSE script docs if the scripts dir can be found.
    local nse
    for nse in /opt/homebrew/share/nmap/scripts /usr/local/share/nmap/scripts /usr/share/nmap/scripts; do
        if [ -d "$nse" ]; then
            cp -n "$nse"/*.nse "$RAW/tools/nmap/" 2>/dev/null || true
            log "copied NSE scripts from $nse"
            break
        fi
    done
}

run "NIST SP 800-115"        smoke fetch_nist
run "nmap man + NSE"         smoke fetch_nmap_docs

# --- core: git-clone sources (no tokens) -----------------------------------
# CISA KEV (actively-exploited flag) + EPSS (exploit probability): tiny, no token.
fetch_kev() {
    local dest="$RAW/cve/kev/known_exploited_vulnerabilities.json"
    download "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" "$dest" \
      || download "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json" "$dest" \
      || download "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json" "$dest"
}
fetch_epss() {
    # -L follows the dated-file redirect; store gzip as-is (enrich reads it).
    local dest="$RAW/cve/epss/epss_scores-current.csv.gz"
    if [ -s "$dest" ]; then log "exists   $(basename "$dest")"; return 0; fi
    mkdir -p "$(dirname "$dest")"
    info "download  epss_scores-current.csv.gz"
    curl -fSL --retry 3 --retry-delay 2 -o "$dest.part" \
         "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz" \
      && [ -s "$dest.part" ] && mv "$dest.part" "$dest" || { rm -f "$dest.part"; return 1; }
}
# Capture --help / man for installed tools into data/raw/tools/<tool>/<tool>-help.txt
fetch_tool_docs() {
    local spec tool flag
    for spec in "sqlmap|--help" "ffuf|-h" "gobuster|--help" "subfinder|-h" "httpx|-h" "amass|-h"; do
        IFS='|' read -r tool flag <<< "$spec"
        command -v "$tool" &>/dev/null || { warn "tool-docs: $tool not installed (INSTALL_TOOLS=1 make phase0)"; continue; }
        mkdir -p "$RAW/tools/$tool"
        "$tool" $flag >"$RAW/tools/$tool/$tool-help.txt" 2>&1 || true
        command -v man &>/dev/null && man "$tool" 2>/dev/null | col -b >"$RAW/tools/$tool/$tool-man.txt" || true
        log "captured docs for $tool"
    done
}

run "CISA KEV"               core fetch_kev
run "EPSS scores"            core fetch_epss
run "Tool --help/man docs"   core fetch_tool_docs
run "ExploitDB"              core git_sync "https://gitlab.com/exploit-database/exploitdb.git" "$RAW/exploits/exploitdb" 1
run "trickest/cve (PoCs)"    core git_sync "https://github.com/trickest/cve.git"               "$RAW/exploits/trickest-cve" 1
run "Vulhub (lab context)"   core git_sync "https://github.com/vulhub/vulhub.git"              "$RAW/exploits/vulhub" 1
run "nuclei-templates"       core git_sync "https://github.com/projectdiscovery/nuclei-templates.git" "$RAW/tools/nuclei-templates" 1
run "SecLists"               core git_sync "https://github.com/danielmiessler/SecLists.git"    "$RAW/tools/seclists" 1
run "Metasploit modules"     core git_sync "https://github.com/rapid7/metasploit-framework.git" "$RAW/tools/metasploit" 1
run "PayloadsAllTheThings"   core git_sync "https://github.com/swisskyrepo/PayloadsAllTheThings.git" "$RAW/books/PayloadsAllTheThings" 1
run "OWASP WSTG"             core git_sync "https://github.com/OWASP/wstg.git"                 "$RAW/books/wstg" 1
run "HackTricks"             core git_sync "https://github.com/HackTricks-wiki/hacktricks.git" "$RAW/books/hacktricks" 1

# --- full: APIs + big datasets (tokens for NVD/GHSA) -----------------------
fetch_nvd()  { "$PY" -I "$SCRIPT_DIR/fetch_nvd.py"  "$RAW/cve/nvd"; }
fetch_ghsa() { "$PY" -I "$SCRIPT_DIR/fetch_ghsa.py" "$RAW/cve/ghsa"; }
fetch_mitre() {
    download "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json" \
             "$RAW/cve/mitre/enterprise-attack.json"
}

run "NVD CVE feed (API 2.0)" full fetch_nvd
run "GitHub Advisories"      full fetch_ghsa
run "MITRE ATT&CK STIX"      full fetch_mitre

# --- manifest --------------------------------------------------------------
phase_banner "Manifest"
MANIFEST="$RAW/MANIFEST.txt"
"$PY" -I - "$RAW" "$REPO_ROOT" "$MANIFEST" "$SCOPE" <<'PYEOF'
import os, sys, time

raw, root, out_path, scope = sys.argv[1:5]

def dir_size(path):
    total = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
        except OSError:
            pass
    return total

def fmt(n):
    for u in ("B", "K", "M", "G", "T"):
        if n < 1024 or u == "T":
            return f"{n:.1f}{u}" if u != "B" else f"{n}B"
        n /= 1024.0

lines = [f"# Phase 1 data manifest — generated {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} — SCOPE={scope}"]
if os.path.isdir(raw):
    for top in sorted(os.listdir(raw)):
        tp = os.path.join(raw, top)
        if not os.path.isdir(tp):
            continue
        subs = []
        top_total = 0
        for item in sorted(os.listdir(tp)):
            ip = os.path.join(tp, item)
            if os.path.isdir(ip):
                sz = dir_size(ip)
                top_total += sz
                subs.append((sz, os.path.relpath(ip, root).replace("\\", "/")))
            else:
                try:
                    top_total += os.path.getsize(ip)
                except OSError:
                    pass
        lines.append(f"{fmt(top_total):<8s} {os.path.relpath(tp, root).replace(chr(92), '/')}")
        for sz, rel in subs:
            lines.append(f"{fmt(sz):<8s} {rel}")

text = "\n".join(lines) + "\n"
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(text)
print(text, end="", flush=True)
PYEOF

# --- result ----------------------------------------------------------------
if [ "${#FAILED[@]}" -gt 0 ]; then
    err "${#FAILED[@]} source(s) failed: ${FAILED[*]}"
    err "Re-run 'make phase1' to resume (idempotent); fix tokens/network as needed."
    exit 1
fi
phase_banner "Phase 1 complete — data in data/raw/"
