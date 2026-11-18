#!/bin/bash
# Phase 2 — Data Processing
# Convert data/raw/ into Alpaca-style JSONL under data/processed/, then dedup,
# quality-filter and split 95/5 into train.jsonl / val.jsonl.
#
# Each converter is idempotent: it skips when its output exists (FORCE=1 to
# rebuild one, or `make redo-phase2` for all). Converters are failure-tolerant
# like Phase 1 — a broken source is reported, the rest still run.
#
# Tunables (env): NVD_MIN_CVSS, NVD_YEAR_FROM (trim CVE long tail),
#   GHSA_MALWARE_MAX (cap malware), SOURCE_CAP (cap per source in merge),
#   VAL_FRAC, SEED, FORCE=1.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv

RAW="$REPO_ROOT/data/raw"
OUT="$REPO_ROOT/data/processed"
SD="$(dirname "${BASH_SOURCE[0]}")"
mkdir -p "$OUT"
FAILED=()

conv() {  # conv <label> <script> <args...>
    local label="$1" script="$2"; shift 2
    printf '\n— %s\n' "$label"
    if ! "$PY" -I "$SD/$script" "$@"; then
        warn "converter failed: $label"; FAILED+=("$label")
    fi
}

phase_banner "Phase 2 — Data Processing"

# --- per-source converters (small/high-value first) ------------------------
conv "MITRE ATT&CK" convert_mitre.py "$RAW/cve/mitre"     "$OUT/mitre.jsonl"
conv "Tool docs"    convert_tools.py "$RAW/tools"         "$OUT/tools.jsonl"
conv "NVD CVE"      convert_nvd.py   "$RAW/cve/nvd"       "$OUT/nvd.jsonl"
conv "GHSA"         convert_ghsa.py  "$RAW/cve/ghsa"      "$OUT/ghsa.jsonl"
conv "Exploits"     convert_exploits.py "$RAW/exploits"   "$OUT/exploits.jsonl"
conv "Books/guides" convert_books.py "$RAW/books"         "$OUT/books.jsonl"

# --- merge + dedup + split -------------------------------------------------
phase_banner "Merge + split"
if ! "$PY" -I "$SD/merge_split.py" "$OUT"; then
    err "merge/split failed"; exit 1
fi

# --- validate --------------------------------------------------------------
phase_banner "Validate JSONL"
for f in "$OUT/train.jsonl" "$OUT/val.jsonl"; do
    "$PY" -I -c "
import json,sys
n=0
for i,l in enumerate(open(sys.argv[1]),1):
    o=json.loads(l)
    assert set(o)>= {'instruction','input','output'}, f'bad keys at line {i}'
    n+=1
print(f'  ok {sys.argv[1]} — {n} valid examples')
" "$f" || { err "invalid JSONL: $f"; exit 1; }
done

# --- result ----------------------------------------------------------------
if [ "${#FAILED[@]}" -gt 0 ]; then
    err "${#FAILED[@]} converter(s) failed: ${FAILED[*]} — fix and re-run 'make phase2'"
    exit 1
fi
phase_banner "Phase 2 complete — train/val in data/processed/"
