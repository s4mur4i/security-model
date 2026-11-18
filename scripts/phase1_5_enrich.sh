#!/bin/bash
# Phase 1.5 — Enrich: one structured JSON record per CVE, joined across sources.
# Builds data/processed/cve/<year>/CVE-*.json from the raw NVD/GHSA/ExploitDB/
# trickest/nuclei data. Idempotent per year (.done markers; FORCE=1 to rebuild).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv

RAW="$REPO_ROOT/data/raw"
OUT="$REPO_ROOT/data/processed/cve"
SD="$(dirname "${BASH_SOURCE[0]}")"

phase_banner "Phase 1.5 — Enrich per-CVE records"
"$PY" -I "$SD/enrich_cve.py" "$RAW" "$OUT" || { err "enrichment failed"; exit 1; }
phase_banner "Phase 1.5 complete — enriched CVE store in data/processed/cve/"
