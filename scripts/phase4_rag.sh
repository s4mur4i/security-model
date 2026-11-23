#!/bin/bash
# Phase 4 — RAG Pipeline
# Builds the two retrieval corpora (CVE intel + security knowledge) from the
# Phase 1.5 enriched store and the raw knowledge sources, then embeds both into
# one persistent ChromaDB (collections: cve, knowledge). All steps idempotent:
# each skips when its output already exists (FORCE=1 to rebuild).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_venv
phase_banner "Phase 4 — RAG Pipeline"

RAG_DIR="$REPO_ROOT/data/processed/rag"
CVE_CORPUS="$RAG_DIR/cve_corpus.jsonl"
KNOW_CORPUS="$RAG_DIR/knowledge_corpus.jsonl"
CHROMA="$RAG_DIR/chroma"
FTS_DB="$RAG_DIR/fts.sqlite"
ENRICHED="$REPO_ROOT/data/processed/cve"

if [ ! -d "$ENRICHED" ]; then
    err "Enriched CVE store missing ($ENRICHED). Run 'make phase1.5' first."
    exit 1
fi

info "Building CVE retrieval corpus..."
"$PY" -I "$REPO_ROOT/rag/build_corpus.py" "$ENRICHED" "$CVE_CORPUS"

info "Building knowledge retrieval corpus (MITRE, nuclei, metasploit, nmap, guides)..."
"$PY" -I "$REPO_ROOT/rag/build_knowledge_corpus.py" "$REPO_ROOT/data/raw" "$KNOW_CORPUS"

info "Building SQLite FTS5 BM25 index for hybrid RRF retrieval..."
"$PY" -I "$REPO_ROOT/rag/build_fts.py" build "$CVE_CORPUS" "$FTS_DB" --table cve
"$PY" -I "$REPO_ROOT/rag/build_fts.py" build "$KNOW_CORPUS" "$FTS_DB" --table knowledge

# Embedding the full CVE corpus (~400k docs) takes a while; the builder resumes.
info "Embedding CVE corpus into ChromaDB (collection: cve)..."
"$PY" -I "$REPO_ROOT/rag/build_index.py" build "$CVE_CORPUS" "$CHROMA" --collection cve

info "Embedding knowledge corpus into ChromaDB (collection: knowledge)..."
"$PY" -I "$REPO_ROOT/rag/build_index.py" build "$KNOW_CORPUS" "$CHROMA" --collection knowledge

log "RAG store ready at $CHROMA + $FTS_DB"
info "Smoke test:  $PY -I rag/build_index.py query $CHROMA 'log4j rce' --kev"
phase_banner "Phase 4 complete"
