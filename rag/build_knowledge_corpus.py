#!/usr/bin/env python3
"""Build the knowledge RAG corpus from tools, techniques, and guides.

Usage: python -I build_knowledge_corpus.py <raw_dir> <out.jsonl>
  raw_dir = data/raw
  out     = data/processed/rag/knowledge_corpus.jsonl

Emits the same retrieval-doc schema as the CVE corpus so both can live in one
Chroma store (separate collections):
  {"id", "type", "text": <self-contained prose>, "metadata": {...}}

Doc types and sources:
  technique      MITRE ATT&CK enterprise-attack.json  (name + desc + tactics + mitigations)
  detection      tools/nuclei-templates/**/*.yaml      (what it finds, severity, CVE, matcher)
  exploit-module tools/metasploit/modules/**/*.rb      (name + desc + rank + CVE/EDB refs)
  nse-script     tools/nmap/*.nse                       (categories + description)
  reference      tools/nmap/nmap-man.txt                (one doc)
  guide          books/{wstg,hacktricks,PayloadsAllTheThings}/**/*.md  (heading sections)

SecLists is a runtime wordlist resource, not retrieval knowledge — excluded.
Idempotent: skips when out exists and is non-empty unless FORCE=1.

Env: BOOK_CHUNK_MAX (chars kept per section, default 6000),
     BOOK_MIN_SECTION (min body chars to keep, default 200).
"""
import json
import os
import re
import sys

CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
HEADING = re.compile(r"^(#{1,3})\s+(.*)$", re.MULTILINE)
# Skip repo-root boilerplate files (README.md, SUMMARY.md, SECURITY.md, etc.)
# WITHOUT dropping subdirectory playbooks like PayloadsAllTheThings/SQL Injection/README.md
# or HackTricks topic README.md files.
SKIP_ROOT_FILES = re.compile(
    r"^(CODE_OF_CONDUCT|CONTRIBUTING|LICENSE|README|SUMMARY|"
    r"style_guide|RELEASES|SECURITY|SUPPORT|CHANGELOG|AUTHORS)(\.[^.]+)?$",
    re.IGNORECASE,
)
SKIP_ANY_FILES = re.compile(
    r"^(CODE_OF_CONDUCT|CONTRIBUTING|LICENSE|SUMMARY|CHANGELOG|AUTHORS)(\.[^.]+)?$",
    re.IGNORECASE,
)
MSF_NAME = re.compile(r"'Name'\s*=>\s*'([^']+)'")
MSF_DESC = re.compile(r"'Description'\s*=>\s*%q\{(.+?)\}", re.DOTALL)
MSF_RANK = re.compile(r"Rank\s*=\s*(\w+)")
MSF_REF = re.compile(r"\[\s*'(\w+)'\s*,\s*'([^']+)'\s*\]")
NSE_DESC = re.compile(r"description\s*=\s*\[\[(.+?)\]\]", re.DOTALL)
NSE_CATS = re.compile(r"categories\s*=\s*\{([^}]*)\}", re.DOTALL)


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60]


def iter_files(anchor, start, suffix):
    """Yield regular files ending in `suffix` under `start`, never following a
    symlink at any level.

    data/raw holds untrusted third-party git repos; a repo can commit a symlink
    anywhere in its tree (a file, a subdir, or even its own top-level dir like
    `modules`) that points outside the repo (e.g. -> / or -> ~/.ssh). The
    boundary is therefore anchored at `anchor` — a trusted directory our fetch
    scripts create and the repo cannot control (pass the data/raw root) — not at
    a subpath inside the repo. os.walk(followlinks=False) won't descend symlinked
    dirs; we also prune them, skip symlinked files, and require each file's
    realpath to stay under realpath(anchor)."""
    anchor_real = os.path.realpath(anchor) + os.sep
    if os.path.islink(start) or not (os.path.realpath(start) + os.sep).startswith(anchor_real):
        return
    for dirpath, dirnames, filenames in os.walk(start, followlinks=False):
        # prune symlinked and hidden dirs (.git, .github, …) — matches glob's
        # default of not descending dotdirs, and avoids ingesting repo metadata
        dirnames[:] = [d for d in dirnames
                       if not d.startswith(".") and not os.path.islink(os.path.join(dirpath, d))]
        for fn in filenames:
            if fn.startswith(".") or not fn.endswith(suffix):
                continue
            p = os.path.join(dirpath, fn)
            if os.path.islink(p) or not os.path.realpath(p).startswith(anchor_real):
                continue
            yield p


def safe_open_under(anchor, path):
    """True if `path` is a regular file whose realpath stays inside `anchor`
    (a trusted dir the untrusted repo cannot control) and is not a symlink."""
    if os.path.islink(path):
        return False
    return os.path.realpath(path).startswith(os.path.realpath(anchor) + os.sep)


def read_text(path):
    """Read a file refusing to follow a final-component symlink (O_NOFOLLOW
    closes the TOCTOU window after the islink check on POSIX). Returns '' on failure."""
    if os.path.islink(path):
        return ""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return ""
    with os.fdopen(fd, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


# --- MITRE ATT&CK ----------------------------------------------------------
def mitre_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def extract_mitre(raw):
    path = os.path.join(raw, "cve/mitre/enterprise-attack.json")
    if not os.path.exists(path) or not safe_open_under(raw, path):
        return
    bundle = json.loads(read_text(path) or "{}")
    objs = bundle["objects"]
    by_id = {o["id"]: o for o in objs}
    mitigations = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "mitigates":
            tgt = o.get("target_ref", "")
            src = by_id.get(o.get("source_ref", ""))
            if tgt.startswith("attack-pattern--") and src:
                mitigations.setdefault(tgt, []).append(src)

    for o in objs:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        name, desc = o.get("name", ""), o.get("description", "")
        tid = mitre_id(o)
        if not name or not desc or not tid:
            continue
        tactics = [p.get("phase_name", "").replace("-", " ") for p in o.get("kill_chain_phases", [])]
        platforms = o.get("x_mitre_platforms", [])
        detection = (o.get("x_mitre_detection") or "").strip()
        mits = mitigations.get(o["id"], [])

        parts = [f"{tid} {name}", desc.strip()]
        if tactics:
            parts.append("Tactics: " + ", ".join(tactics))
        if platforms:
            parts.append("Platforms: " + ", ".join(platforms))
        if detection:
            parts.append("Detection: " + detection)
        if mits:
            parts.append("Mitigations:\n" + "\n".join(
                f"- {m.get('name','')}: {(m.get('description') or '').strip().splitlines()[0] if m.get('description') else ''}"
                for m in mits))
        yield {
            "id": tid,
            "type": "technique",
            "text": "\n\n".join(parts),
            "metadata": {
                "mitre_id": tid,
                "name": name,
                "tactics": tactics,
                "platforms": platforms,
                "is_subtechnique": "." in (tid or ""),
            },
        }


# --- nuclei detection templates --------------------------------------------
def extract_nuclei(raw):
    import yaml
    for path in iter_files(raw, os.path.join(raw, "tools/nuclei-templates"), ".yaml"):
        try:
            doc = yaml.safe_load(read_text(path))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        info = doc.get("info") or {}
        name = info.get("name")
        tid = doc.get("id", "")
        if not name or not tid:
            continue
        desc = (info.get("description") or "").strip()
        sev = info.get("severity", "")
        cls = info.get("classification") or {}
        cve = (CVE_RE.findall(str(cls.get("cve-id", ""))) or CVE_RE.findall(tid))
        cve = cve[0].upper() if cve else None
        tags = info.get("tags") or ""
        tags = [t.strip() for t in (tags.split(",") if isinstance(tags, str) else tags) if t.strip()]
        remediation = (info.get("remediation") or "").strip()

        parts = [f"nuclei template: {name}", desc or name]
        line = []
        if sev:
            line.append(f"Severity: {sev}")
        if cve:
            line.append(f"CVE: {cve}")
        if cls.get("cvss-score"):
            line.append(f"CVSS: {cls['cvss-score']}")
        if line:
            parts.append(" | ".join(line))
        if remediation:
            parts.append("Remediation: " + remediation)
        parts.append(f"Run: nuclei -id {tid} -u <target>")
        yield {
            "id": f"nuclei:{tid}",
            "type": "detection",
            "text": "\n\n".join(parts),
            "metadata": {
                "template_id": tid,
                "severity": sev or "unknown",
                "cve": cve or "",
                "tags": tags[:12],
            },
        }


# --- metasploit modules ----------------------------------------------------
def extract_metasploit(raw):
    base = os.path.join(raw, "tools/metasploit/modules")
    for path in iter_files(raw, base, ".rb"):
        src = read_text(path)
        if not src:
            continue
        nm, dm = MSF_NAME.search(src), MSF_DESC.search(src)
        if not nm or not dm:
            continue
        name = nm.group(1).strip()
        desc = " ".join(dm.group(1).split()).strip()
        rel = path.split("metasploit/modules/", 1)[-1][:-3]
        kind = rel.split("/", 1)[0]                      # exploits, auxiliary, post, …
        rank_m = MSF_RANK.search(src)
        rank = rank_m.group(1).replace("Ranking", "").lower() if rank_m else ""
        cves, edbs, urls = [], [], []
        for typ, val in MSF_REF.findall(src):
            t = typ.upper()
            if t == "CVE":
                cves.append("CVE-" + val)
            elif t == "EDB":
                edbs.append(val)
            elif t == "URL":
                urls.append(val)

        parts = [f"Metasploit {kind} module: {name}", desc]
        line = [f"use {rel}"]
        if rank:
            line.append(f"rank: {rank}")
        parts.append(" | ".join(line))
        if cves:
            parts.append("CVE: " + ", ".join(cves[:8]))
        yield {
            "id": f"msf:{rel}",
            "type": "exploit-module",
            "text": "\n\n".join(parts),
            "metadata": {
                "module": rel,
                "kind": kind,
                "rank": rank,
                "cve": (cves[0] if cves else ""),
                "cves": cves[:8],
                "edb": edbs[:4],
            },
        }


# --- nmap NSE scripts + man ------------------------------------------------
def extract_nmap(raw):
    nmap_dir = os.path.join(raw, "tools/nmap")
    for path in iter_files(raw, nmap_dir, ".nse"):
        src = read_text(path)
        dm = NSE_DESC.search(src)
        if not dm:
            continue
        desc = dm.group(1).strip()
        if len(desc) < 40:
            continue
        script = os.path.basename(path)[:-4]
        cats = []
        cm = NSE_CATS.search(src)
        if cm:
            cats = [c.strip().strip('"\'') for c in cm.group(1).split(",") if c.strip()]
        cves = sorted({c.upper() for c in CVE_RE.findall(src)})
        parts = [f"nmap NSE script: {script}", desc]
        if cats:
            parts.append("Categories: " + ", ".join(cats))
        parts.append(f"Run: nmap --script {script} <target>")
        if cves:
            parts.append("CVE: " + ", ".join(cves[:6]))
        yield {
            "id": f"nse:{script}",
            "type": "nse-script",
            "text": "\n\n".join(parts),
            "metadata": {"script": script, "categories": cats[:8],
                         "cve": (cves[0] if cves else "")},
        }

    man = os.path.join(nmap_dir, "nmap-man.txt")
    if os.path.exists(man) and safe_open_under(raw, man):
        text = read_text(man).strip()
        if text:
            yield {"id": "nmap:manual", "type": "reference",
                   "text": "nmap reference manual\n\n" + text[:16000],
                   "metadata": {"tool": "nmap"}}


# --- books / guides (heading-chunked) --------------------------------------
def extract_books(raw):
    chunk_max = int(os.environ.get("BOOK_CHUNK_MAX", "6000"))
    min_section = int(os.environ.get("BOOK_MIN_SECTION", "200"))
    for source in ("wstg", "hacktricks", "PayloadsAllTheThings"):
        root = os.path.join(raw, "books", source)
        for path in iter_files(raw, root, ".md"):
            rel = os.path.relpath(path, root).replace("\\", "/")
            base = os.path.basename(path)
            if "/.github/" in f"/{rel}/" or SKIP_ANY_FILES.match(base):
                continue
            # Only skip README/SECURITY/CONTRIBUTING etc. at the repository root
            if "/" not in rel and SKIP_ROOT_FILES.match(base):
                continue
            text = read_text(path)
            if not text:
                continue
            heads = list(HEADING.finditer(text))
            if not heads:
                continue
            # Preserve parent heading hierarchy (H1 > H2 > H3) + relative path so
            # generic subheadings like "### References" or "## Examples" stay grounded.
            trail: dict[int, str] = {}
            topic_dir = os.path.dirname(rel) or os.path.splitext(base)[0]
            for i, h in enumerate(heads):
                level = len(h.group(1))
                heading = h.group(2).strip()
                trail[level] = heading
                for deeper in [lv for lv in list(trail) if lv > level]:
                    del trail[deeper]
                breadcrumb = " > ".join(trail[lv] for lv in sorted(trail))
                start = h.end()
                end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
                body = text[start:end].strip()
                if len(body) < min_section:
                    continue
                cves = sorted({c.upper() for c in CVE_RE.findall(body)})
                header_ctx = f"[{source}: {topic_dir}] {breadcrumb}"
                yield {
                    "id": f"{source}:{rel}#{slug(heading)}:{i}",
                    "type": "guide",
                    "text": f"{header_ctx}\n\n{body[:chunk_max]}",
                    "metadata": {"source": source, "path": rel,
                                 "heading": breadcrumb[:120],
                                 "cve": (cves[0] if cves else "")},
                }


def main():
    raw, out = sys.argv[1], sys.argv[2]
    if os.environ.get("FORCE") != "1" and os.path.exists(out) and os.path.getsize(out) > 0:
        n = sum(1 for _ in open(out))
        print(f"  knowledge corpus exists ({n} docs) — skip (FORCE=1 to rebuild)", flush=True)
        return
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmp = out + ".tmp"
    counts = {}
    seen = set()
    n = 0
    extractors = [("technique", extract_mitre), ("detection", extract_nuclei),
                  ("exploit-module", extract_metasploit), ("nmap", extract_nmap),
                  ("guide", extract_books)]
    with open(tmp, "w") as f:
        for label, fn in extractors:
            print(f"  extracting {label}…", flush=True)
            for doc in fn(raw):
                if doc["id"] in seen:
                    continue
                seen.add(doc["id"])
                json.dump(doc, f, ensure_ascii=False)
                f.write("\n")
                n += 1
                counts[doc["type"]] = counts.get(doc["type"], 0) + 1
    os.replace(tmp, out)
    print(f"  wrote {n} knowledge docs -> {out}", flush=True)
    for t in sorted(counts):
        print(f"    {t:16s}: {counts[t]}", flush=True)


if __name__ == "__main__":
    main()
