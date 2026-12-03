#!/usr/bin/env python3
"""Verified Pentest Pipeline — Typed Candidate records & grounded recon extraction.

Core invariant:
  Every Candidate MUST carry a non-empty `provenance` string naming the exact
  tool output line that spawned it. The model may enrich/refine an existing
  candidate, but cannot fabricate one from nothing.
"""
import hashlib
import re
import urllib.parse
from dataclasses import dataclass, field

KIND_CVE = "cve"
KIND_MISCONFIG = "misconfig"
KIND_TLS = "tls"
KIND_ENDPOINT = "endpoint"
KIND_DEFAULT_CRED = "default_cred"

ALL_KINDS = frozenset({
    KIND_CVE,
    KIND_MISCONFIG,
    KIND_TLS,
    KIND_ENDPOINT,
    KIND_DEFAULT_CRED,
})

# Error / empty output prefixes from dispatch that must never spawn candidates
_ERROR_PREFIXES = (
    "[no output]",
    "[refused",
    "[timeout",
    "[tool not",
    "[docker not",
    "[exit ",
    "[unknown tool",
    "[bad arguments",
)

# nmap -sV lines: "80/tcp open  http    nginx 1.18.0" or "443/tcp open ssl/https Apache httpd 2.4.49"
_NMAP_LINE_RE = re.compile(
    r"^\s*(\d{1,5})/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$",
    re.IGNORECASE,
)
# nuclei hit lines: "[template-id] [protocol] [severity] http://..." or "[template-id] http://..."
_NUCLEI_LINE_RE = re.compile(
    r"^\s*\[([A-Za-z0-9._:-]+)\](?:\s+\[[^\]]+\])*\s+(https?://\S+.*)?$"
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_LOGIN_HINT_RE = re.compile(
    r"(login|signin|sign-in|admin|manager|phpmyadmin|wp-login|jenkins|kibana|grafana|webgoat|dvwa)",
    re.IGNORECASE,
)
_ENDPOINT_TAG_RE = re.compile(
    r"(git|env|backup|config|swagger|openapi|actuator|phpinfo|ds-store|robots|debug|console|exposed|listing)",
    re.IGNORECASE,
)
_CRED_TAG_RE = re.compile(r"(default-login|default-cred|weak-pass|unauth-admin)", re.IGNORECASE)
_TLS_TAG_RE = re.compile(r"(ssl|tls|cipher|certificate|weak-cipher)", re.IGNORECASE)

# Deep-recon parsers (page_inspect / api_discover / ffuf outputs).
_API_DISCOVER_ORIGIN_RE = re.compile(r"Discovered endpoints on (https?://\S+):?", re.IGNORECASE)
_API_DISCOVER_HIT_RE = re.compile(r"^\s*\[(\d{3})\]\s+(\S+)(?:\s+\(size=\d+\))?", re.IGNORECASE)
_FFUF_HIT_RE = re.compile(r"^\s*\[(\d{3})\]\s+(https?://\S+)(?:\s+\(size=\d+\))?", re.IGNORECASE)
_PAGE_BASE_URL_RE = re.compile(r"^HTTP \d+ (\S+)", re.IGNORECASE | re.MULTILINE)
_PAGE_FORM_RE = re.compile(r"^\s*-\s+([A-Z]+)\s+(\S+)\s+inputs=\[([^\]]*)\]", re.IGNORECASE | re.MULTILINE)
_PAGE_ROUTES_RE = re.compile(r"routes/links:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
# High-signal surface worth promoting to a verifiable candidate (exposure /
# secret / admin / API / debug paths). Filters out /robots.txt-style noise.
_INTERESTING_PATH_RE = re.compile(
    r"(\.git|\.env|\.bak|backup|actuator|phpinfo|server-status|swagger|openapi|"
    r"api-docs|passwd|admin|login|console|debug|config|upload|install|setup|"
    r"\.conf|\.sql|\.log|\.pem|\.key|ds-store)",
    re.IGNORECASE,
)


def _resolve_url(base_url: str, ref: str) -> str:
    """Resolve a relative path/route against a page base URL (in-scope origin)."""
    if not ref:
        return base_url or ""
    if base_url:
        return urllib.parse.urljoin(base_url.rstrip("/") + "/", ref)
    return ref


@dataclass
class Candidate:
    id: str
    kind: str
    title: str
    target: str
    service: str = ""
    version: str = ""
    cve: str = ""
    severity: str = ""
    port: int | None = None
    provenance: str = ""
    proof_shape: str | None = None
    enrichment: dict = field(default_factory=dict)
    verdict: str | None = None
    proof_artifact: str = ""
    verdict_reason: str = ""


def make_candidate(kind: str, title: str, target: str, provenance: str, **fields) -> Candidate:
    """Construct a grounded Candidate. Rejects unknown kinds or empty provenance."""
    if kind not in ALL_KINDS:
        raise ValueError(f"Unknown candidate kind {kind!r}; expected one of {sorted(ALL_KINDS)}")
    prov = (provenance or "").strip()
    if not prov:
        raise ValueError("Candidate provenance must be a non-empty tool output reference")
    ttl = (title or "").strip()
    if not ttl:
        raise ValueError("Candidate title must be non-empty")
    tgt = (target or "").strip()
    cve = (fields.pop("cve", "") or "").strip().upper()
    raw_key = f"{kind}|{ttl.lower()}|{tgt.lower()}|{cve}"
    cid = hashlib.sha1(raw_key.encode("utf-8")).hexdigest()[:12]
    return Candidate(
        id=cid,
        kind=kind,
        title=ttl,
        target=tgt,
        cve=cve,
        provenance=prov,
        **fields,
    )


def _is_empty_or_error(text: str) -> bool:
    s = (text or "").strip()
    if not s:
        return True
    low = s.lower()
    return any(low.startswith(p) for p in _ERROR_PREFIXES)


def _split_service_version(service_col: str, version_col: str) -> tuple[str, str]:
    """Extract clean (product/service, version) tokens from nmap columns."""
    ver_col = (version_col or "").strip()
    if not ver_col:
        return service_col.split("/")[-1].strip(), ""
    # e.g. "nginx 1.18.0 (Ubuntu)" -> ("nginx", "1.18.0")
    m = re.match(r"^([A-Za-z][A-Za-z0-9._ -]{1,32}?)\s+(\d+(?:\.\d+)+[A-Za-z0-9._-]*)", ver_col)
    if m:
        return m.group(1).strip(), m.group(2).strip()
    parts = ver_col.split()
    return parts[0].strip(), " ".join(parts[1:3]).strip()


def _doc_mentions_product(doc: str, service: str) -> bool:
    """Filter out unrelated cosine neighbors by requiring product token overlap."""
    low_doc = (doc or "").lower()
    tokens = [t for t in re.findall(r"[a-z0-9]{2,}", (service or "").lower())
              if t not in ("http", "https", "tcp", "ssl", "www", "server", "service", "httpd")]
    if not tokens:
        return True
    return any(t in low_doc for t in tokens)


def extract_candidates(recon: dict[str, str], target: str, retriever=None) -> list[Candidate]:
    """Extract grounded Candidate records from raw recon outputs (nmap/httpx/nuclei).

    Produces all 5 kinds when evidenced:
      * cve          — nmap service+version expanded via RAG (product-filtered) + nuclei CVE hits
      * tls          — HTTPS/SSL/TLS services (port 443/8443 or ssl/https) + nuclei TLS hits
      * endpoint     — nuclei exposed endpoint / config / git / actuator hits
      * misconfig    — nuclei misconfiguration / header / CORS hits
      * default_cred — nuclei default-login hits + httpx/nmap login/admin portal detections
    """
    out: list[Candidate] = []
    recon = recon or {}

    # 1. Parse nmap output
    nmap_raw = recon.get("nmap", "")
    if not _is_empty_or_error(nmap_raw):
        for raw_line in nmap_raw.splitlines():
            line = raw_line.strip()
            m = _NMAP_LINE_RE.match(line)
            if not m:
                continue
            port = int(m.group(1))
            svc_col = m.group(3).strip()
            ver_col = (m.group(4) or "").strip()
            service, version = _split_service_version(svc_col, ver_col)
            prov = f"nmap: {line}"

            # TLS candidate on HTTPS/SSL ports
            if port in (443, 8443, 9443) or "ssl" in svc_col.lower() or "https" in svc_col.lower():
                out.append(make_candidate(
                    KIND_TLS,
                    f"TLS configuration check on {target}:{port}",
                    target,
                    provenance=prov,
                    service=service,
                    version=version,
                    port=port,
                    severity="info",
                    enrichment={"host": target, "port": port},
                ))

            # Admin/login portal hint -> default_cred candidate
            if _LOGIN_HINT_RE.search(f"{svc_col} {ver_col}"):
                scheme = "https" if port in (443, 8443) else "http"
                out.append(make_candidate(
                    KIND_DEFAULT_CRED,
                    f"Default credentials check on {service} ({target}:{port})",
                    target,
                    provenance=prov,
                    service=service,
                    version=version,
                    port=port,
                    severity="medium",
                    enrichment={"url": f"{scheme}://{target}:{port}"},
                ))

            # CVE expansion via RAG (only when we have a concrete service/version)
            if retriever is not None and (service or version):
                query = f"{service} {version}".strip()
                try:
                    res = retriever.search("cve", query, k=5, rerank=True)
                except TypeError:
                    res = retriever.search("cve", query, k=5)
                except Exception:
                    res = {}
                ids = (res.get("ids") or [[]])[0]
                docs = (res.get("documents") or [[]])[0]
                metas = (res.get("metadatas") or [[]])[0]
                for i, cid in enumerate(ids):
                    doc = docs[i] if i < len(docs) else ""
                    meta = (metas[i] if i < len(metas) else None) or {}
                    if not _doc_mentions_product(doc, service):
                        continue
                    # Drop low-signal noise when neither KEV nor detection nor >= medium CVSS
                    cvss = meta.get("cvss")
                    if (
                        cvss is not None
                        and float(cvss) < 4.0
                        and not meta.get("kev")
                        and not meta.get("has_detection")
                    ):
                        continue
                    sev = str(meta.get("severity") or "medium").lower()
                    enr = {
                        "cvss": cvss,
                        "kev": bool(meta.get("kev")),
                        "has_exploit": bool(meta.get("has_exploit")),
                        "has_detection": bool(meta.get("has_detection")),
                    }
                    if meta.get("has_detection"):
                        enr["nuclei_templates"] = [cid]
                    out.append(make_candidate(
                        KIND_CVE,
                        f"{cid} on {service} {version}".strip(),
                        target,
                        provenance=prov,
                        service=service,
                        version=version,
                        cve=cid,
                        severity=sev,
                        port=port,
                        enrichment=enr,
                    ))

    # 2. Parse httpx output
    httpx_raw = recon.get("httpx", "")
    if not _is_empty_or_error(httpx_raw):
        for raw_line in httpx_raw.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            prov = f"httpx: {line[:220]}"
            if "https://" in line.lower():
                out.append(make_candidate(
                    KIND_TLS,
                    f"TLS configuration check on {target}:443",
                    target,
                    provenance=prov,
                    service="https",
                    port=443,
                    severity="info",
                    enrichment={"host": target, "port": 443},
                ))
            if _LOGIN_HINT_RE.search(line):
                m_url = re.search(r"https?://\S+", line)
                url = m_url.group(0).rstrip(".,);'\"") if m_url else f"http://{target}"
                out.append(make_candidate(
                    KIND_DEFAULT_CRED,
                    f"Default credentials check on web portal ({target})",
                    target,
                    provenance=prov,
                    service="http",
                    severity="medium",
                    enrichment={"url": url},
                ))

    # 3. Parse nuclei output
    nuclei_raw = recon.get("nuclei", "")
    if not _is_empty_or_error(nuclei_raw):
        for raw_line in nuclei_raw.splitlines():
            line = raw_line.strip()
            m = _NUCLEI_LINE_RE.match(line)
            if not m:
                continue
            tid = m.group(1)
            # Ignore pure tech-detect / info banners that aren't vulnerability candidates
            if tid.lower() in ("tech-detect", "waf-detect", "dns-saas-service-detection"):
                continue
            prov = f"nuclei: {line[:220]}"
            url_m = re.search(r"https?://\S+", line)
            hit_url = url_m.group(0).rstrip(".,);'\"") if url_m else f"http://{target}"
            sev_m = re.search(r"\[(critical|high|medium|low|info)\]", line, re.IGNORECASE)
            sev = sev_m.group(1).lower() if sev_m else "medium"
            cve_m = _CVE_RE.search(tid) or _CVE_RE.search(line)

            if cve_m:
                cve_id = cve_m.group(0).upper()
                out.append(make_candidate(
                    KIND_CVE,
                    f"{cve_id} detected by {tid}",
                    target,
                    provenance=prov,
                    cve=cve_id,
                    severity=sev,
                    enrichment={"template_id": tid, "has_detection": True, "url": hit_url},
                ))
            elif _CRED_TAG_RE.search(tid):
                out.append(make_candidate(
                    KIND_DEFAULT_CRED,
                    f"Default credentials ({tid}) on {target}",
                    target,
                    provenance=prov,
                    severity=sev,
                    enrichment={"template_id": tid, "has_detection": True, "url": hit_url},
                ))
            elif _TLS_TAG_RE.search(tid):
                out.append(make_candidate(
                    KIND_TLS,
                    f"TLS finding ({tid}) on {target}",
                    target,
                    provenance=prov,
                    severity=sev,
                    port=443,
                    enrichment={"template_id": tid, "has_detection": True, "host": target, "port": 443},
                ))
            elif _ENDPOINT_TAG_RE.search(tid):
                out.append(make_candidate(
                    KIND_ENDPOINT,
                    f"Exposed endpoint ({tid}) on {target}",
                    target,
                    provenance=prov,
                    severity=sev,
                    enrichment={"template_id": tid, "has_detection": True, "url": hit_url},
                ))
            else:
                out.append(make_candidate(
                    KIND_MISCONFIG,
                    f"Misconfiguration ({tid}) on {target}",
                    target,
                    provenance=prov,
                    severity=sev,
                    enrichment={"template_id": tid, "has_detection": True, "url": hit_url},
                ))

    # 4. Parse deep-recon outputs (api_discover / ffuf / page_inspect) so the
    #    surface behind an otherwise "clean" endpoint becomes verifiable
    #    candidates. These tools were added to stage_recon precisely because a
    #    bare httpx/nmap/nuclei pass can't see exposed files, API schemas, login
    #    forms, or hidden routes.
    ad_raw = recon.get("api_discover", "")
    if not _is_empty_or_error(ad_raw):
        origin = ""
        mh = _API_DISCOVER_ORIGIN_RE.search(ad_raw)
        if mh:
            origin = mh.group(1)
        for raw_line in ad_raw.splitlines():
            line = raw_line.strip()
            m = _API_DISCOVER_HIT_RE.match(line)
            if not m:
                continue
            path = m.group(2)
            if not _INTERESTING_PATH_RE.search(path):
                continue
            hit_url = (origin.rstrip("/") + path) if origin else f"http://{target}{path}"
            out.append(make_candidate(
                KIND_ENDPOINT,
                f"Exposed endpoint {path} on {target}",
                target,
                provenance=f"api_discover: {line[:220]}",
                severity="medium",
                enrichment={"url": hit_url},
            ))

    ff_raw = recon.get("ffuf", "")
    if not _is_empty_or_error(ff_raw):
        for raw_line in ff_raw.splitlines():
            line = raw_line.strip()
            m = _FFUF_HIT_RE.match(line)
            if not m:
                continue
            hit_url = m.group(2).rstrip(".,);'\"")
            path = urllib.parse.urlparse(hit_url).path or "/"
            if not _INTERESTING_PATH_RE.search(path):
                continue
            out.append(make_candidate(
                KIND_ENDPOINT,
                f"Discovered path {path} on {target}",
                target,
                provenance=f"ffuf: {line[:220]}",
                severity="info",
                enrichment={"url": hit_url},
            ))

    pi_raw = recon.get("page_inspect", "")
    if not _is_empty_or_error(pi_raw):
        base_url = ""
        mb = _PAGE_BASE_URL_RE.search(pi_raw)
        if mb:
            base_url = mb.group(1)
        # login/auth forms -> default-credential candidates (active-mode auth attempt)
        for fm in _PAGE_FORM_RE.finditer(pi_raw):
            meth, action, fields = fm.group(1), fm.group(2), fm.group(3)
            blob = f"{action} {fields}".lower()
            if "password" not in blob and not _LOGIN_HINT_RE.search(blob):
                continue
            form_url = base_url if action in ("(self)", "", "-") else _resolve_url(base_url, action)
            out.append(make_candidate(
                KIND_DEFAULT_CRED,
                f"Login form ({action}) on {target}",
                target,
                provenance=f"page_inspect: {fm.group(0)[:220]}",
                severity="medium",
                enrichment={"url": form_url},
            ))
        # discovered routes/links -> endpoint candidates (exposure-filtered)
        mr = _PAGE_ROUTES_RE.search(pi_raw)
        if mr:
            for lnk in re.split(r"[,;]", mr.group(1)):
                lnk = lnk.strip().strip("[]'\"")
                if not lnk or lnk.startswith(("http://", "https://", "mailto:", "javascript:", "#")):
                    continue
                if not lnk.startswith("/"):
                    lnk = "/" + lnk
                if not _INTERESTING_PATH_RE.search(lnk):
                    continue
                out.append(make_candidate(
                    KIND_ENDPOINT,
                    f"Linked route {lnk} on {target}",
                    target,
                    provenance=f"page_inspect: routes/links {lnk}",
                    severity="info",
                    enrichment={"url": _resolve_url(base_url, lnk)},
                ))

    return dedup(out)


def dedup(cands: list[Candidate]) -> list[Candidate]:
    """Collapse duplicate candidates by stable id (preserving first provenance)."""
    seen = set()
    out = []
    for c in cands:
        if c.id in seen:
            continue
        seen.add(c.id)
        out.append(c)
    return out
