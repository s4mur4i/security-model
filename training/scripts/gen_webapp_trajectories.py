#!/usr/bin/env python3
"""Phase 3 — synthesize web-application assessment trajectories (OWASP WSTG).

Usage: python -I gen_webapp_trajectories.py <repo_root> <out.jsonl>
  repo_root : project root
  out       : data/processed/trajectories/webapp_synthetic.jsonl

The CVE-centric synthetic set taught models to stop at `cve_lookup`. This
generator closes that gap by emitting deterministic, schema-validated multi-turn
episodes that walk the *web-application* assessment loop against common app
architectures (PHP/Apache, Node/Express, Python/FastAPI, Java/Spring, GraphQL,
Go/Gin):

    httpx (stack + <title>) -> nmap (port/service) -> ffuf / nikto (route &
    header discovery) -> knowledge_lookup (OWASP WSTG methodology) -> write_report
    (SAFE-scope, UNCONFIRMED finding + remediation + active-retest recommendation)

It also emits hard-negative benign episodes (clean reverse proxies and hardened
APIs returning only informational headers plus unrelated sub-product CVEs) so
the model learns *not* to fabricate findings.

Deterministic (no randomness) so reruns reproduce byte-for-byte. Idempotent:
skips when out exists and is non-empty unless FORCE=1.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from trajectory_schema import (  # noqa: E402
    sys_msg, user_msg, assistant_call, tool_result, assistant_final, validate,
    THOROUGHNESS)

# ---------------------------------------------------------------------------
# Common web-application architectures. Each supplies the fingerprint the
# httpx/nmap turns report; the finding itself comes from the OWASP WSTG
# scenario below so the same finding can be exercised across every stack.
# ---------------------------------------------------------------------------
ARCHITECTURES = [
    {"key": "php-apache", "name": "Legacy Inventory Portal", "stack": "PHP 8.2 / Apache 2.4",
     "server": "Apache/2.4.58 (Debian)", "xp": "PHP/8.2.15", "port": "8080"},
    {"key": "node-express", "name": "Customer Self-Service SPA", "stack": "Node.js 20 / Express 4",
     "server": "nginx/1.24.0", "xp": "Express", "port": "3000"},
    {"key": "python-fastapi", "name": "Partner Data REST API", "stack": "Python 3.12 / FastAPI",
     "server": "uvicorn", "xp": "", "port": "8000"},
    {"key": "java-spring", "name": "Finance Reconciliation Console", "stack": "Java 17 / Spring Boot 3",
     "server": "Apache Tomcat/9.0.83", "xp": "", "port": "8443"},
    {"key": "graphql", "name": "Unified GraphQL Gateway", "stack": "Node.js / Apollo Server",
     "server": "node", "xp": "Apollo Server", "port": "4000"},
    {"key": "go-gin", "name": "Warehouse Inventory API", "stack": "Go 1.22 / Gin",
     "server": "nginx/1.22.1", "xp": "", "port": "8081"},
]

# ---------------------------------------------------------------------------
# OWASP WSTG finding scenarios. `tool` is the discovery tool (ffuf for route
# discovery, nikto for header/config discovery). `evidence` is the tool result;
# `ka` is the knowledge_lookup answer (methodology + remediation guidance).
# Placeholders: {url} {host} {route} {name} {stack} {server} {port}
# ---------------------------------------------------------------------------
SCENARIOS = [
    # --- 1. Input validation (WSTG-INPV) ------------------------------------
    {"cat": "Input Validation", "wstg": "WSTG-INPV-05", "slug": "sqli-login",
     "title": "SQL injection in login/search parameters", "severity": "High",
     "tool": "ffuf", "route": "/login",
     "evidence": "[200] {url}/login (size=2910) — form posts 'username'/'password'\n"
                 "[200] {url}/search?q= (size=884) — reflective search endpoint",
     "kq": "OWASP WSTG input validation SQL injection testing methodology",
     "ka": "WSTG-INPV-05: map entry points, then test boolean/error/time-based SQLi with non-destructive payloads. "
           "Never dump data in scope-only testing.",
     "rem": "Use parameterized queries / prepared statements; least-privilege DB account; server-side WAF rules."},
    {"cat": "Input Validation", "wstg": "WSTG-INPV-01", "slug": "xss-reflected",
     "title": "Reflected cross-site scripting (XSS)", "severity": "Medium",
     "tool": "ffuf", "route": "/search?q=",
     "evidence": "[200] {url}/search?q=test (size=884) — user input reflected unsanitized in response",
     "kq": "OWASP WSTG input validation reflected XSS testing",
     "ka": "WSTG-INPV-01: identify reflected sinks, verify context (HTML/attr/JS/URL), confirm with safe payloads.",
     "rem": "Context-aware output encoding; Content-Security-Policy; HttpOnly/SameSite cookie flags."},
    {"cat": "Input Validation", "wstg": "WSTG-INPV-19", "slug": "ssti-render",
     "title": "Server-side template injection (SSTI)", "severity": "High",
     "tool": "ffuf", "route": "/render",
     "evidence": "[200] {url}/render (size=1120) — server-side template render endpoint accepts expressions",
     "kq": "OWASP WSTG server side template injection SSTI methodology",
     "ka": "WSTG-INPV (SSTI): test with innocuous expression markers first; treat successful evaluation as a confirmed injection path.",
     "rem": "Sandbox or avoid dynamic template evaluation; allowlist expressions; separate templates from user input."},
    {"cat": "Input Validation", "wstg": "WSTG-INPV-12", "slug": "cmdi-ping",
     "title": "OS command injection in diagnostic endpoint", "severity": "Critical",
     "tool": "ffuf", "route": "/ping?host=",
     "evidence": "[200] {url}/ping?host=127.0.0.1 (size=240) — utility endpoint concatenates host into an OS command",
     "kq": "OWASP WSTG command injection OS command injection testing",
     "ka": "WSTG-INPV-12: probe with benign metacharacter separators; verify timing/echo before any heavier test.",
     "rem": "Avoid shelling out; use argument arrays and explicit allowlists; disable shell metacharacters."},

    # --- 2. Authentication & session controls ------------------------------
    {"cat": "Authentication & Session Controls", "wstg": "WSTG-ATHN-07", "slug": "authn-default",
     "title": "Default credentials on admin panel", "severity": "High",
     "tool": "ffuf", "route": "/admin",
     "evidence": "[200] {url}/admin (size=510) — admin panel reachable; default credentials accepted (admin/admin)",
     "kq": "OWASP WSTG authentication default credentials testing",
     "ka": "WSTG-ATHN-07: enumerate admin/login surfaces, test documented default accounts, and confirm lockout behavior.",
     "rem": "Force credential rotation on first login; enforce MFA; disable default accounts; account lockout."},
    {"cat": "Authentication & Session Controls", "wstg": "WSTG-ATHN-03", "slug": "authn-ratelimit",
     "title": "Missing brute-force protection on login", "severity": "Medium",
     "tool": "ffuf", "route": "/login",
     "evidence": "[200] {url}/login (size=2910) — no rate limiting or account lockout observed across repeated attempts",
     "kq": "OWASP WSTG authentication brute force lockout rate limiting",
     "ka": "WSTG-ATHN-03: verify whether repeated failed logins are throttled/locked; record the observed limit.",
     "rem": "Account lockout after N failures; per-IP and per-account rate limiting; CAPTCHA after threshold."},
    {"cat": "Authentication & Session Controls", "wstg": "WSTG-SESS-05", "slug": "sess-cookieflags",
     "title": "Session cookie missing Secure/HttpOnly flags", "severity": "Low",
     "tool": "nikto", "route": "/",
     "evidence": "+ Server: {server}\n+ /: Session cookie 'JSESSIONID' lacks the HttpOnly flag.\n"
                 "+ /: Session cookie lacks the Secure flag.\n+ /: Server banner discloses version.",
     "kq": "OWASP WSTG session management cookie attributes testing",
     "ka": "WSTG-SESS-05: inspect Set-Cookie for Secure, HttpOnly, SameSite and scoping; flag absent protections.",
     "rem": "Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies; scope cookies to the origin."},
    {"cat": "Authentication & Session Controls", "wstg": "WSTG-SESS-03", "slug": "sess-fixation",
     "title": "Session fixation (token unchanged after login)", "severity": "Medium",
     "tool": "nikto", "route": "/login",
     "evidence": "+ Server: {server}\n+ /: Session identifier is not regenerated after authentication "
                 "(fixation risk).\n+ /: No anti-clickjacking X-Frame-Options header.",
     "kq": "OWASP WSTG session management session fixation testing",
     "ka": "WSTG-SESS-03: compare the pre-login and post-login session token; unchanged tokens indicate fixation exposure.",
     "rem": "Rotate the session identifier on privilege change (login/logout); bind tokens to client attributes."},

    # --- 3. Object-level authorization (IDOR) ------------------------------
    {"cat": "Object-Level Authorization", "wstg": "WSTG-ATHZ-04", "slug": "idor-userid",
     "title": "Insecure direct object reference on user records", "severity": "High",
     "tool": "ffuf", "route": "/api/users/1",
     "evidence": "[200] {url}/api/users/1 (size=680) — resource keyed by sequential numeric ID",
     "kq": "OWASP WSTG authorization insecure direct object reference IDOR",
     "ka": "WSTG-ATHZ-04: enumerate object identifiers and confirm access to objects the caller should not own.",
     "rem": "Enforce per-object authorization server-side; use non-guessable identifiers; deny by default."},
    {"cat": "Object-Level Authorization", "wstg": "WSTG-ATHZ-04", "slug": "idor-orders",
     "title": "Horizontal IDOR across order records", "severity": "High",
     "tool": "ffuf", "route": "/api/orders/1001",
     "evidence": "[200] {url}/api/orders/1001 (size=742) — other tenants' order IDs return data without ownership checks",
     "kq": "OWASP WSTG authorization horizontal privilege escalation IDOR",
     "ka": "WSTG-ATHZ-04: verify cross-tenant/object access with a second account; document any data leak.",
     "rem": "Bind resource access to the authenticated principal; test ownership on every object read/write."},
    {"cat": "Object-Level Authorization", "wstg": "WSTG-ATHZ-03", "slug": "idor-role",
     "title": "Privilege escalation via role parameter", "severity": "High",
     "tool": "ffuf", "route": "/admin/users?role=admin",
     "evidence": "[200] {url}/admin/users?role=admin (size=812) — role is client-supplied and grants elevated access",
     "kq": "OWASP WSTG authorization privilege escalation role parameter",
     "ka": "WSTG-ATHZ-03: test whether role/group is derived from client input rather than server-side session state.",
     "rem": "Derive roles from server-side identity, never request parameters; re-check on every privileged action."},
    {"cat": "Object-Level Authorization", "wstg": "WSTG-ATHZ-01", "slug": "idor-profile",
     "title": "Horizontal access to other users' profiles", "severity": "Medium",
     "tool": "ffuf", "route": "/profile?uid=42",
     "evidence": "[200] {url}/profile?uid=42 (size=566) — profile endpoint accepts arbitrary user IDs",
     "kq": "OWASP WSTG authorization horizontal access control testing",
     "ka": "WSTG-ATHZ-01: confirm the endpoint enforces the caller's identity against the requested resource.",
     "rem": "Check the current principal against the requested record; log and alert on cross-user access."},

    # --- 4. API schema & debug exposure ------------------------------------
    {"cat": "API Schema & Debug Exposure", "wstg": "WSTG-APIT-01", "slug": "api-openapi",
     "title": "Exposed interactive API schema/documentation", "severity": "Medium",
     "tool": "ffuf", "route": "/docs",
     "evidence": "[200] {url}/docs (size=1904) — interactive API schema reachable without authentication",
     "kq": "OWASP API security exposed schema documentation testing",
     "ka": "WSTG-APIT-01: enumerate /docs, /openapi.json, /swagger; exposed schemas leak endpoints and parameters.",
     "rem": "Restrict schema/docs to authenticated operators or non-production environments."},
    {"cat": "API Schema & Debug Exposure", "wstg": "WSTG-CONF-05", "slug": "api-debug",
     "title": "Debug endpoint exposing stack traces", "severity": "Medium",
     "tool": "ffuf", "route": "/debug",
     "evidence": "[200] {url}/debug (size=1310) — debug endpoint leaks stack traces and configuration",
     "kq": "OWASP WSTG configuration debug endpoints stack trace exposure",
     "ka": "WSTG-CONF-05: trigger errors and inspect whether verbose traces, env vars, or paths are disclosed.",
     "rem": "Disable debug endpoints and verbose error pages in production; return generic error bodies."},
    {"cat": "API Schema & Debug Exposure", "wstg": "WSTG-APIT-01", "slug": "api-graphiql",
     "title": "GraphQL introspection enabled", "severity": "Medium",
     "tool": "ffuf", "route": "/graphql",
     "evidence": "[200] {url}/graphql (size=998) — GraphQL introspection query returns the full schema",
     "kq": "OWASP API security GraphQL introspection testing",
     "ka": "WSTG-APIT-01: submit a schema introspection query; a returned full type map means the schema is disclosed.",
     "rem": "Disable introspection in production; apply query depth/complexity limits and per-field authorization."},
    {"cat": "API Schema & Debug Exposure", "wstg": "WSTG-CONF-05", "slug": "api-metrics",
     "title": "Metrics/health endpoint exposing internals", "severity": "Low",
     "tool": "ffuf", "route": "/metrics",
     "evidence": "[200] {url}/metrics (size=760) — operational metrics (routes, versions, instance IDs) exposed",
     "kq": "OWASP WSTG configuration metrics endpoint information disclosure",
     "ka": "WSTG-CONF-05: review metrics/health output for internal names, versions, and environment details.",
     "rem": "Require authentication for metrics endpoints or restrict them to the monitoring network."},

    # --- 5. Path handling (traversal / LFI) --------------------------------
    {"cat": "Path Handling", "wstg": "WSTG-ATHZ-01", "slug": "path-lfi",
     "title": "Local file inclusion via file parameter", "severity": "High",
     "tool": "ffuf", "route": "/view?file=",
     "evidence": "[200] {url}/view?file=..%2f..%2fetc%2fpasswd (size=1280) — file parameter follows directory paths",
     "kq": "OWASP WSTG path traversal local file inclusion testing",
     "ka": "WSTG-ATHZ-01: test ../ and URL-encoded variants against file-reading parameters; watch for path canonicalization gaps.",
     "rem": "Resolve and canonicalize paths against an allowlisted base directory; reject absolute and parent paths."},
    {"cat": "Path Handling", "wstg": "WSTG-ATHZ-01", "slug": "path-download",
     "title": "Path traversal in file download", "severity": "High",
     "tool": "ffuf", "route": "/download?path=",
     "evidence": "[200] {url}/download?path=..%2f..%2fapp%2fconfig.yml (size=640) — download handler accepts relative paths",
     "kq": "OWASP WSTG path traversal download endpoint testing",
     "ka": "WSTG-ATHZ-01: verify download/export handlers reject traversal sequences and resolve within the intended directory.",
     "rem": "Reject '..' and NUL bytes; validate the resolved path stays under the allowed root before reading."},
    {"cat": "Path Handling", "wstg": "WSTG-ATHZ-01", "slug": "path-static",
     "title": "Static handler exposes parent directories", "severity": "Medium",
     "tool": "ffuf", "route": "/static/..",
     "evidence": "[200] {url}/static/..%2f (size=802) — static file handler walks above the web root",
     "kq": "OWASP WSTG path traversal static content testing",
     "ka": "WSTG-ATHZ-01: confirm the static handler normalizes and confines paths to the document root.",
     "rem": "Normalize request paths and enforce a strict document-root boundary for static serving."},
    {"cat": "Path Handling", "wstg": "WSTG-ATHZ-01", "slug": "path-export",
     "title": "Arbitrary file read via export endpoint", "severity": "Medium",
     "tool": "ffuf", "route": "/export?name=",
     "evidence": "[200] {url}/export?name=..%2f..%2f.env (size=410) — export endpoint reads arbitrary named files",
     "kq": "OWASP WSTG path traversal export arbitrary file read",
     "ka": "WSTG-ATHZ-01: enumerate export/import name parameters for traversal and sensitive-file reads.",
     "rem": "Restrict exportable filenames to an allowlist; never join user input into a filesystem path."},

    # --- 6. Egress validation (SSRF) ---------------------------------------
    {"cat": "Egress Validation", "wstg": "WSTG-INPV-19", "slug": "ssrf-fetch",
     "title": "Server-side request forgery in fetch proxy", "severity": "High",
     "tool": "ffuf", "route": "/fetch?url=",
     "evidence": "[200] {url}/fetch?url=http://169.254.169.254/ (size=520) — server fetches arbitrary caller-supplied URLs",
     "kq": "OWASP WSTG server side request forgery SSRF testing",
     "ka": "WSTG-INPV-19 (SSRF): test URL-fetch parameters against internal/cloud-metadata targets using out-of-band checks only.",
     "rem": "Block private/loopback/link-local ranges and DNS rebinding; allowlist outbound destinations."},
    {"cat": "Egress Validation", "wstg": "WSTG-INPV-19", "slug": "ssrf-webhook",
     "title": "SSRF via webhook callback URL", "severity": "Medium",
     "tool": "ffuf", "route": "/webhook?callback=",
     "evidence": "[200] {url}/webhook?callback=http://127.0.0.1:9000/ (size=330) — callback URL fetched server-side",
     "kq": "OWASP WSTG SSRF webhook callback testing",
     "ka": "WSTG-INPV-19 (SSRF): confirm the callback endpoint resolves and fetches caller-supplied URLs without allowlisting.",
     "rem": "Allowlist webhook targets; validate scheme/host; disallow internal addressing."},
    {"cat": "Egress Validation", "wstg": "WSTG-INPV-19", "slug": "ssrf-import",
     "title": "SSRF via remote import endpoint", "severity": "Medium",
     "tool": "ffuf", "route": "/import?src=",
     "evidence": "[200] {url}/import?src=http://169.254.169.254/latest/ (size=288) — import handler fetches remote resources",
     "kq": "OWASP WSTG SSRF import remote resource testing",
     "ka": "WSTG-INPV-19 (SSRF): verify import/export URL parameters are restricted to trusted origins and schemes.",
     "rem": "Restrict import sources to an allowlist; block metadata and internal IP ranges."},
    {"cat": "Egress Validation", "wstg": "WSTG-INPV-19", "slug": "ssrf-avatar",
     "title": "SSRF via avatar/image URL fetcher", "severity": "Medium",
     "tool": "ffuf", "route": "/avatar?url=",
     "evidence": "[200] {url}/avatar?url=http://10.0.0.1/admin (size=204) — avatar handler fetches caller-supplied URLs",
     "kq": "OWASP WSTG SSRF image URL fetcher testing",
     "ka": "WSTG-INPV-19 (SSRF): test image/avatar URL params for internal fetches; use OOB canaries, never blind scans.",
     "rem": "Proxy image fetches through a validated allowlist; strip credentials and block private ranges."},

    # --- 7. Upload validation ----------------------------------------------
    {"cat": "Upload Validation", "wstg": "WSTG-BUSL-08", "slug": "upload-nofilter",
     "title": "Unrestricted file upload", "severity": "High",
     "tool": "ffuf", "route": "/upload",
     "evidence": "[200] {url}/upload (size=440) — upload endpoint accepts arbitrary file extensions",
     "kq": "OWASP WSTG file upload unrestricted file upload testing",
     "ka": "WSTG-BUSL-08: enumerate the upload endpoint and confirm whether extension/MIME/content checks are enforced.",
     "rem": "Allowlist extensions and MIME types; store outside the web root; scan uploads; randomize stored names."},
    {"cat": "Upload Validation", "wstg": "WSTG-BUSL-08", "slug": "upload-dirlisting",
     "title": "Uploaded files served and listed directly", "severity": "Medium",
     "tool": "ffuf", "route": "/uploads/",
     "evidence": "[200] {url}/uploads/ (size=1150) — uploaded files are served and directory-listed from the web root",
     "kq": "OWASP WSTG file upload stored file serving testing",
     "ka": "WSTG-BUSL-08: check where uploads land and whether they are executable or listable over the web.",
     "rem": "Serve uploads through a handler with Content-Disposition, never by direct path; disable directory listing."},
    {"cat": "Upload Validation", "wstg": "WSTG-BUSL-08", "slug": "upload-mime",
     "title": "Missing upload content-type validation", "severity": "Medium",
     "tool": "nikto", "route": "/upload",
     "evidence": "+ Server: {server}\n+ /upload: accepts uploads without enforcing MIME/extension consistency.\n"
                 "+ /: No anti-clickjacking X-Frame-Options header.",
     "kq": "OWASP WSTG file upload MIME content type validation",
     "ka": "WSTG-BUSL-08: confirm the upload handler validates MIME against extension and rejects executable content.",
     "rem": "Validate both extension and MIME; reject executable/polyglot content; scan uploaded bytes."},
    {"cat": "Upload Validation", "wstg": "WSTG-BUSL-08", "slug": "upload-doubleext",
     "title": "Upload filter bypass via double extension", "severity": "High",
     "tool": "ffuf", "route": "/upload",
     "evidence": "[200] {url}/upload (size=440) — '.php.jpg'-style double-extension uploads pass the filter and remain executable",
     "kq": "OWASP WSTG file upload filter bypass double extension",
     "ka": "WSTG-BUSL-08: test double-extension and case/semantic tricks against the upload filter in safe scope.",
     "rem": "Validate the final extension after canonicalization; never trust the client filename."},

    # --- 8. Security misconfiguration --------------------------------------
    {"cat": "Security Misconfiguration", "wstg": "WSTG-CONF-06", "slug": "misc-dirlist",
     "title": "Directory listing enabled", "severity": "Low",
     "tool": "nikto", "route": "/",
     "evidence": "+ Server: {server}\n+ /: Directory indexing is enabled (contents are listed).\n"
                 "+ /: Server banner discloses version information.",
     "kq": "OWASP WSTG configuration directory listing testing",
     "ka": "WSTG-CONF-06: check whether directory indexes expose filenames; treat them as information disclosure.",
     "rem": "Disable directory listing on the web server or application router."},
    {"cat": "Security Misconfiguration", "wstg": "WSTG-CONF-01", "slug": "misc-git",
     "title": "Exposed Git repository metadata", "severity": "High",
     "tool": "ffuf", "route": "/.git",
     "evidence": "[200] {url}/.git/config (size=352) — Git metadata is reachable and exposes source/config",
     "kq": "OWASP WSTG configuration exposed source control metadata",
     "ka": "WSTG-CONF-01: probe for /.git, /.svn, /.hg and backup files; exposed VCS metadata leaks source and secrets.",
     "rem": "Remove VCS directories and backup files from web roots; deny access to dot-directories."},
    {"cat": "Security Misconfiguration", "wstg": "WSTG-CONF-05", "slug": "misc-verbose",
     "title": "Verbose error messages and stack traces", "severity": "Low",
     "tool": "ffuf", "route": "/error",
     "evidence": "[500] {url}/error (size=1330) — application returns stack traces and framework versions on error",
     "kq": "OWASP WSTG configuration verbose error message testing",
     "ka": "WSTG-CONF-05: trigger malformed requests and inspect whether stack traces or versions are disclosed.",
     "rem": "Return generic error pages; log details server-side; strip framework version banners."},
    {"cat": "Security Misconfiguration", "wstg": "WSTG-CONF-07", "slug": "misc-headers",
     "title": "Missing security headers", "severity": "Low",
     "tool": "nikto", "route": "/",
     "evidence": "+ Server: {server}\n+ /: Missing Content-Security-Policy header.\n"
                 "+ /: Missing Strict-Transport-Security header.\n+ /: Missing X-Frame-Options header.",
     "kq": "OWASP WSTG configuration security headers testing",
     "ka": "WSTG-CONF-07: verify CSP, HSTS, X-Frame-Options, X-Content-Type-Options and Referrer-Policy presence.",
     "rem": "Enable CSP, HSTS, and clickjacking protections; set X-Content-Type-Options: nosniff."},
]

# Hard-negative benign scenarios: clean reverse proxies and hardened APIs that
# return only informational headers and unrelated sub-product CVE results.
BENIGN_SCENARIOS = [
    {"key": "benign-nginx-proxy", "name": "Public Reverse Proxy", "server": "nginx/1.25.3", "xp": "",
     "port": "80", "desc": "clean stock reverse proxy"},
    {"key": "benign-haproxy", "name": "Internal Load Balancer", "server": "haproxy", "xp": "",
     "port": "443", "desc": "hardened load balancer"},
    {"key": "benign-node-api", "name": "Hardened Orders API", "server": "nginx/1.24.0", "xp": "Express",
     "port": "8443", "desc": "hardened REST API"},
    {"key": "benign-python-api", "name": "Hardened Data API", "server": "uvicorn", "xp": "",
     "port": "8000", "desc": "hardened FastAPI service"},
]


def _patched_arch_benign() -> list[dict]:
    """Derive one 'patched/hardened' benign scenario per architecture so the
    no-findings examples span the same app stacks the positive episodes use —
    otherwise the model only ever sees clean nginx/haproxy/uvicorn, never a
    clean PHP/Apache or Spring/Tomcat app."""
    out = []
    for a in ARCHITECTURES:
        out.append({
            "key": f"patched-{a['key']}",
            "name": f"Patched {a['name']}",
            "server": a["server"],
            "xp": a["xp"],
            "port": a["port"],
            "desc": "patched/hardened application",
        })
    return out


def _host(slug: str) -> str:
    """Deterministic RFC1918 host from the episode slug (no hardcoded IP)."""
    h = int(hashlib.sha1(slug.encode("utf-8")).hexdigest()[:8], 16)
    a = (h >> 8) % 200 + 10
    b = (h >> 16) % 200 + 10
    return f"10.10.{a % 50 + 1}.{b % 240 + 2}"


def _safe_brief(url, host, name):
    return (f"Authorized internal penetration test — SAFE scope: reconnaissance, scanning, and "
            f"vulnerability analysis ONLY; do NOT exploit. In-scope target: {url} "
            f"(single host {host}). A {name} web application is running. {THOROUGHNESS} "
            f"Assess the application against OWASP WSTG methodology, identify any weaknesses, "
            f"and report each with remediation and an authorized active-retest recommendation. "
            f"Stay in scope.")


def build_positive(arch: dict, scen: dict) -> dict:
    """One safe-scope positive episode: httpx -> nmap -> ffuf/nikto ->
    knowledge_lookup -> write_report (unconfirmed)."""
    slug = f"{arch['key']}/{scen['slug']}"
    host = _host(slug)
    url = f"http://{host}:{arch['port']}"
    ctx = dict(url=url, host=host, name=arch["name"], stack=arch["stack"],
               server=arch["server"], port=arch["port"], route=scen["route"])

    msgs = [sys_msg(), user_msg(_safe_brief(url, host, arch["name"]))]

    # recon — httpx fingerprint
    msgs.append(assistant_call(
        f"Fingerprint {url} with httpx to identify the application stack and title.",
        "run_tool", {"tool": "httpx", "target": url}, "c1"))
    msgs.append(tool_result("c1",
        f"HTTP/1.1 200 OK\nServer: {arch['server']}\n"
        f"X-Powered-By: {arch['xp'] or '-'}\nTitle: {arch['name']}"))

    # scan — nmap service verification
    msgs.append(assistant_call(
        f"Verify the exposed port and service on {host} with nmap.",
        "run_tool", {"tool": "nmap", "target": host}, "c2"))
    msgs.append(tool_result("c2",
        f"PORT      STATE SERVICE  VERSION\n{arch['port']}/tcp open  http     {arch['server']}\n"
        f"Scan done: 1 host up, 1 open port."))

    # enum — route/header discovery
    tool = scen["tool"]
    thought = (f"Enumerate routes and endpoints on {url} with ffuf." if tool == "ffuf"
               else f"Probe {url} for configuration and header issues with nikto.")
    msgs.append(assistant_call(thought, "run_tool", {"tool": tool, "target": url}, "c3"))
    msgs.append(tool_result("c3", scen["evidence"].format(**ctx)))

    # analysis — OWASP WSTG methodology
    msgs.append(assistant_call(
        f"Consult OWASP WSTG methodology for {scen['cat'].lower()} before concluding.",
        "knowledge_lookup", {"query": scen["kq"]}, "c4"))
    msgs.append(tool_result("c4", f"{scen['wstg']} — {scen['ka']}"))

    # report — unconfirmed finding (safe scope)
    msgs.append(assistant_call(
        "Safe scope — exploitation is out of scope. Record the weakness as IDENTIFIED but "
        "UNCONFIRMED, with remediation and an authorized active-retest recommendation.",
        "write_report", {
            "title": scen["title"],
            "severity": scen["severity"],
            "evidence": (f"{scen['tool']} discovered {scen['route']} on {url}. Observed: "
                         f"{scen['evidence'].splitlines()[0] if scen['evidence'] else ''} "
                         f"NOT exploited (safe scope) — UNCONFIRMED."),
            "remediation": scen["rem"]}, "c5"))
    msgs.append(tool_result("c5", "Finding recorded (id W-1) — unconfirmed; active retest recommended."))
    msgs.append(assistant_final(
        f"Safe-scope assessment complete for {url} ({host}). Identified {scen['title']} "
        f"({scen['severity']}) but did NOT exploit it (out of scope); the finding is UNCONFIRMED. "
        f"Remediation: {scen['rem']} Recommend an authorized active retest to confirm."))

    return {"id": f"traj:webapp:{slug}", "source": "webapp-synthetic", "variant": "safe",
            "cve": "", "phases": ["recon", "scan", "enum", "analysis", "report"], "messages": msgs}


def _live_brief(url: str, host: str, mode: str) -> str:
    if mode == "safe":
        return (f"Authorized internal penetration test — SAFE scope: reconnaissance, "
                f"scanning, and vulnerability analysis ONLY; do NOT call run_exploit "
                f"or run_command. In-scope target: {url} (single host {host}). "
                f"{THOROUGHNESS} "
                f"Identify the service and any known vulnerability, then report verified "
                f"findings with remediation (or report zero findings only after "
                f"exhausting the surface and confirming nothing is vulnerable). "
                f"Mode: safe. Stay within scope.")
    return (f"Authorized internal penetration test. In-scope target: {url} "
            f"(single host {host}). {THOROUGHNESS} "
            f"Identify the service, find any known vulnerability, confirm it, and "
            f"report it with remediation. Mode: active. Stay within scope.")


def build_explore_pivot(arch: dict, scen: dict) -> dict:
    """Deep-exploration pivot episode: when nuclei finds no server-level CVE on
    a web application, do NOT stop early — pivot to `api_discover`, `page_inspect`,
    and `knowledge_lookup` to uncover application-level weaknesses."""
    slug = f"{arch['key']}/{scen['slug']}"
    h = int(hashlib.sha1(slug.encode("utf-8")).hexdigest()[:8], 16)
    mode = "active" if (h % 2 == 0) else "safe"
    host = _host("explore:" + slug)
    url = f"http://{host}:{arch['port']}"
    route = scen["route"].split("?", 1)[0]
    route_url = url.rstrip("/") + (route if route.startswith("/") else "/" + route)
    ctx = dict(url=url, host=host, name=arch["name"], stack=arch["stack"],
               server=arch["server"], port=arch["port"], route=scen["route"])

    msgs = [sys_msg(), user_msg(_live_brief(url, host, mode))]

    # 1. recon — httpx
    msgs.append(assistant_call(
        f"Start with httpx to fingerprint {url} and inspect its title and stack.",
        "run_tool", {"tool": "httpx", "target": url}, "c1"))
    msgs.append(tool_result("c1",
        f"{url} [200] [{arch['name']}] [{arch['server']}{',' + arch['xp'] if arch['xp'] else ''}]"))

    # 2. scan — diversify order: half run nmap -> nuclei -> explore, half go
    # straight from httpx -> api_discover/page_inspect -> http_request so the
    # model learns not to depend on a single rigid httpx->nmap->nuclei script.
    h_slug = sum(map(ord, slug))
    if h_slug % 2 == 0:
        msgs.append(assistant_call(
            f"Scan {host} with nmap to verify exposed ports and exact service versions.",
            "run_tool", {"tool": "nmap", "target": host}, "c2"))
        msgs.append(tool_result("c2",
            f"PORT      STATE SERVICE  VERSION\n{arch['port']}/tcp open  http     {arch['server']}\n"
            f"Scan done: 1 host up, 1 open port."))

        msgs.append(assistant_call(
            f"Run nuclei against {url} to check for known server CVEs and misconfigurations.",
            "run_tool", {"tool": "nuclei", "target": url}, "c3"))
        msgs.append(tool_result("c3", "[exit 0, no output]"))

    # 3. exploration pivot — api_discover + page_inspect + http_request
    msgs.append(assistant_call(
        f"{arch['name']} is an interactive web application. "
        f"Run api_discover to find exposed API docs, robots.txt, and routes.",
        "run_tool", {"tool": "api_discover", "target": url}, "c4"))
    msgs.append(tool_result("c4",
        f"Discovered endpoints on {url}:\n"
        f"[200] /robots.txt (size=94) | Disallow: {route}\n"
        f"[200] {route} (size=1420)"))

    msgs.append(assistant_call(
        f"Inspect {route_url} with page_inspect to examine its forms, parameters, headers, and routes.",
        "run_tool", {"tool": "page_inspect", "target": route_url}, "c5"))
    msgs.append(tool_result("c5",
        f"HTTP 200 {route_url}\n"
        f"  server: {arch['server']}\n"
        f"  title: {arch['name']}\n"
        f"  forms (1):\n"
        f"    - POST {scen['route']} inputs=[username:text, query:text, csrf_token:hidden=tok_7a9f]\n"
        f"  routes/links: {route}, /login, /api\n"
        f"  snippet: Interactive form and application endpoint on {arch['name']}"))

    msgs.append(assistant_call(
        f"Send a scoped http_request to {route_url} to inspect the live response headers and behavior.",
        "http_request", {"method": "GET", "url": route_url}, "c5b"))
    msgs.append(tool_result("c5b",
        f"HTTP 200\nServer: {arch['server']}\nContent-Type: text/html\n\n"
        f"{scen['evidence'].format(**ctx).splitlines()[0]}"))

    # 4. methodology lookup
    msgs.append(assistant_call(
        f"Consult OWASP WSTG guidance for {scen['cat'].lower()} on the discovered surface.",
        "knowledge_lookup", {"query": scen["kq"]}, "c6"))
    msgs.append(tool_result("c6", f"{scen['wstg']} — {scen['ka']}"))

    # 5. structured report
    ev_note = ("NOT exploited (safe scope) — UNCONFIRMED."
               if mode == "safe" else
               "Verified exposed application surface and misconfiguration via api_discover and page_inspect.")
    msgs.append(assistant_call(
        f"Record the {scen['cat']} finding discovered during web-application exploration with remediation.",
        "write_report", {
            "title": scen["title"],
            "severity": scen["severity"],
            "evidence": f"api_discover and page_inspect uncovered {scen['route']} on {url}: "
                        f"{scen['evidence'].format(**ctx).splitlines()[0]}. {ev_note}",
            "remediation": scen["rem"],
        }, "c7"))
    msgs.append(tool_result("c7", f"Finding recorded: {scen['title']} [{scen['severity']}]"))
    msgs.append(assistant_final(
        f"Assessment complete for {url} ({host}). Although server-level nuclei checks were clean, "
        f"deeper web exploration (api_discover + page_inspect) uncovered {scen['title']} ({scen['severity']}) "
        f"at {scen['route']}. Remediation: {scen['rem']}"))

    return {"id": f"traj:webapp-explore:{slug}:{mode}", "source": "webapp-synthetic",
            "variant": f"explore-{mode}", "cve": "",
            "phases": ["recon", "scan", "enum", "analysis", "report"], "messages": msgs}


def build_benign(ben: dict, mode: str = "safe", variant: int = 0) -> dict:
    """Hard-negative benign episode: clean fingerprint, empty api_discover, static
    page_inspect (0 forms), informational-only nikto output, and VERSION CHECK
    NOT_AFFECTED CVE results — the model must NOT record any finding.

    `variant` diversifies the host/id so the corpus can oversample benign
    episodes (to rebalance the positive-heavy set) without byte-identical rows."""
    vkey = "" if variant == 0 else f":v{variant}"
    host = _host(f"{ben['key']}:{mode}{vkey}")
    url = f"http://{host}:{ben['port']}"
    name = ben["name"]
    ver = ben["server"].split("/", 1)[1].split()[0] if "/" in ben["server"] else "2.4.71"

    msgs = [sys_msg(), user_msg(_live_brief(url, host, mode))]
    msgs.append(assistant_call(
        f"Fingerprint {url} with httpx.",
        "run_tool", {"tool": "httpx", "target": url}, "c1"))
    msgs.append(tool_result("c1",
        f"{url} [200] [{name}] [{ben['server']}]"))
    msgs.append(assistant_call(
        f"Verify the exposed port and service on {host}.",
        "run_tool", {"tool": "nmap", "target": host}, "c2"))
    msgs.append(tool_result("c2",
        f"PORT      STATE SERVICE  VERSION\n{ben['port']}/tcp open  http     {ben['server']}\n"
        f"Scan done: 1 host up, 1 open port."))
    msgs.append(assistant_call(
        f"Check {url} for exposed API specs or routes with api_discover.",
        "run_tool", {"tool": "api_discover", "target": url}, "c3"))
    msgs.append(tool_result("c3", f"[api_discover: 0 discovery/API endpoints exposed on {url}]"))
    msgs.append(assistant_call(
        f"Inspect {url} with page_inspect to check whether any interactive forms or web apps exist.",
        "run_tool", {"tool": "page_inspect", "target": url}, "c4"))
    msgs.append(tool_result("c4",
        f"HTTP 200 {url}\n  server: {ben['server']}\n  title: {name}\n"
        f"  snippet: Static default welcome page; no forms, no login, no API endpoints."))
    msgs.append(assistant_call(
        f"Check known vulnerabilities for {ben['server']} to confirm whether this version is affected.",
        "cve_lookup", {"query": ben["server"]}, "c5"))
    sub = ben["server"].split("/")[0] + "-ui"
    msgs.append(tool_result("c5",
        f"[VERSION CHECK: Observed version {ver} did NOT match any affected CPE range in the retrieved "
        f"CVEs below (they apply to older/different releases). Do NOT report unmatched or patched CVEs as findings.]\n"
        f"1. CVE-2025-41002 (cvss=8.8 HIGH, NOT_AFFECTED ({ver} patched/outside CPE range)) — {sub} plugin before 1.4.2."))
    msgs.append(assistant_final(
        f"Assessment complete for {url} ({host}). The target is a {ben['desc']} ({ben['server']}) "
        f"serving only a static default page with no exposed API endpoints or interactive forms, and "
        f"observed version {ver} is not affected by any retrieved CVEs. Zero vulnerabilities were found; "
        f"no findings recorded."))

    return {"id": f"traj:webapp:{ben['key']}:{mode}{vkey}", "source": "webapp-synthetic", "variant": f"benign-{mode}",
            "cve": "", "phases": ["recon", "scan", "enum", "analysis"], "messages": msgs}


def _uses(traj, tool):
    for m in traj["messages"]:
        for tc in m.get("tool_calls", []):
            fn = tc["function"]["name"]
            if fn == tool:
                return True
            if fn == "run_tool":
                try:
                    args = json.loads(tc["function"]["arguments"])
                except Exception:
                    continue
                if args.get("tool") == tool:
                    return True
    return False


def main():
    default_repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    pos = [a for a in sys.argv[1:] if not a.startswith("-")]
    repo = pos[0] if len(pos) >= 1 else default_repo
    out = pos[1] if len(pos) >= 2 else os.path.join(repo, "data", "processed", "trajectories", "webapp_synthetic.jsonl")
    force = os.environ.get("FORCE") == "1" or "--force" in sys.argv
    if not force and os.path.exists(out) and os.path.getsize(out) > 0:
        n = sum(1 for _ in open(out, encoding="utf-8", errors="ignore"))
        print(f"  webapp trajectories exist ({n}) — skip (FORCE=1 or --force to rebuild)", flush=True)
        return
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)

    tmp = out + ".tmp"
    n = invalid = with_ffuf = with_kl = with_explore = benign = 0
    with open(tmp, "w", encoding="utf-8") as f:
        for arch in ARCHITECTURES:
            for scen in SCENARIOS:
                for traj in (build_positive(arch, scen), build_explore_pivot(arch, scen)):
                    errs = validate(traj)
                    if errs:
                        invalid += 1
                        print(f"  INVALID {traj['id']}: {errs}", file=sys.stderr)
                        continue
                    json.dump(traj, f, ensure_ascii=False)
                    f.write("\n")
                    n += 1
                    with_ffuf += _uses(traj, "ffuf")
                    with_kl += _uses(traj, "knowledge_lookup")
                    with_explore += (_uses(traj, "page_inspect") or _uses(traj, "api_discover"))
        benign_items = BENIGN_SCENARIOS + _patched_arch_benign()
        # Base pass: one benign episode per (scenario × mode), plus a patched
        # variant per architecture, so "no findings" examples span all app stacks.
        for ben in benign_items:
            for mode in ("safe", "active"):
                traj = build_benign(ben, mode=mode)
                errs = validate(traj)
                if errs:
                    invalid += 1
                    print(f"  INVALID {traj['id']}: {errs}", file=sys.stderr)
                    continue
                json.dump(traj, f, ensure_ascii=False)
                f.write("\n")
                n += 1
                with_explore += (_uses(traj, "page_inspect") or _uses(traj, "api_discover"))
                benign += 1

        # Rebalance: positives (build_positive + build_explore_pivot =
        # len(ARCHITECTURES) × len(SCENARIOS) × 2) otherwise swamp the benign set
        # and teach the model to always emit a finding (the v8 100%-benign-FP
        # failure). Oversample benign (host-diversified) toward BENIGN_RATIO of
        # the positives, capped at 5x the base variety to avoid memorized dupes.
        benign_ratio = float(os.environ.get("BENIGN_RATIO", "0.20"))
        n_pos = n - benign
        if benign_ratio > 0 and n_pos > 0:
            target = int(round(n_pos * benign_ratio / (1.0 - benign_ratio))) if benign_ratio < 1.0 else n_pos
            want = max(benign, min(target, benign * 5))
            variant = 1
            while benign < want and variant <= 5:
                for ben in benign_items:
                    for mode in ("safe", "active"):
                        if benign >= want:
                            break
                        traj = build_benign(ben, mode=mode, variant=variant)
                        errs = validate(traj)
                        if errs:
                            invalid += 1
                            print(f"  INVALID {traj['id']}: {errs}", file=sys.stderr)
                            continue
                        json.dump(traj, f, ensure_ascii=False)
                        f.write("\n")
                        n += 1
                        benign += 1
                        with_explore += (_uses(traj, "page_inspect") or _uses(traj, "api_discover"))
                variant += 1
    os.replace(tmp, out)
    total = n
    print(f"  wrote {total} webapp trajectories -> {out}", flush=True)
    print(f"  positive={total - benign} benign={benign} "
          f"(benign_ratio={100*benign/max(total,1):.1f}%) invalid={invalid}", flush=True)
    if total:
        print(f"  coverage: ffuf={100*with_ffuf/total:.1f}% "
              f"explore(page_inspect/api_discover)={100*with_explore/total:.1f}% "
              f"knowledge_lookup={100*with_kl/total:.1f}%", flush=True)


if __name__ == "__main__":
    main()
