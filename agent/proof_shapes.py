#!/usr/bin/env python3
"""Verified Pentest Pipeline — Per-kind Tier-2 proof-shapes.

Design invariants:
  * Every target-reaching probe enforces `AgentContext.scope_url` / `scope_host`
    before making any request; off-scope targets return signal=None ("off-scope").
  * Active probes (`oob_callback`, `auth_attempt`) are strictly gated behind
    `ctx.mode == "active"`; in safe mode they return signal=None ("safe-mode").
  * Content/misconfig verification uses a CODE-OWNED signature registry
    (`CONTENT_SIGNATURES`) so the model cannot self-confirm using generic strings
    like "html" or "200".
  * `tls_observe` NEVER accepts a model-supplied cipher string from `params`;
    it performs a real TLS handshake (or an explicitly injected `handshake_fn`
    callback in unit tests).
  * `oob_callback` requires `AGENT_OOB_HOST` configured; unset -> inconclusive.
"""
import re
import socket
import ssl

import candidates as C
import dispatch
import verify as V

SHAPE_OOB_CALLBACK = "oob_callback"
SHAPE_CONTENT_RETRIEVAL = "content_retrieval"
SHAPE_TLS_OBSERVE = "tls_observe"
SHAPE_AUTH_ATTEMPT = "auth_attempt"

# Code-owned hard signatures for endpoint / misconfig confirmation.
# Each entry requires specific structural markers that generic 200/404 pages lack.
CONTENT_SIGNATURES: dict[str, list[re.Pattern]] = {
    "git_config": [re.compile(r"\[core\]"), re.compile(r"repositoryformatversion\s*=", re.IGNORECASE)],
    "env_file": [re.compile(r"(?m)^(?:DB_PASSWORD|APP_KEY|AWS_SECRET_ACCESS_KEY|SECRET_KEY|DATABASE_URL)\s*=\s*\S+")],
    "etc_passwd": [re.compile(r"(?m)^root:[^:]*:0:0:")],
    "actuator_env": [re.compile(r'"activeProfiles"|"propertySources"')],
    "phpinfo": [re.compile(r"PHP Version", re.IGNORECASE), re.compile(r"System\s*</td|Configuration", re.IGNORECASE)],
    "directory_listing": [re.compile(r"Index of /", re.IGNORECASE), re.compile(r"Parent Directory|<a href=", re.IGNORECASE)],
    "server_status": [re.compile(r"Apache Server Status", re.IGNORECASE), re.compile(r"Server Version:", re.IGNORECASE)],
    "swagger_api": [re.compile(r'"openapi"\s*:|"swagger"\s*:'), re.compile(r'"paths"\s*:')],
    "cors_wildcard": [
        re.compile(r"access-control-allow-origin:\s*\*", re.IGNORECASE),
        re.compile(r"access-control-allow-credentials:\s*true", re.IGNORECASE),
    ],
}

# Generic boilerplate tokens a model must never use as a free-text `expect` proof
_FORBIDDEN_EXPECT = frozenset({
    "html", "body", "head", "title", "http", "200", "ok", "error", "page",
    "login", "welcome", "nginx", "apache", "server", "content", "index", "true", "false",
})

_WEAK_TLS_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1")
_WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ANON", "ADH", "AECDH")


def proof_shape_for(cand: C.Candidate) -> str:
    """Map candidate kind to its default Tier-2 proof-shape name."""
    if cand.proof_shape:
        return cand.proof_shape
    return {
        C.KIND_CVE: SHAPE_OOB_CALLBACK,
        C.KIND_ENDPOINT: SHAPE_CONTENT_RETRIEVAL,
        C.KIND_MISCONFIG: SHAPE_CONTENT_RETRIEVAL,
        C.KIND_TLS: SHAPE_TLS_OBSERVE,
        C.KIND_DEFAULT_CRED: SHAPE_AUTH_ATTEMPT,
    }.get(cand.kind, SHAPE_CONTENT_RETRIEVAL)


def _default_fetch(ctx: dispatch.AgentContext):
    def _fetch(url: str, method: str = "GET", headers: dict | None = None, body: str | None = None) -> str:
        spec = {"method": method, "url": url, "headers": headers or {}, "body": body}
        return dispatch._exec_http_spec(spec, ctx)
    return _fetch


def _default_tls_handshake(host: str, port: int, timeout: int = 10) -> tuple[str, str]:
    """Perform a real TLS handshake and return (protocol_version, cipher_name)."""
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ssl_ctx.wrap_socket(sock, server_hostname=host) as ssock:
            proto = ssock.version() or ""
            c = ssock.cipher()
            cipher_name = c[0] if c else ""
            return proto, cipher_name


def _infer_signature_id(cand: C.Candidate, url: str) -> str | None:
    blob = f"{cand.title} {cand.provenance} {url}".lower()
    if ".git/config" in blob or "git-config" in blob:
        return "git_config"
    if "/.env" in blob or "env-file" in blob:
        return "env_file"
    if "passwd" in blob:
        return "etc_passwd"
    if "actuator" in blob:
        return "actuator_env"
    if "phpinfo" in blob:
        return "phpinfo"
    if "server-status" in blob:
        return "server_status"
    if "swagger" in blob or "openapi" in blob:
        return "swagger_api"
    if "cors" in blob:
        return "cors_wildcard"
    if "listing" in blob or "dir-listing" in blob:
        return "directory_listing"
    return None


_FETCH_ERROR_PREFIXES = (
    "[refused:", "[error", "[timeout", "[http error", "[network error",
    "[fetch", "[no output", "[tool not installed", "[run_", "[unknown tool",
)


def _is_fetch_error(resp: str) -> bool:
    if not resp:
        return True
    low = resp.lstrip().lower()
    return any(low.startswith(p) for p in _FETCH_ERROR_PREFIXES)


def _run_content_retrieval(cand: C.Candidate, ctx: dispatch.AgentContext, params: dict, fetch) -> dict:
    raw_url = (params.get("url") or cand.enrichment.get("url") or "").strip()
    scoped = ctx.scope_url(raw_url)
    if scoped is None:
        return {"signal": None, "artifact": "", "reason": "off-scope"}

    sig_id = (params.get("signature") or "").strip() or _infer_signature_id(cand, scoped)
    expect = (params.get("expect") or "").strip()

    # Validate signature or constrained custom expect before issuing network I/O
    patterns = CONTENT_SIGNATURES.get(sig_id) if sig_id else None
    if patterns is None:
        if not expect or len(expect) < 6 or expect.lower().strip("<>[]() ") in _FORBIDDEN_EXPECT:
            return {"signal": None, "artifact": "", "reason": "no-valid-signature"}

    resp = fetch(scoped, method="GET")
    if _is_fetch_error(resp):
        return {"signal": None, "artifact": "", "reason": f"fetch-failed: {(resp or '')[:120]}"}

    if patterns is not None:
        if all(p.search(resp) for p in patterns):
            snippet = " ".join(resp.split())[:300]
            return {"signal": "observed", "artifact": snippet, "reason": f"matched signature '{sig_id}'"}
        return {"signal": "absent", "artifact": "", "reason": f"signature '{sig_id}' not present"}

    # Constrained non-generic expect fallback
    if expect in resp:
        snippet = " ".join(resp.split())[:300]
        return {"signal": "observed", "artifact": snippet, "reason": f"matched expected marker '{expect[:40]}'"}
    return {"signal": "absent", "artifact": "", "reason": "expected marker not present"}


def _run_oob_callback(cand: C.Candidate, ctx: dispatch.AgentContext, params: dict, fetch, oob) -> dict:
    if ctx.mode != "active":
        return {"signal": None, "artifact": "", "reason": "safe-mode"}
    raw_url = (params.get("url") or cand.enrichment.get("url") or "").strip()
    scoped = ctx.scope_url(raw_url)
    if scoped is None:
        return {"signal": None, "artifact": "", "reason": "off-scope"}

    probe_fn = (oob or {}).get("probe") or V.oob_probe
    confirm_fn = (oob or {}).get("confirmed") or V.oob_confirmed
    host_configured = bool((oob and oob.get("probe")) or V._oob_host())
    if not host_configured:
        return {"signal": None, "artifact": "", "reason": "oob-unconfigured"}

    fake_finding = {"title": cand.title, "evidence": scoped}
    pr = probe_fn(fake_finding)
    if not pr:
        return {"signal": None, "artifact": "", "reason": "no-oob-probe-fit"}
    probe_url, token = pr
    scoped_probe = ctx.scope_url(probe_url)
    if scoped_probe is None:
        return {"signal": None, "artifact": "", "reason": "off-scope"}

    # Dual signal: OOB callback + in-band computed expression when available
    fetch(scoped_probe, method="GET")
    got_cb = bool(confirm_fn(token))
    if not got_cb:
        return {"signal": "absent", "artifact": "", "reason": "no OOB callback observed"}

    # Check in-band execution signal if probe supports it (prevents URL-fetcher FP)
    inband = V.rce_probe(fake_finding)
    if inband:
        ib_url, expected = inband
        ib_scoped = ctx.scope_url(ib_url)
        if ib_scoped:
            ib_resp = fetch(ib_scoped, method="GET")
            if not V.inband_rce_signal(ib_scoped, expected, ib_resp):
                return {"signal": None, "artifact": "", "reason": "oob-callback-without-exec-signal"}

    return {"signal": "hard", "artifact": f"OOB callback token {token} confirmed at sink", "reason": "oob-confirmed"}


def _run_tls_observe(cand: C.Candidate, ctx: dispatch.AgentContext, params: dict, handshake_fn=None) -> dict:
    raw_host = (params.get("host") or cand.enrichment.get("host") or cand.target or "").strip()
    host = ctx.scope_host(raw_host)
    if host is None:
        return {"signal": None, "artifact": "", "reason": "off-scope"}
    port = int(params.get("port") or cand.port or cand.enrichment.get("port") or 443)
    hs = handshake_fn or _default_tls_handshake
    try:
        proto, cipher = hs(host, port)
    except Exception as e:
        return {"signal": None, "artifact": "", "reason": f"tls-handshake-failed: {e}"}

    if not proto and not cipher:
        return {"signal": None, "artifact": "", "reason": "tls-no-handshake-data"}

    weak_proto = proto in _WEAK_TLS_PROTOCOLS
    weak_cipher = any(tok in (cipher or "").upper() for tok in _WEAK_CIPHER_TOKENS)
    artifact = f"TLS handshake {host}:{port} negotiated protocol={proto} cipher={cipher}"
    if weak_proto or weak_cipher:
        return {"signal": "observed", "artifact": artifact, "reason": "weak TLS protocol or cipher negotiated"}
    return {"signal": "absent", "artifact": artifact, "reason": "strong TLS protocol and cipher negotiated"}


def _run_auth_attempt(cand: C.Candidate, ctx: dispatch.AgentContext, params: dict, fetch) -> dict:
    if ctx.mode != "active":
        return {"signal": None, "artifact": "", "reason": "safe-mode"}
    raw_url = (params.get("url") or cand.enrichment.get("url") or "").strip()
    scoped = ctx.scope_url(raw_url)
    if scoped is None:
        return {"signal": None, "artifact": "", "reason": "off-scope"}

    username = str(params.get("username") or "").strip()
    password = str(params.get("password") or "").strip()
    if not username:
        return {"signal": None, "artifact": "", "reason": "missing-credentials"}

    user_field = str(params.get("user_field") or "username")
    pass_field = str(params.get("pass_field") or "password")
    hdrs = {"Content-Type": "application/x-www-form-urlencoded"}

    # Differential baseline with guaranteed-invalid credentials to defeat soft-200 login pages
    bad_body = f"{user_field}=__invalid_probe_user__&{pass_field}=__invalid_probe_pass_99182__"
    base_resp = fetch(scoped, method="POST", headers=hdrs, body=bad_body) or ""
    if base_resp.startswith("["):
        return {"signal": None, "artifact": "", "reason": f"auth-baseline-failed: {base_resp[:120]}"}

    cand_body = f"{user_field}={username}&{pass_field}={password}"
    resp = fetch(scoped, method="POST", headers=hdrs, body=cand_body) or ""
    if resp.startswith("["):
        return {"signal": None, "artifact": "", "reason": f"auth-fetch-failed: {resp[:120]}"}

    # Require concrete authentication signal NOT present in the invalid baseline:
    # either a session redirect (HTTP 302/303) + Set-Cookie or explicit authenticated state diff.
    got_redirect = bool(re.match(r"^HTTP 30[1237]\b", resp)) and not bool(re.match(r"^HTTP 30[1237]\b", base_resp))
    got_cookie = ("set-cookie:" in resp.lower()) and ("set-cookie:" not in base_resp.lower())
    deny_words = ("invalid", "incorrect", "failed", "unauthorized", "wrong password")
    has_deny = any(w in resp.lower() for w in deny_words)
    if (got_redirect or got_cookie) and not has_deny:
        return {
            "signal": "observed",
            "artifact": f"Authenticated response diff on {scoped} with user '{username}': {resp.splitlines()[0][:120]}",
            "reason": "auth-response-diff",
        }
    return {"signal": "absent", "artifact": "", "reason": "credentials rejected (matched invalid baseline)"}


def run_proof_shape(
    cand: C.Candidate,
    ctx: dispatch.AgentContext,
    params: dict | None = None,
    fetch=None,
    oob: dict | None = None,
    handshake_fn=None,
) -> dict:
    """Execute the appropriate Tier-2 proof-shape for `cand`."""
    params = dict(params or {})
    fetch_fn = fetch or _default_fetch(ctx)
    shape = proof_shape_for(cand)
    if shape == SHAPE_CONTENT_RETRIEVAL:
        return _run_content_retrieval(cand, ctx, params, fetch_fn)
    if shape == SHAPE_OOB_CALLBACK:
        return _run_oob_callback(cand, ctx, params, fetch_fn, oob)
    if shape == SHAPE_TLS_OBSERVE:
        return _run_tls_observe(cand, ctx, params, handshake_fn=handshake_fn)
    if shape == SHAPE_AUTH_ATTEMPT:
        return _run_auth_attempt(cand, ctx, params, fetch_fn)
    return {"signal": None, "artifact": "", "reason": f"unknown-proof-shape:{shape}"}
