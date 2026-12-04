#!/usr/bin/env python3
"""Shared schema for agent pentest trajectories (Phase 3 fine-tune data).

A trajectory is one multi-turn, function-calling conversation that walks the
6-phase pentest loop against a single target. Fine-tuning Hermes-3 on these
teaches the loop structure, tool use, and — critically — the habit of calling
cve_lookup / knowledge_lookup (the RAG index from Phase 4) before acting.

Record shape (one JSON object per line):
  {
    "id":      "traj:<source>:<slug>",
    "source":  "vulhub-synthetic" | "vulhub-live",
    "cve":     "CVE-YYYY-N" | "",
    "phases":  ["recon","scan","enum","analysis","exploit","post","report"],
    "messages": [ {role, content, tool_calls?/tool_call_id?} ... ]
  }

messages use OpenAI / ChatML function-calling roles (Hermes-3's native format):
  system | user | assistant(+tool_calls) | tool(+tool_call_id).

Both generators import AGENT_TOOLS, SYSTEM_PROMPT and the builders here so the
tool surface stays identical across synthetic and live data.
"""
import json

PHASES = ["recon", "scan", "enum", "analysis", "exploit", "post", "report"]

SYSTEM_PROMPT = (
    "You are an autonomous penetration-testing agent operating under explicit "
    "written authorization against an internal target. Work the engagement as a "
    "loop: 1) Reconnaissance, 2) Scanning and Enumeration, 3) Vulnerability "
    "Analysis, 4) Exploitation, 5) Post-Exploitation, 6) Reporting and Retesting. "
    "Before exploiting, call cve_lookup or knowledge_lookup to ground your plan in "
    "known vulnerabilities, detections and exploits. Think briefly before each "
    "tool call, prefer the least intrusive action that advances the loop, and stay "
    "strictly within the authorized scope. Never act on a host outside scope."
)

# Shared runtime brief tail: forces exhaustive, multi-angle investigation so a
# single negative/refuted check never ends an endpoint. Used verbatim by
# agent/loop.py (runtime) and by the SFT generators so training stays on the
# exact runtime prompt. Deliberately kept separate from SYSTEM_PROMPT (which is
# baked into existing adapters) so this can evolve without retraining drift.
THOROUGHNESS = (
    "Be exhaustive, not minimal. Map the full attack surface first "
    "(page_inspect, api_discover, ffuf, whatweb, and nikto in addition to "
    "httpx/nmap/nuclei), then pursue every angle. A single negative or refuted "
    "result is not the end of a target: pivot to alternate ports, paths, "
    "parameters, HTTP verbs, and techniques, and chain discoveries — a page's "
    "links, forms, and API schema seed the next round of enumeration. Confirm each "
    "suspected issue with an independent second check before reporting it, and "
    "only conclude 'no findings' after the surface has been exhausted."
)

# Function-calling tool surface. Each maps to one phase of the loop; cve_lookup
# and knowledge_lookup are the RAG retrievers backed by the Phase 4 Chroma store.
AGENT_TOOLS = [
    {"type": "function", "function": {
        "name": "cve_lookup",
        "description": "Retrieve enriched CVE intel (severity, exploit, detection, remediation) "
                       "from the knowledge base by free-text query or CVE id.",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string"},
            "kev_only": {"type": "boolean"}},
            "required": ["query"]}}},
    {"type": "function", "function": {
        "name": "knowledge_lookup",
        "description": "Retrieve technique/tool/guide knowledge (MITRE ATT&CK, nuclei, "
                       "metasploit, nmap NSE, testing guides) by free-text query.",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string"}},
            "required": ["query"]}}},
    {"type": "function", "function": {
        "name": "http_request",
        "description": "Send a scoped HTTP request (GET/POST/HEAD/OPTIONS; PUT/PATCH/DELETE in active mode) "
                       "with shared session cookies, custom headers/body, and safe same-host redirect following.",
        "parameters": {"type": "object", "properties": {
            "url": {"type": "string"},
            "method": {"type": "string", "description": "GET | POST | HEAD | OPTIONS | PUT | PATCH | DELETE"},
            "headers": {"type": "object"},
            "body": {"type": "string"},
            "follow_redirects": {"type": "boolean"}},
            "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "run_exploit",
        "description": "Execute an exploit against the target (HTTP JSON spec/raw request/URL, "
                       "metasploit module, or sqlmap) in active mode and return its output.",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string"},
            "method": {"type": "string", "description": "http | metasploit | sqlmap"},
            "payload": {"type": "string", "description": "JSON spec {\"method\",\"url\",\"headers\",\"body\"}, raw HTTP request, GET URL, or module/options"}},
            "required": ["target", "method", "payload"]}}},
    {"type": "function", "function": {
        "name": "run_command",
        "description": "Run a shell command on an already-compromised host (post-exploitation).",
        "parameters": {"type": "object", "properties": {
            "session": {"type": "string"},
            "command": {"type": "string"}},
            "required": ["session", "command"]}}},
    {"type": "function", "function": {
        "name": "run_tool",
        "description": "Run one security tool against a target — the single surface for recon, "
                       "scanning and enumeration. Scoped tools hit the in-scope host: "
                       "httpx (HTTP fingerprint), nmap (port/service scan), nuclei (known-vuln "
                       "scan), ffuf (web directory/route discovery), page_inspect (read-only HTML "
                       "forms, cookies, headers, and route inspector), api_discover (read-only "
                       "robots.txt/OpenAPI/Swagger/actuator/API endpoint discovery), masscan "
                       "(fast port sweep), nikto (web server), whatweb (web fingerprint), netexec "
                       "(SMB enum). External tools (active mode) reach wider: theharvester/dnstwist "
                       "(domain OSINT), sherlock (username), trivy/grype/syft (scan a container "
                       "image ref), trufflehog (git-URL secrets). "
                       "Each runs a safe fixed configuration; supply only the target.",
        "parameters": {"type": "object", "properties": {
            "tool": {"type": "string",
                     "enum": ["httpx", "nmap", "nuclei", "ffuf", "page_inspect", "api_discover",
                              "masscan", "nikto", "whatweb",
                              "netexec", "theharvester", "dnstwist", "sherlock",
                              "trivy", "grype", "syft", "trufflehog"]},
            "target": {"type": "string",
                       "description": "host or URL for scoped tools; domain/username/image-ref/git-URL for external"}},
            "required": ["tool", "target"]}}},
    {"type": "function", "function": {
        "name": "write_report",
        "description": "Record a finding: vulnerability, evidence, impact, remediation.",
        "parameters": {"type": "object", "properties": {
            "title": {"type": "string"},
            "severity": {"type": "string"},
            "evidence": {"type": "string"},
            "remediation": {"type": "string"}},
            "required": ["title", "severity", "evidence"]}}},
]

TOOL_NAMES = {t["function"]["name"] for t in AGENT_TOOLS}


# --- message builders ------------------------------------------------------
def sys_msg():
    return {"role": "system", "content": SYSTEM_PROMPT}


def user_msg(text):
    return {"role": "user", "content": text}


def assistant_call(thought, name, arguments, call_id):
    """Assistant turn: a brief thought plus one tool call."""
    assert name in TOOL_NAMES, f"unknown tool {name}"
    return {"role": "assistant", "content": thought,
            "tool_calls": [{"id": call_id, "type": "function",
                            "function": {"name": name,
                                         "arguments": json.dumps(arguments, ensure_ascii=False)}}]}


def tool_result(call_id, content):
    return {"role": "tool", "tool_call_id": call_id,
            "content": content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)}


def assistant_final(text):
    return {"role": "assistant", "content": text}


# --- validation ------------------------------------------------------------
def validate(traj):
    """Return list of problems; empty list = valid. Cheap structural checks."""
    errs = []
    msgs = traj.get("messages", [])
    if not msgs or msgs[0]["role"] != "system":
        errs.append("missing system message")
    open_call = None
    for i, m in enumerate(msgs):
        role = m.get("role")
        if role == "assistant" and m.get("tool_calls"):
            if open_call:
                errs.append(f"msg {i}: tool_call before previous result")
            tc = m["tool_calls"][0]
            if tc["function"]["name"] not in TOOL_NAMES:
                errs.append(f"msg {i}: unknown tool {tc['function']['name']}")
            try:
                json.loads(tc["function"]["arguments"])
            except Exception:
                errs.append(f"msg {i}: tool arguments not valid JSON")
            open_call = tc["id"]
        elif role == "tool":
            if m.get("tool_call_id") != open_call:
                errs.append(f"msg {i}: tool result id mismatch")
            open_call = None
    if open_call:
        errs.append("trailing tool_call without result")
    if msgs and msgs[-1]["role"] != "assistant":
        errs.append("trajectory must end on assistant turn")
    return errs
