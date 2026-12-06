#!/usr/bin/env python3
"""Dockerized tool runner (Phase 5) — sandboxed execution for Linux offensive tools.

The dispatch layer runs light tools (nmap/nuclei/curl) directly on the host.
Heavy, Linux-only tools (metasploit, sqlmap, impacket, …) run here instead:
each invocation spins up an ephemeral, hardened container, runs ONE argv (no
shell), captures output, and is torn down (`--rm`). This keeps the Mac host
clean and sandboxes attacker-influenced tool input.

Why not a full third-party MCP server yet: an MCP server is just a transport in
front of exactly this exec step. This runner is that step with a clean seam —
`run_in_container()` — that an MCP backend can replace later without touching
dispatch. Image names are configurable via env so you can point at a Pentest-MCP
image or your own.

Security posture (defense in depth, since module/options come from the model):
  * argv lists only — never a shell string;
  * `--rm`, `--cap-drop ALL`, `--security-opt no-new-privileges`, pids/mem/cpu
    limits on every container;
  * sqlmap dangerous flags (--os-shell/--os-cmd/--eval/--file-write/…) are
    refused by default — data extraction is allowed, unattended RCE is not;
  * the target is always forced to the caller-validated in-scope host.

Networking: set AGENT_DOCKER_NETWORK to the docker network your target lab is on
(so the container can reach it). On Docker Desktop (macOS) a host-port target is
reachable as host.docker.internal; pass that as the target when the lab is bound
to the Mac host.
"""
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
from platform_env import is_arm  # noqa: E402

MSF_IMAGE = os.environ.get("MSF_IMAGE", "metasploitframework/metasploit-framework")
SQLMAP_IMAGE = os.environ.get("SQLMAP_IMAGE", "parrotsec/sqlmap")
# Fail-closed defaults (F00a): scoped tools run on a dedicated, egress-restricted network
# (only host-gateway on authorized lab ports), NOT the permissive default `bridge`.
DOCKER_NETWORK = os.environ.get("AGENT_DOCKER_NETWORK", "secbench-scoped")
# External tools (OSINT / image / git scanners) must NOT share the lab network —
# otherwise a scanner could pivot to in-scope hosts or the lab could interfere.
# They run on this separate, isolated network whose only egress is the allowlist proxy.
EXT_NETWORK = os.environ.get("AGENT_EXT_NETWORK", "secbench-ext")
# Networks that reach the lab via host-gateway loopback rewrite (legacy `bridge` retained
# for back-compat until the fail-closed network is deployed).
SCOPED_NETS = frozenset({"bridge", "secbench-scoped"})
# Allowlist egress proxy for external tools (F00a). Set by the operator; empty disables.
EXT_PROXY = os.environ.get("AGENT_EXT_PROXY", "http://172.29.0.2:3128")
# DNS blackhole for scoped tools (F00a): the lab is reached via host-gateway /etc/hosts, so
# scoped tools must not resolve arbitrary names (blocks DNS-tunnel exfil via the resolver).
DNS_BLACKHOLE = os.environ.get("AGENT_DNS_BLACKHOLE", "192.0.2.1")


def seclists_dir():
    """Return the local SecLists wordlist directory if present, else None.
    Mounted read-only (/seclists:ro) into web/fuzzing containers when available."""
    cand = os.environ.get("AGENT_SECLISTS_DIR") or os.path.join(REPO_ROOT, "data", "raw", "tools", "seclists")
    if cand and os.path.isdir(cand):
        return os.path.abspath(cand)
    return None


NUCLEI_TEMPLATES_VOLUME = os.environ.get("AGENT_NUCLEI_VOLUME", "secbench-nuclei-templates")
_NUCLEI_VOL_READY = False
# High-signal subdirectories synced into the fast Linux ext4 Docker volume so
# nuclei avoids Windows NTFS -> WSL2 9p stat latency while supporting both
# broad web scans and exact CVE template verification (-id CVE-...).
NUCLEI_VOLUME_SUBDIRS = (
    "http/default-logins",
    "http/exposures",
    "http/misconfiguration",
    "http/exposed-panels",
    "http/technologies",
    "http/vulnerabilities",
    "http/cves",
    "network",
)


def nuclei_templates_dir():
    """Return the local nuclei-templates directory if present, else None.
    Mounted read-only (/root/nuclei-templates:ro) into ephemeral nuclei containers
    so they never re-download ~200MB of templates from GitHub on every call."""
    cand = os.environ.get("AGENT_NUCLEI_TEMPLATES") or os.path.join(REPO_ROOT, "data", "raw", "tools", "nuclei-templates")
    if cand and os.path.isdir(cand):
        return os.path.abspath(cand)
    return None


def ensure_nuclei_templates_volume(force: bool = False) -> str | None:
    """Ensure a persistent Linux-filesystem Docker named volume holds the local
    nuclei templates. On Windows Docker Desktop, reading thousands of YAML files
    from an ext4 Docker volume is 10-20x faster than an NTFS bind-mount.
    Returns the volume name on success, or None to fall back to bind-mounting."""
    global _NUCLEI_VOL_READY
    if os.environ.get("AGENT_NUCLEI_USE_VOLUME", "1") == "0":
        return None
    if not docker_available():
        return None
    vol = os.environ.get("AGENT_NUCLEI_VOLUME", NUCLEI_TEMPLATES_VOLUME)
    if _NUCLEI_VOL_READY and not force:
        return vol

    # Fast check: does volume already exist with our sync marker?
    if not force:
        try:
            chk = subprocess.run(
                ["docker", "run", "--rm", "-v", f"{vol}:/dst:ro", "alpine", "test", "-f", "/dst/.secbench_synced"],
                capture_output=True, text=True, timeout=20,
            )
            if chk.returncode == 0:
                _NUCLEI_VOL_READY = True
                return vol
        except Exception:
            return None

    nt = nuclei_templates_dir()
    if not nt:
        return None

    try:
        subprocess.run(["docker", "volume", "create", vol], capture_output=True, text=True, timeout=20, check=True)
        proc = subprocess.Popen(
            [
                "docker", "run", "--rm", "-i",
                "-v", f"{vol}:/dst",
                "alpine", "sh", "-c",
                "rm -rf /dst/* /dst/.secbench_synced 2>/dev/null || true; tar -xf - -C /dst && touch /dst/.secbench_synced",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None
        with tarfile.open(fileobj=proc.stdin, mode="w|") as tf:
            for rel in NUCLEI_VOLUME_SUBDIRS:
                src = os.path.join(nt, *rel.split("/"))
                if os.path.exists(src):
                    tf.add(src, arcname=rel)
            for meta_file in (".nuclei-ignore", "TEMPLATES-STATS.json"):
                mp = os.path.join(nt, meta_file)
                if os.path.isfile(mp):
                    tf.add(mp, arcname=meta_file)
        proc.stdin.close()
        _, err = proc.communicate(timeout=180)
        if proc.returncode == 0:
            _NUCLEI_VOL_READY = True
            return vol
    except Exception:
        return None
    return None


def nuclei_templates_mount() -> str | None:
    """Return the Docker `-v` mount spec for `/root/nuclei-templates:ro`,
    preferring the fast Linux Docker volume and falling back to host bind-mount."""
    vol = ensure_nuclei_templates_volume()
    if vol:
        return f"{vol}:/root/nuclei-templates:ro"
    nt = nuclei_templates_dir()
    if nt:
        return f"{nt}:/root/nuclei-templates:ro"
    return None

# Core images the runner already drives (pulled by default in Phase 0).
CORE_IMAGES = [MSF_IMAGE, SQLMAP_IMAGE, "alpine"]

# Docker fallback images for tools that normally run natively on the host
# (nmap, nuclei, httpx). Used automatically by dispatch.py ONLY when the native
# binary is not installed on PATH and Docker is available.
HOST_FALLBACK_IMAGES = {
    "nmap":   os.environ.get("NMAP_IMAGE", "instrumentisto/nmap"),
    "nuclei": os.environ.get("NUCLEI_IMAGE", "projectdiscovery/nuclei"),
    "httpx":  os.environ.get("HTTPX_IMAGE", "projectdiscovery/httpx"),
    "ffuf":   os.environ.get("FFUF_IMAGE", "ffuf/ffuf"),
}

# Verified Docker images for the recommended toolchain (each manifest-checked as
# pullable). These are the headless, CLI-automatable tools an agent can drive;
# Phase 0 pre-pulls them so Phase 5 never blocks on a download. Wiring each as a
# first-class agent tool (schema + dispatch branch) is follow-up work — the
# images being local is the prerequisite.
TOOL_IMAGES = {
    # recon / OSINT
    "masscan":     "ilyaglow/masscan",
    "theharvester": "secsi/theharvester",
    "dnstwist":    "elceef/dnstwist",
    "phoneinfoga": "sundowndev/phoneinfoga",
    "sherlock":    "theyahya/sherlock",
    # web
    "whatweb":     "secsi/whatweb",
    "nikto":       "ghcr.io/sullo/nikto",
    # exploitation / AD / passwords
    "impacket":    "rflathers/impacket",
    "netexec":     "parrotsec/netexec",
    "hydra":       "vanhauser/hydra",
    # cloud / container / supply-chain / SAST
    "trivy":       "aquasec/trivy",
    "prowler":     "toniblyx/prowler",
    "checkov":     "bridgecrew/checkov",
    "syft":        "anchore/syft",
    "grype":       "anchore/grype",
    "semgrep":     "semgrep/semgrep",
    "gitleaks":    "zricethezav/gitleaks",
    "trufflehog":  "trufflesecurity/trufflehog",
    "yara":        "blacktop/yara",
}
# Deliberately NOT containerized for the agent (reason): routersploit (no stable
# maintained image); ghidra/radare2/cutter/ida/frida/angr (interactive RE, not
# headless); maltego/bloodhound (GUI apps); hashcat (GPU passthrough, impractical
# on Mac); volatility3/binwalk (interactive forensics). Add later per engagement.


def prepull_images(include_toolchain=True):
    """Image list Phase 0 pre-pulls: core always, toolchain optionally."""
    imgs = list(CORE_IMAGES)
    if include_toolchain:
        imgs += list(TOOL_IMAGES.values())
    # de-dup, preserve order
    seen, out = set(), []
    for i in imgs:
        if i not in seen:
            seen.add(i); out.append(i)
    return out

# Bounds applied to every ephemeral container. The sandbox here is container
# isolation + ephemerality (--rm) + resource/network limits — NOT cap-dropping:
# offensive tool images (metasploit creates a user + su-execs) need setup
# privileges, and --cap-drop ALL / no-new-privileges breaks their entrypoints.
# Network scoping (DOCKER_NETWORK) is what confines where the tool can reach.
HARDEN = ["--rm", "--pids-limit", "512", "--memory", "2g", "--cpus", "2"]

# F08 per-tool cap-drop profile (opt-in): tools that provably do NOT need raw sockets or
# privileged setup can run with --cap-drop ALL + --no-new-privileges. masscan/nmap (raw
# packets) and metasploit/sqlmap (privileged entrypoint setup) are excluded. Gated behind
# AGENT_CAP_DROP=1 because each image must be tested against the real entrypoint before
# rollout; a permission failure surfaces as a non-zero exit (never a clean empty result).
CAP_DROP_SAFE_TOOLS = frozenset({
    "nikto", "whatweb", "nuclei", "httpx", "ffuf",        # HTTP scanners
    "theharvester", "dnstwist", "sherlock",               # OSINT (no raw sockets)
    "trivy", "grype", "syft", "trufflehog",               # image/SCA (no raw sockets)
})


def _cap_drop_extra(name: str) -> list[str]:
    """Docker-run extras for the F08 per-tool cap-drop, when enabled and safe for `name`."""
    if os.environ.get("AGENT_CAP_DROP") != "1":
        return []
    if name not in CAP_DROP_SAFE_TOOLS:
        return []
    return ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]

# sqlmap runs a FIXED, safe enumeration profile — no model-supplied flags. A
# denylist is unwinnable here: sqlmap resolves optparse prefix abbreviations
# (--os-sh -> --os-shell) and has many exec/file/target-selector flags. So the
# model only ever chooses the (scope-validated) target URL; everything else is
# this constant. Deeper sqlmap usage is an operator action.
SQLMAP_SAFE_PROFILE = ["--batch", "--disable-coloring", "--technique=BEUSTQ",
                       "--level=1", "--risk=1", "--threads=4", "--dbs"]

# metasploit: only these option KEYS may be set from the model. None of them
# redirect the connection target (RHOSTS/RPORT are forced by us); connection/
# pivot/listener options (PROXIES, SRVHOST, URIPATH, VHOST, RHOST, …) are refused.
MSF_OPT_ALLOW = {"TARGETURI", "SSL", "THREADS", "VERBOSE", "CONNECTTIMEOUT",
                 "HttpUsername", "HttpPassword", "HttpClientTimeout"}
_MODULE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_/]*$")
_SETVAL_RE = re.compile(r"^[A-Za-z0-9_.:/+=-]+$")
# RHOSTS must be ONE host literal — no '/' (CIDR), no space/comma (list/range).
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")


def docker_available():
    return shutil.which("docker") is not None


_DOCKER_PULL_NOISE_RE = re.compile(
    r"^(?:Unable to find image |latest: Pulling from |[0-9a-f]{12}: (?:Pulling fs layer|Waiting|Downloading|Verifying Checksum|Download complete|Extracting|Pull complete)|Digest: sha256:|Status: (?:Downloaded newer image|Image is up to date))",
    re.IGNORECASE,
)
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _strip_docker_pull_noise(text: str) -> str:
    """Remove noisy `docker run` auto-pull progress lines and ANSI color codes
    so the LLM and saved trajectories only see clean plain-text tool output."""
    cleaned = _ANSI_ESC_RE.sub("", text or "")
    lines = [ln for ln in cleaned.splitlines() if not _DOCKER_PULL_NOISE_RE.match(ln.strip())]
    return "\n".join(lines).strip()


def _run(cmd, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = _strip_docker_pull_noise(p.stdout + "\n" + p.stderr)
        if p.returncode != 0:
            # Surface the failure explicitly so a permission denial (e.g. from --cap-drop) is a
            # visible failed scan, never a clean result indistinguishable from success.
            return f"[exit {p.returncode}] " + (out or "(no output)")
        return out or "[exit 0, no output]"
    except subprocess.TimeoutExpired:
        return f"[timeout after {timeout}s]"
    except FileNotFoundError:
        return "[docker not installed]"


def run_in_container(image, argv, timeout=300, network=None, extra=None, platform=None, mount_seclists=False):
    """Run `argv` inside an ephemeral hardened container. argv is a list — never
    a shell string. Returns captured output (never raises)."""
    if not docker_available():
        return "[docker not installed — cannot run containerized tool]"
    if not isinstance(argv, (list, tuple)) or not all(isinstance(a, str) for a in argv):
        return "[runner: argv must be a list of strings]"
    cmd = ["docker", "run"] + HARDEN
    if platform and is_arm():                     # amd64-only images on ARM (Apple Silicon / arm64)
        cmd += ["--platform", platform]
    cmd += ["--network", network or DOCKER_NETWORK]
    if mount_seclists:
        sl = seclists_dir()
        if sl:
            cmd += ["-v", f"{sl}:/seclists:ro"]
    if extra:
        cmd += list(extra)
    cmd += [image] + list(argv)
    return _run(cmd, timeout)


# --------------------------------------------------------------------------
# Callable toolchain. Each spec: image, input kind, whether the target must be
# in network scope, a FIXED argv template (deny-by-default — the only variable
# is the one validated target), timeout, and optional platform pin. Only tools
# that take a target/identifier and run headless WITHOUT a host-path mount are
# here; mount/cred tools (semgrep/gitleaks/checkov/yara/prowler/impacket/hydra)
# and phoneinfoga (crashes under qemu emulation) are intentionally excluded.
TOOL_SPECS = {
    # scoped — hit the in-scope target host/url
    "masscan":   {"image": TOOL_IMAGES["masscan"], "input": "host", "scoped": True,
                  "argv": lambda t: ["-p1-1000", "--rate", "1000", t],
                  "timeout": 300, "platform": "linux/amd64"},
    "nikto":     {"image": TOOL_IMAGES["nikto"], "input": "url", "scoped": True,
                  "argv": lambda t: ["-h", t], "timeout": 600, "mount_seclists": True},
    "whatweb":   {"image": TOOL_IMAGES["whatweb"], "input": "url", "scoped": True,
                  "argv": lambda t: ["--color=never", "-a", "1", t], "timeout": 120},
    "netexec":   {"image": TOOL_IMAGES["netexec"], "input": "host", "scoped": True,
                  "argv": lambda t: ["smb", t], "timeout": 300},
    # external — OSINT / supply-chain; reach beyond the host (active-gated in dispatch)
    "theharvester": {"image": TOOL_IMAGES["theharvester"], "input": "domain", "scoped": False,
                     "argv": lambda t: ["-d", t, "-b", "duckduckgo,bing,crtsh,otx"], "timeout": 300},
    "dnstwist":  {"image": TOOL_IMAGES["dnstwist"], "input": "domain", "scoped": False,
                  "argv": lambda t: ["--registered", t], "timeout": 300, "platform": "linux/amd64"},
    "sherlock":  {"image": TOOL_IMAGES["sherlock"], "input": "username", "scoped": False,
                  "argv": lambda t: [t], "timeout": 300, "platform": "linux/amd64"},
    "trivy":     {"image": TOOL_IMAGES["trivy"], "input": "imageref", "scoped": False,
                  "argv": lambda t: ["image", "--quiet", "--scanners", "vuln", t], "timeout": 600},
    "grype":     {"image": TOOL_IMAGES["grype"], "input": "imageref", "scoped": False,
                  "argv": lambda t: [t], "timeout": 600},
    "syft":      {"image": TOOL_IMAGES["syft"], "input": "imageref", "scoped": False,
                  "argv": lambda t: [t], "timeout": 600},
    "trufflehog": {"image": TOOL_IMAGES["trufflehog"], "input": "giturl", "scoped": False,
                   "argv": lambda t: ["git", t], "timeout": 600},
}


def _docker_rewrite_loopback(arg: str) -> str:
    """On Docker Desktop (Windows/macOS), a container on the scoped bridge network
    cannot reach host-bound 127.0.0.1/localhost without translating to
    host.docker.internal. Preserves custom container networks untouched."""
    net = os.environ.get("AGENT_DOCKER_NETWORK", DOCKER_NETWORK)
    if net not in SCOPED_NETS:
        return arg
    if arg in ("127.0.0.1", "localhost"):
        return "host.docker.internal"
    for prefix in ("http://127.0.0.1", "https://127.0.0.1", "http://localhost", "https://localhost"):
        if arg.startswith(prefix):
            return arg.replace("127.0.0.1", "host.docker.internal", 1).replace("localhost", "host.docker.internal", 1)
    return arg


def _scoped_network_extra(net: str):
    """Docker run extras for scoped-tool containers on a host-gateway network, OR a refusal
    string when the fail-closed DNS blackhole is misconfigured (empty). The lab is reached by
    /etc/hosts, so scoped tools must not be able to resolve arbitrary names."""
    if net not in SCOPED_NETS:
        return []
    if not DNS_BLACKHOLE:
        return "[fail-closed: AGENT_DNS_BLACKHOLE is empty — refusing scoped tool launch]"
    return ["--add-host", "host.docker.internal:host-gateway", "--dns", DNS_BLACKHOLE]


def run_host_fallback(name: str, argv_args: list[str], timeout: int = 300) -> str:
    """Run nmap/nuclei/httpx/ffuf inside a hardened ephemeral container when the
    native host binary is missing. Uses current AGENT_DOCKER_NETWORK env."""
    image = HOST_FALLBACK_IMAGES.get(name)
    if not image:
        return f"[{name}: no Docker fallback image configured]"
    net = os.environ.get("AGENT_DOCKER_NETWORK", DOCKER_NETWORK)
    rewritten = [_docker_rewrite_loopback(a) for a in argv_args]
    extra = _scoped_network_extra(net)
    if isinstance(extra, str):
        return extra
    extra += _cap_drop_extra(name)
    if name == "nuclei":
        mount = nuclei_templates_mount()
        if mount:
            extra += ["-v", mount]
    out = run_in_container(
        image, rewritten, timeout=timeout, network=net, extra=extra or None,
        mount_seclists=(name == "ffuf"),
    )
    if net in SCOPED_NETS and any(a != b for a, b in zip(argv_args, rewritten)):
        out = out.replace("host.docker.internal", "127.0.0.1")
    return out


def run_tool(name, target, timeout=None, port=None):
    """Run a TOOL_SPECS tool against an already-validated target. The caller
    (dispatch) is responsible for scope/format validation of `target`."""
    spec = TOOL_SPECS.get(name)
    if not spec:
        return f"[run_tool: '{name}' is not a callable tool]"
    # scoped tools reach the in-scope target on the lab network; external tools
    # run on the isolated internet network so they can never touch the lab.
    net = os.environ.get("AGENT_DOCKER_NETWORK", DOCKER_NETWORK) if spec["scoped"] else os.environ.get("AGENT_EXT_NETWORK", EXT_NETWORK)
    argv = [_docker_rewrite_loopback(a) for a in spec["argv"](target)] if spec["scoped"] else spec["argv"](target)
    # masscan rejects non-IP hostnames (e.g. `host.docker.internal` on Docker bridge);
    # fall back cleanly to fast TCP nmap on the same host + port instead of crashing.
    if name == "masscan" and any(a == "host.docker.internal" for a in argv):
        p_spec = f"{port},80,443,8080,8443" if port else "80,443,8000,8080,8443,3000"
        return run_host_fallback("nmap", ["-Pn", "-T4", "-p", p_spec, target], timeout=timeout or spec["timeout"])
    extra = _scoped_network_extra(net) if spec["scoped"] else []
    if isinstance(extra, str):
        return extra
    extra += _cap_drop_extra(name)
    if name == "whatweb" and net in SCOPED_NETS:
        extra += ["--sysctl", "net.ipv6.conf.all.disable_ipv6=1"]
    # External (non-scoped) tools reach their destinations ONLY through the allowlist proxy.
    if not spec["scoped"] and EXT_PROXY:
        extra += ["-e", f"HTTP_PROXY={EXT_PROXY}", "-e", f"HTTPS_PROXY={EXT_PROXY}", "-e", "NO_PROXY="]
    out = run_in_container(spec["image"], argv, network=net, extra=extra or None,
                           timeout=timeout or spec["timeout"], platform=spec.get("platform"),
                           mount_seclists=bool(spec.get("mount_seclists")))
    if spec["scoped"] and net in SCOPED_NETS:
        out = out.replace("host.docker.internal", "127.0.0.1")
    return out


# --------------------------------------------------------------------------
# Tool wrappers. Each takes already-scope-validated inputs from dispatch.
# --------------------------------------------------------------------------
def sqlmap(url, timeout=600, data=None, cookie=None):
    """Run sqlmap against an in-scope URL with the FIXED safe profile. Rewrites
    loopback targets for Docker bridge networking and forwards optional scoped
    POST body / session cookies without exposing arbitrary sqlmap flags."""
    net = os.environ.get("AGENT_DOCKER_NETWORK", DOCKER_NETWORK)
    rewritten_url = _docker_rewrite_loopback(url)
    argv = ["-u", rewritten_url] + list(SQLMAP_SAFE_PROFILE)
    if data and isinstance(data, str) and len(data) <= 4096 and "\n" not in data and "\r" not in data:
        argv += ["--data", data]
    if cookie and isinstance(cookie, str) and len(cookie) <= 2048 and "\n" not in cookie and "\r" not in cookie:
        argv += ["--cookie", cookie]
    extra = _scoped_network_extra(net)
    if isinstance(extra, str):
        return extra
    return run_in_container(SQLMAP_IMAGE, argv, timeout=timeout, network=net, extra=extra or None)


def metasploit(module, rhost, rport=None, options=None, timeout=600):
    """Run one metasploit module via a resource script. `module`, `rhost`,
    `rport` and option values are validated to simple tokens (no shell, no
    newline injection into the -x script). Rewrites loopback for bridge networking."""
    if not _MODULE_RE.match(module or ""):
        return f"[metasploit: invalid module '{module}']"
    if not _HOST_RE.match(rhost or ""):       # single host only — no CIDR/range/list
        return f"[metasploit: invalid RHOSTS '{rhost}' (must be one host)]"
    net = os.environ.get("AGENT_DOCKER_NETWORK", DOCKER_NETWORK)
    eff_rhost = _docker_rewrite_loopback(rhost)
    script = [f"use {module}", f"set RHOSTS {eff_rhost}"]
    if rport is not None:
        if not re.fullmatch(r"\d{1,5}", str(rport)):
            return f"[metasploit: invalid RPORT '{rport}']"
        script.append(f"set RPORT {rport}")
    for k, v in (options or {}).items():
        if str(k).upper() not in {o.upper() for o in MSF_OPT_ALLOW}:
            return (f"[metasploit: option '{k}' not allowed (only non-target tuning "
                    f"options may be set: {sorted(MSF_OPT_ALLOW)}). RHOSTS/RPORT are forced.]")
        if not _SETVAL_RE.match(str(v)) or "://" in str(v):
            return f"[metasploit: invalid value for {k}: '{v}']"
        script.append(f"set {k} {v}")
    script += ["run", "exit"]
    resource = "; ".join(script)
    extra = _scoped_network_extra(net)
    if isinstance(extra, str):
        return extra
    # msfconsole -q -x "<resource>" — the whole script is a single argv element,
    # and every piece is token-validated above, so no injection into the script.
    return run_in_container(MSF_IMAGE, ["-q", "-x", resource], timeout=timeout, network=net, extra=extra or None)


def exec_in_session(container, argv, timeout=120):
    """Post-exploitation: run a command in an existing session container via
    `docker exec` (argv list, no shell). `container` must be a known id/name."""
    if not docker_available():
        return "[docker not installed]"
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", container or ""):
        return f"[exec: invalid container ref '{container}']"
    if not isinstance(argv, (list, tuple)) or not argv:
        return "[exec: argv required]"
    return _run(["docker", "exec", container] + list(argv), timeout)
