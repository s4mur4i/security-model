#!/usr/bin/env python3
"""Minimal, auditable fail-closed network policy manager (F00a).

Owns the DOCKER-USER/INPUT iptables policy for the single-operator benchmark sandbox.

Invariant (quiescent-start): the policy is installed/replaced only at benchmark startup, under
an exclusive host-side lock, BEFORE any lab or tool container is launched. No tool can send
traffic during a replacement, so a flush-then-rebuild of the managed chain (with `set -e`) is
safe here; the live gate stays CLOSED unless the EFFECTIVE policy verifies afterward.

All iptables operations run inside the Docker daemon VM (privileged, host netns).
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlparse

SCOPED_SUBNET = "172.28.0.0/24"
EXT_SUBNET = "172.29.0.0/24"
LAB_TCP_PORTS = "80,3000,4000,5000,8080,18081:18091,18100,18101"
CHAIN = "SECBENCH_FILTER"


def _vm(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "run", "--rm", "--privileged", "--pid=host", "--network=host",
         "alpine:latest", "nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--"] + cmd,
        capture_output=True, text=True, timeout=120,
    )


def _docker_available() -> bool:
    return shutil.which("docker") is not None


class _Lock:
    """Host-side exclusive lock (atomic mkdir + lease) serializing mutations, with stale-lease
    recovery so a hard process death does not permanently wedge the policy manager."""

    LOCK_TIMEOUT = 300.0  # seconds after which an owner-less lease is treated as stale

    def __init__(self):
        self.path = os.path.join(tempfile.gettempdir(), "secbench-failclosed.lock")

    def __enter__(self):
        import time
        for _ in range(2):
            try:
                os.mkdir(self.path)  # atomic on POSIX and Windows
                with open(os.path.join(self.path, "owner"), "w", encoding="utf-8") as f:
                    f.write(f"{os.getpid()} {time.time()}")
                return self
            except FileExistsError:
                if self._stale(time.time()):
                    self._force_remove()
                    continue
                raise RuntimeError("another policy mutation is in progress")
        raise RuntimeError("another policy mutation is in progress")

    def _stale(self, now: float) -> bool:
        try:
            with open(os.path.join(self.path, "owner"), encoding="utf-8") as f:
                pid_s, ts_s = f.read().split()
            age = now - float(ts_s)
            if age > self.LOCK_TIMEOUT:
                return True
            # best-effort liveness: on POSIX, a dead pid is detectable
            try:
                os.kill(int(pid_s), 0)
                return False  # owner alive -> not stale
            except (OSError, ValueError):
                return True
        except Exception:
            return True  # unreadable owner -> treat as stale

    def _force_remove(self):
        shutil.rmtree(self.path, ignore_errors=True)

    def __exit__(self, *exc):
        shutil.rmtree(self.path, ignore_errors=True)
        return False


def detect_host_gateway() -> str:
    """IPv4 host-gateway via the same --add-host mapping the scoped tools use.

    `--add-host …:host-gateway` can resolve to an IPv6 link-local (e.g. `fdc4:…::254`) as well
    as the IPv4 host-gateway (`192.168.65.254`); on this Docker Desktop `getent hosts` returns
    ONLY the IPv6 address. Query `getent ahostsv4` (IPv4-only) so the first address is the IPv4
    gateway; the loop below still skips any non-IPv4 token defensively."""
    if not _docker_available():
        return ""
    try:
        res = subprocess.run(
            ["docker", "run", "--rm", "--network", "bridge",
             "--add-host", "host.docker.internal:host-gateway",
             "alpine:latest", "sh", "-c", "getent ahostsv4 host.docker.internal"],
            capture_output=True, text=True, timeout=60,
        )
        for ln in (res.stdout or "").splitlines():
            fields = ln.split()
            if not fields:
                continue
            try:
                return str(ipaddress.IPv4Address(fields[0]))
            except ValueError:
                continue  # non-IPv4 token -> skip to the next address
        return ""
    except Exception:
        return ""


def resolve_endpoints(host_gateway: str = "", proxy: str = "") -> tuple[str, str, int]:
    """Canonicalize (gateway_ipv4, proxy_ipv4, proxy_port). Raises ValueError on any bad input
    (fail closed). ALWAYS validates, whether values come from env or explicit arguments."""
    gw_raw = host_gateway or os.environ.get("AGENT_HOST_GATEWAY", "").strip() or detect_host_gateway()
    gw = str(ipaddress.IPv4Address(gw_raw))
    proxy_raw = proxy or os.environ.get("AGENT_EXT_PROXY", "http://172.29.0.2:3128")
    u = urlparse(proxy_raw)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("invalid AGENT_EXT_PROXY")
    pip = str(ipaddress.IPv4Address(u.hostname))
    if u.port is None:
        pport = 3128
    elif 1 <= u.port <= 65535:
        pport = u.port
    else:
        raise ValueError("invalid proxy port")
    return gw, pip, pport


def build_rules(gateway: str, proxy_ip: str, proxy_port: int) -> list[str]:
    """Ordered `-A CHAIN …` rule specs (scoped → lab ports only, external → proxy, then DROP)."""
    return [
        f"-A {CHAIN} -s {SCOPED_SUBNET} -d {gateway}/32 -p tcp -m multiport --dports {LAB_TCP_PORTS} -j ACCEPT",
        f"-A {CHAIN} -d {SCOPED_SUBNET} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        f"-A {CHAIN} -s {SCOPED_SUBNET} -j DROP",
        f"-A {CHAIN} -s {EXT_SUBNET} -d {proxy_ip}/32 -p tcp --dport {proxy_port} -j ACCEPT",
        f"-A {CHAIN} -d {EXT_SUBNET} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        f"-A {CHAIN} -s {EXT_SUBNET} -j DROP",
    ]


def _parse_chains(save: str) -> dict[str, list[str]]:
    """Parse `iptables-save` output into {chain_name: [rule_text, ...]} (rules in order).
    Only the `*filter` table is considered (a later table with the same chain name does not
    merge in)."""
    chains: dict[str, list[str]] = {}
    in_filter = False
    for ln in save.splitlines():
        ln = ln.strip()
        if ln.startswith("*"):
            in_filter = (ln == "*filter")
        elif ln == "COMMIT":
            in_filter = False
        elif in_filter and ln.startswith("-A "):
            parts = ln.split(" ", 2)
            if len(parts) == 3:
                chains.setdefault(parts[1], []).append(ln)
    return chains


def _canonical_rule(rule: str) -> str:
    """Best-effort normalization of backend-specific serialization differences:

    * the implicit `-m tcp` module (auto-loaded by `-p tcp` + port match), which the
      constructed rule omits;
    * `--ctstate` token ORDER — nf_tables serializes `ESTABLISHED,RELATED` as
      `RELATED,ESTABLISHED`, so compare the set via a sorted canonical form."""
    rule = rule.replace(" -m tcp ", " ")
    return re.sub(r"--ctstate ([A-Z,]+)", lambda m: "--ctstate " + ",".join(sorted(m.group(1).split(","))), rule)


def _verify_resolved(gw: str, pip: str, ppt: int) -> bool:
    """Effective-policy check for an already-resolved endpoint triple."""
    expected = build_rules(gw, pip, ppt)
    res = _vm(["sh", "-c", "iptables-save -t filter 2>/dev/null"])
    if res.returncode != 0:
        return False
    chains = _parse_chains(res.stdout or "")

    actual = chains.get(CHAIN) or []
    if len(actual) != len(expected):
        return False
    for want, got in zip(expected, actual):
        if _canonical_rule(got) != _canonical_rule(want):
            return False

    du = chains.get("DOCKER-USER") or []
    if not du or du[0] != f"-A DOCKER-USER -j {CHAIN}":  # unconditional first jump only
        return False
    fwd = chains.get("FORWARD") or []
    # FORWARD must exist and hand off to DOCKER-USER first (unconditional), otherwise scoped
    # traffic is not proven to reach the managed chain.
    if not fwd or fwd[0] != "-A FORWARD -j DOCKER-USER":
        return False

    inp = chains.get("INPUT") or []
    drops = {f"-A INPUT -s {SCOPED_SUBNET} -j DROP", f"-A INPUT -s {EXT_SUBNET} -j DROP"}
    if set(inp[:2]) != drops:  # both DROPs are the FIRST two (order-agnostic)
        return False
    return True


def verify(host_gateway: str = "", proxy: str = "") -> bool:
    """True only if the EFFECTIVE policy matches. Public entry resolves endpoints first."""
    try:
        gw, pip, ppt = resolve_endpoints(host_gateway, proxy)
    except ValueError:
        return False
    return _verify_resolved(gw, pip, ppt)


def _vm_restore(table: str) -> subprocess.CompletedProcess:
    """Atomically load a full filter table via `iptables-restore` (stdin).

    stdin is written in BINARY mode: on a Windows host, `text=True` applies universal-newline
    translation and turns `\\n` into `\\r\\n`, which makes `iptables-restore` reject the table
    (``table name 'filter\n' invalid``)."""
    return subprocess.run(
        ["docker", "run", "--rm", "-i", "--privileged", "--pid=host", "--network=host",
         "alpine:latest", "nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--", "iptables-restore"],
        input=table.encode("utf-8"), capture_output=True, timeout=120,
    )


def _rewrite_table(table: str, rules: list[str]) -> str:
    """Remove any existing managed chain/hooks and emit a loadable filter table: all chain
    declarations first (incl. the managed chain), then the managed jump FIRST in DOCKER-USER and
    the subnet DROPs FIRST in INPUT, then unrelated rules, then the managed rules, then COMMIT."""
    drops = {f"-A INPUT -s {SCOPED_SUBNET} -j DROP", f"-A INPUT -s {EXT_SUBNET} -j DROP"}
    decls: list[str] = []
    arules: list[str] = []
    for ln in table.splitlines():
        s = ln.strip()
        if s.startswith(f":{CHAIN} ") or s.startswith(f"-A {CHAIN} "):
            continue  # drop old managed chain decl + rules
        if s == f"-A DOCKER-USER -j {CHAIN}" or s in drops:
            continue  # drop old hooks
        if s.startswith(":"):
            decls.append(ln)
        elif s.startswith("-A "):
            arules.append(ln)
    decls.append(f":{CHAIN} - [0:0]")
    hooks = [
        f"-A INPUT -s {SCOPED_SUBNET} -j DROP",
        f"-A INPUT -s {EXT_SUBNET} -j DROP",
        f"-A DOCKER-USER -j {CHAIN}",
    ]
    return "\n".join(["*filter"] + decls + hooks + arules + rules + ["COMMIT"]) + "\n"


def _install_atomic(gateway: str, proxy_ip: str, proxy_port: int) -> bool:
    """Atomic install via `iptables-restore`: capture the filter table, rewrite it, and load it
    atomically. On any failure the previous policy (or a closed gate) remains."""
    rules = build_rules(gateway, proxy_ip, proxy_port)
    save_res = _vm(["sh", "-c", "iptables-save -t filter 2>/dev/null"])
    if save_res.returncode != 0 or not (save_res.stdout or "").strip():
        return False
    save_text = save_res.stdout or ""
    # Reject a snapshot missing the chains the policy must hook into (otherwise the rewrite
    # would silently omit a hook and report failure only after an already-committed restore).
    for required in (":DOCKER-USER", ":INPUT", ":FORWARD"):
        if required not in save_text:
            return False
    new_table = _rewrite_table(save_text, rules)
    restore_res = _vm_restore(new_table)
    return restore_res.returncode == 0 and _verify_resolved(gateway, proxy_ip, proxy_port)


def fail_closed_ready() -> bool:
    """True when the two tool networks exist and match the required profile."""
    if not _docker_available():
        return False
    for net, subnet in ((os.environ.get("AGENT_DOCKER_NETWORK", "secbench-scoped"), SCOPED_SUBNET),
                        (os.environ.get("AGENT_EXT_NETWORK", "secbench-ext"), EXT_SUBNET)):
        chk = subprocess.run(["docker", "network", "inspect", net], capture_output=True, text=True)
        if chk.returncode != 0:
            return False
        try:
            info = json.loads(chk.stdout or "[]")[0]
        except Exception:
            return False
        ipam = (info.get("IPAM", {}).get("Config") or [{}])[0]
        opts = info.get("Options") or {}
        if (info.get("Driver") != "bridge"
                or info.get("Internal") is not False
                or ipam.get("Subnet") != subnet
                or info.get("EnableIPv6") is True
                or opts.get("com.docker.network.bridge.enable_icc") != "false"):
            return False
    return True


def ensure_networks() -> bool:
    """Create the two isolated tool networks idempotently (fail closed on profile mismatch)."""
    if not _docker_available():
        return False
    for net, subnet in ((os.environ.get("AGENT_DOCKER_NETWORK", "secbench-scoped"), SCOPED_SUBNET),
                        (os.environ.get("AGENT_EXT_NETWORK", "secbench-ext"), EXT_SUBNET)):
        chk = subprocess.run(["docker", "network", "inspect", net], capture_output=True, text=True)
        if chk.returncode != 0:
            res = subprocess.run([
                "docker", "network", "create", net,
                "-o", "com.docker.network.bridge.enable_icc=false",
                "--subnet", subnet,
            ], capture_output=True, text=True)
            if res.returncode != 0:
                return False
    return fail_closed_ready()


def install(host_gateway: str = "", proxy: str = "") -> bool:
    """Install the policy (idempotent, serialized). Fails closed if networks are missing or the
    effective policy does not verify afterward."""
    try:
        gw, pip, ppt = resolve_endpoints(host_gateway, proxy)
    except ValueError:
        return False
    if not fail_closed_ready():
        return False
    try:
        with _Lock():
            return _install_atomic(gw, pip, ppt)
    except RuntimeError:
        return False


def replace(host_gateway: str = "", proxy: str = "") -> bool:
    """Replace the policy (same transactional install path; quiescent-start invariant)."""
    return install(host_gateway, proxy)


def cleanup() -> bool:
    """Remove the managed hooks, chains, and networks; report success only if no residue."""
    if not _docker_available():
        return True
    try:
        with _Lock():
            res = _vm(["sh", "-c", (
                f"iptables -D DOCKER-USER -j {CHAIN} 2>/dev/null || true; "
                f"iptables -D INPUT -s {SCOPED_SUBNET} -j DROP 2>/dev/null || true; "
                f"iptables -D INPUT -s {EXT_SUBNET} -j DROP 2>/dev/null || true; "
                f"iptables -F {CHAIN} 2>/dev/null || true; "
                f"iptables -X {CHAIN} 2>/dev/null || true"
            )])
            if res.returncode != 0:
                return False
            if verify():
                return False  # still present -> not cleaned
            for net in (os.environ.get("AGENT_DOCKER_NETWORK", "secbench-scoped"),
                        os.environ.get("AGENT_EXT_NETWORK", "secbench-ext")):
                subprocess.run(["docker", "network", "rm", net], capture_output=True, text=True)
            return not fail_closed_ready()
    except RuntimeError:
        return False


def live_gate_open() -> bool:
    """The unconditional live-execution gate: OPEN only when the networks match AND the
    effective policy verifies. No env flag or fallback bypasses this."""
    return fail_closed_ready() and verify()
