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
import sys
import tempfile
from urllib.parse import urlparse

SCOPED_SUBNET = "172.28.0.0/24"
EXT_SUBNET = "172.29.0.0/24"
LAB_TCP_PORTS = "80,3000,4000,5000,8080,18081:18091,18100,18101"
CHAIN = "SECBENCH_FILTER"


def _err(msg: str) -> None:
    print(f"[fail_closed] {msg}", file=sys.stderr)


FENCE_PATH = os.path.join(tempfile.gettempdir(), "secbench-failclosed.fence")


def _fence_set() -> bool:
    return os.path.exists(FENCE_PATH)


def _fence_write(name: str) -> None:
    try:
        with open(FENCE_PATH, "w", encoding="utf-8") as f:
            f.write(name)
    except OSError:
        pass


def _fence_read() -> str:
    try:
        with open(FENCE_PATH, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def _fence_clear() -> None:
    try:
        os.remove(FENCE_PATH)
    except OSError:
        pass


def _container_gone(name: str) -> bool:
    """True only if the named container provably no longer exists."""
    try:
        chk = subprocess.run(["docker", "inspect", name], capture_output=True, text=True, timeout=30)
        return chk.returncode != 0
    except (subprocess.TimeoutExpired, OSError):
        return False  # cannot confirm gone -> treat as present (fail closed)


def _container_cleanup(name: str) -> bool:
    try:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=30)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return _container_gone(name)


def _reconcile_fence() -> bool:
    """If a fence is set (a prior mutation's daemon worker may still be running), stop that worker
    and clear the fence. Returns True iff the fence is now clear (the worker is provably gone)."""
    if not _fence_set():
        return True
    name = _fence_read()
    if not name:
        _fence_clear()
        return True
    if _container_gone(name):
        _fence_clear()
        return True
    _container_cleanup(name)
    if _container_gone(name):
        _fence_clear()
        return True
    return False  # worker still present -> fence remains


def _docker_run(argv: list[str], input_bytes=None, timeout: int = 120, mutate: bool = False) -> subprocess.CompletedProcess:
    """Run a `docker run` command with a unique name, cleaning up the container afterward.

    MUTATING operations (`mutate=True`) additionally manage a PERSISTENT completion fence: the
    fence is written BEFORE dispatch and cleared only when the worker is provably finished (normal
    exit, `docker wait` confirming exit, or force-removed and confirmed gone). If the worker cannot
    be confirmed stopped, the fence REMAINS so later mutations and the live gate stay closed until
    `_reconcile_fence` proves the worker is gone — even if this process dies. Read-only operations
    (`mutate=False`, e.g. `iptables-save`) do NOT touch the fence, so a concurrent verify() cannot
    clear a mutation's fence. Never raises."""
    import time
    name = f"secbench-{os.getpid()}-{time.time_ns()}"
    full = ["docker", "run", "--name", name] + argv
    text = input_bytes is None
    if mutate:
        _fence_write(name)
    try:
        res = subprocess.run(full, input=input_bytes, capture_output=True, text=text, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        rc = 124
        confirmed = False
        try:
            w = subprocess.run(["docker", "wait", name], capture_output=True, text=True, timeout=30)
            if w.returncode == 0 and (w.stdout or "").strip().isdigit():
                rc = int((w.stdout or "").strip())
                confirmed = True  # daemon-side worker exited; its code is known
        except (subprocess.TimeoutExpired, OSError):
            confirmed = False
        if not confirmed:
            if not _container_cleanup(name):
                # worker still present -> UNCONFIRMED; leave a mutation fence set (fail closed)
                return subprocess.CompletedProcess(argv, 124, e.stdout or ("" if text else b""),
                                                  e.stderr or ("" if text else b""))
        else:
            _container_cleanup(name)
        if mutate:
            _fence_clear()
        return subprocess.CompletedProcess(argv, rc, e.stdout or ("" if text else b""),
                                           e.stderr or ("" if text else b""))
    except OSError as e:
        # docker unavailable: a mutating worker may still be running daemon-side -> leave the fence.
        return subprocess.CompletedProcess(argv, 127, "" if text else b"",
                                           str(e) if text else str(e).encode("utf-8", "replace"))
    # normal path: a foreground `docker run` returning means the worker exited (or never started).
    _container_cleanup(name)
    if mutate:
        _fence_clear()
    return res


def _vm(cmd: list[str], mutate: bool = False) -> subprocess.CompletedProcess:
    """Run a command inside the daemon VM (privileged, host netns). `mutate=True` also manages the
    completion fence. Never raises: a timeout or launch failure is returned as a nonzero
    CompletedProcess."""
    argv = ["--privileged", "--pid=host", "--network=host",
            "alpine:latest", "nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--"] + cmd
    return _docker_run(argv, timeout=120, mutate=mutate)


def _docker_available() -> bool:
    return shutil.which("docker") is not None


def _decode(raw) -> str:
    return raw.decode("utf-8", "replace").strip() if isinstance(raw, bytes) else str(raw or "").strip()


class _Lock:
    """Host-side exclusive lock via an OS-held byte-range/advisory lock on a STABLE lock file.

    The OS releases the lock when the owning process exits (crash or otherwise), so there is no
    stale-lease directory to reclaim and no movable-object generation race: acquisition is a
    single non-blocking OS call, and a contender either gets the lock or fails immediately. On
    Windows this uses `msvcrt.locking` (byte-range); on POSIX `fcntl.flock`. The lock file is
    never renamed or deleted during normal operation, so no contender can move a live owner's
    lock (the critic's D1 objection to the previous mkdir+rename lock)."""

    def __init__(self):
        self.path = os.path.join(tempfile.gettempdir(), "secbench-failclosed.lock")
        self._fd = None

    def __enter__(self):
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                os.write(fd, b"\0")  # ensure the file is non-empty for a byte-range lock
                os.lseek(fd, 0, os.SEEK_SET)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd)
                raise RuntimeError("another policy mutation is in progress")
        except RuntimeError:
            raise
        self._fd = fd
        return self

    def __exit__(self, *exc):
        if self._fd is not None:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(self._fd, 0, os.SEEK_SET)
                    msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
            except OSError:
                pass
            finally:
                os.close(self._fd)
                self._fd = None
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
    """Atomically load a full filter table via `iptables-restore` (stdin), with a completion fence.

    stdin is written in BINARY mode: on a Windows host, `text=True` applies universal-newline
    translation and turns `\\n` into `\\r\\n`, which makes `iptables-restore` reject the table
    (``table name 'filter\n' invalid``). A timeout is fenced (wait-then-kill) by `_docker_run`, so
    a late commit cannot outlive this call. Never raises."""
    argv = ["-i", "--privileged", "--pid=host", "--network=host",
            "alpine:latest", "nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--", "iptables-restore"]
    return _docker_run(argv, input_bytes=table.encode("utf-8"), timeout=120, mutate=True)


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


def _has_decl(table: str, chain: str) -> bool:
    """True iff the snapshot contains an exact chain DECLARATION line `:CHAIN …` (not a substring
    match, so `:DOCKER-USER-FOO` does not satisfy `DOCKER-USER`)."""
    return any(ln.strip().startswith(f":{chain} ") for ln in table.splitlines())


def _snapshot_core(text: str) -> str:
    """The stable, meaningful body of an `iptables-save` dump: comment lines (which carry a
    second-resolution generation timestamp) are dropped, and the `[packets:bytes]` counters on
    chain declarations (which change with every packet) are stripped. Used to detect a concurrent
    WRITER change (rules/policies/chain set), not to compare incidental counters/timestamps."""
    out: list[str] = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith(":"):
            idx = s.rfind(" [")
            if idx != -1 and s.endswith("]"):
                s = s[:idx]
        out.append(s)
    return "\n".join(out)


def _install_atomic(gateway: str, proxy_ip: str, proxy_port: int) -> bool:
    """Atomic install via `iptables-restore`: capture the filter table, rewrite it, and load it
    atomically. On any failure the previous policy (or a closed gate) remains; every failure path
    surfaces a diagnostic to stderr and returns False (never raises)."""
    rules = build_rules(gateway, proxy_ip, proxy_port)
    save_res = _vm(["sh", "-c", "iptables-save -t filter 2>/dev/null"])
    if save_res.returncode != 0 or not (save_res.stdout or "").strip():
        _err(f"iptables-save failed (rc={save_res.returncode}): {_decode(save_res.stderr)}")
        return False
    save_text = save_res.stdout or ""
    # Reject a snapshot missing an EXACT declaration for the chains the policy must hook into
    # (otherwise the rewrite would silently omit a hook and report failure only after an
    # already-committed restore).
    for required in ("DOCKER-USER", "INPUT", "FORWARD"):
        if not _has_decl(save_text, required):
            _err(f"snapshot missing :{required} chain declaration; refusing restore")
            return False
    new_table = _rewrite_table(save_text, rules)
    # Stability check: re-snapshot and compare the STABLE core (rules/policies/chain set, with
    # timestamp comments and packet counters removed). If a concurrent writer changed the rules in
    # between, abort rather than clobbering that change with a restore built from an older snapshot.
    save2 = _vm(["sh", "-c", "iptables-save -t filter 2>/dev/null"])
    if save2.returncode != 0 or _snapshot_core(save2.stdout or "") != _snapshot_core(save_text):
        _err("firewall table changed during install (concurrent writer); aborting")
        return False
    restore_res = _vm_restore(new_table)
    if restore_res.returncode != 0:
        _err(f"iptables-restore failed (rc={restore_res.returncode}): {_decode(restore_res.stderr)}")
        return False
    if not _verify_resolved(gateway, proxy_ip, proxy_port):
        _err("post-restore verify failed")
        return False
    return True


def _absent_match(net: str, err: str) -> bool:
    """True iff Docker's error identifies THIS exact network as missing. The name must not match
    as a prefix of a longer name (e.g. 'secbench-scoped' must not satisfy 'secbench-scoped-old')."""
    netl = re.escape(net.lower())
    name = netl + r"(?![-_.a-zA-Z0-9])"
    errl = err.lower()
    return bool(re.search(rf"no such network:?\s+{name}", errl)
                or re.search(rf"network\s+{name}\s+not\s+found", errl))


def _network_profile(net: str, subnet: str) -> str:
    """Classify a Docker network against the managed profile:
    "managed" (matches the required profile), "absent" (does not exist), "foreign" (exists but
    does NOT match the profile), or "unknown" (cannot inspect)."""
    chk = subprocess.run(["docker", "network", "inspect", net], capture_output=True, text=True)
    if chk.returncode != 0:
        err = (chk.stderr or "").lower()
        return "absent" if _absent_match(net, err) else "unknown"
    try:
        info = json.loads(chk.stdout or "[]")[0]
    except Exception:
        return "unknown"
    if not isinstance(info, dict):
        return "unknown"
    # Any required field we cannot read (missing or null) makes the profile UNKNOWN, not "foreign":
    # "foreign" means we successfully read a complete profile that does not match.
    driver = info.get("Driver")
    internal = info.get("Internal")
    enable_ipv6 = info.get("EnableIPv6")
    opts = info.get("Options")
    ipam = info.get("IPAM")
    if (driver is None or internal is None or enable_ipv6 is None
            or not isinstance(opts, dict) or not isinstance(ipam, dict)):
        return "unknown"
    config = ipam.get("Config")
    if not isinstance(config, list):
        return "unknown"
    if (driver == "bridge"
            and internal is False
            and enable_ipv6 is False
            and len(config) == 1                       # exactly one IPAM entry
            and config[0].get("Subnet") == subnet      # that one entry is the expected subnet
            and opts.get("com.docker.network.bridge.enable_icc") == "false"):
        return "managed"
    return "foreign"


def fail_closed_ready() -> bool:
    """True when the two tool networks exist and match the required profile (bridge driver,
    non-internal, IPv6 explicitly disabled, ICC explicitly off, EXACTLY one IPv4 subnet)."""
    if not _docker_available():
        return False
    for net, subnet in ((os.environ.get("AGENT_DOCKER_NETWORK", "secbench-scoped"), SCOPED_SUBNET),
                        (os.environ.get("AGENT_EXT_NETWORK", "secbench-ext"), EXT_SUBNET)):
        if _network_profile(net, subnet) != "managed":
            return False
    return True


def ensure_networks() -> bool:
    """Create the two isolated tool networks idempotently (fail closed on profile mismatch). Runs
    under the same host-side lock as install/cleanup so it cannot recreate a network mid-cleanup.
    Creation is attempted ONLY on a CONFIRMED absence (an unknown inspection fails closed)."""
    if not _docker_available():
        return False
    try:
        with _Lock():
            if not _reconcile_fence():
                _err("an unconfirmed Docker mutation is still in flight; refusing network changes")
                return False
            for net, subnet in ((os.environ.get("AGENT_DOCKER_NETWORK", "secbench-scoped"), SCOPED_SUBNET),
                                (os.environ.get("AGENT_EXT_NETWORK", "secbench-ext"), EXT_SUBNET)):
                p = _network_profile(net, subnet)
                if p == "managed":
                    continue  # already present and correct
                if p == "unknown":
                    _err(f"cannot inspect network {net}; refusing to create")
                    return False
                if p == "foreign":
                    _err(f"network {net} exists with a non-managed profile; refusing to touch it")
                    return False
                # p == "absent": confirmed missing -> create
                res = subprocess.run([
                    "docker", "network", "create", net,
                    "-o", "com.docker.network.bridge.enable_icc=false",
                    "--subnet", subnet,
                ], capture_output=True, text=True)
                if res.returncode != 0:
                    _err(f"network create {net} failed: {_decode(res.stderr)}")
                    return False
            return fail_closed_ready()
    except RuntimeError:
        return False


def install(host_gateway: str = "", proxy: str = "") -> bool:
    """Install the policy (idempotent, serialized). Fails closed if networks are missing or the
    effective policy does not verify afterward. The network-readiness check runs INSIDE the lock
    so a concurrent cleanup cannot invalidate it between the check and the firewall transaction."""
    try:
        gw, pip, ppt = resolve_endpoints(host_gateway, proxy)
    except ValueError:
        return False
    try:
        with _Lock():
            if not _reconcile_fence():
                _err("an unconfirmed Docker mutation is still in flight; refusing install")
                return False
            if not fail_closed_ready():
                return False
            return _install_atomic(gw, pip, ppt)
    except RuntimeError:
        return False


def replace(host_gateway: str = "", proxy: str = "") -> bool:
    """Replace the policy (same transactional install path; quiescent-start invariant)."""
    return install(host_gateway, proxy)


def _iptables_absent() -> bool:
    """True only if the MANAGED iptables objects are provably gone: the chain is not declared
    (not merely empty), the DOCKER-USER jump is absent, and both INPUT DROPs are absent."""
    res = _vm(["sh", "-c", "iptables-save -t filter 2>/dev/null"])
    if res.returncode != 0:
        return False  # cannot prove absence
    txt = res.stdout or ""
    if not txt.strip():
        return False  # an empty/partial snapshot cannot prove absence
    if _has_decl(txt, CHAIN):
        return False
    chains = _parse_chains(txt)
    if any(ln == f"-A DOCKER-USER -j {CHAIN}" for ln in (chains.get("DOCKER-USER") or [])):
        return False
    inp = chains.get("INPUT") or []
    for d in (f"-A INPUT -s {SCOPED_SUBNET} -j DROP", f"-A INPUT -s {EXT_SUBNET} -j DROP"):
        if d in inp:
            return False
    return True


def _network_state(net: str) -> str:
    """Tri-state Docker network presence: "present" / "absent" / "unknown" (daemon unreachable or
    inspection error). A nonzero `network inspect` is NOT assumed to mean "absent" unless the
    error names THIS EXACT network as missing."""
    chk = subprocess.run(["docker", "network", "inspect", net], capture_output=True, text=True)
    if chk.returncode == 0:
        return "present"
    err = (chk.stderr or "").lower()
    return "absent" if _absent_match(net, err) else "unknown"


def cleanup() -> bool:
    """Remove the managed networks, hooks, and chain; report success only if every managed object
    is provably gone (not merely "the policy is no longer effective").

    Networks are removed FIRST and only if they match the managed profile (a FOREIGN network that
    happens to share the name is left alone): if a managed network cannot be removed (still in
    use), the firewall stays in place (fail-closed)."""
    if not _docker_available():
        _err("docker CLI unavailable; cannot prove cleanup")
        return False
    try:
        with _Lock():
            if not _reconcile_fence():
                _err("an unconfirmed Docker mutation is still in flight; refusing cleanup")
                return False
            pairs = ((os.environ.get("AGENT_DOCKER_NETWORK", "secbench-scoped"), SCOPED_SUBNET),
                     (os.environ.get("AGENT_EXT_NETWORK", "secbench-ext"), EXT_SUBNET))
            # 1. Remove MANAGED networks first (never touch a foreign/absent network).
            for net, subnet in pairs:
                p = _network_profile(net, subnet)
                if p == "unknown":
                    _err(f"cannot inspect network {net}; keeping firewall")
                    return False
                if p == "managed":
                    subprocess.run(["docker", "network", "rm", net], capture_output=True, text=True)
            # 2. Verify every managed network is gone; a foreign network is left alone (not ours).
            for net, subnet in pairs:
                p = _network_profile(net, subnet)
                if p == "managed":
                    _err(f"managed network {net} still present; keeping firewall")
                    return False
                if p == "unknown":
                    _err(f"cannot verify network {net} removed; keeping firewall")
                    return False
            # 3. Only now remove the firewall policy (a MUTATION -> managed by the completion fence).
            res = _vm(["sh", "-c", (
                f"iptables -D DOCKER-USER -j {CHAIN} 2>/dev/null || true; "
                f"iptables -D INPUT -s {SCOPED_SUBNET} -j DROP 2>/dev/null || true; "
                f"iptables -D INPUT -s {EXT_SUBNET} -j DROP 2>/dev/null || true; "
                f"iptables -F {CHAIN} 2>/dev/null || true; "
                f"iptables -X {CHAIN} 2>/dev/null || true"
            )], mutate=True)
            if res.returncode != 0:
                _err(f"iptables cleanup failed (rc={res.returncode}): {_decode(res.stderr)}")
                return False
            if not _iptables_absent():
                _err("managed iptables objects still present after cleanup")
                return False
            return True
    except RuntimeError:
        return False


def live_gate_open() -> bool:
    """The unconditional live-execution gate: OPEN only when no unconfirmed Docker mutation is in
    flight (no fence), the networks match, AND the effective policy verifies. No env flag or
    fallback bypasses this."""
    return (not _fence_set()) and fail_closed_ready() and verify()
