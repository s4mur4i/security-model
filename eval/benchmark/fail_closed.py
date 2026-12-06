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


def _vm(cmd: list[str]) -> subprocess.CompletedProcess:
    """Run a command inside the daemon VM (privileged, host netns). Never raises: a timeout or
    launch failure (e.g. docker daemon down) is returned as a nonzero CompletedProcess so callers
    fail closed instead of propagating an exception."""
    argv = (["docker", "run", "--rm", "--privileged", "--pid=host", "--network=host",
             "alpine:latest", "nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--"] + cmd)
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess(cmd, 124, e.stdout or "", e.stderr or "")
    except OSError as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


def _docker_available() -> bool:
    return shutil.which("docker") is not None


def _decode(raw) -> str:
    return raw.decode("utf-8", "replace").strip() if isinstance(raw, bytes) else str(raw or "").strip()


def _pid_alive(pid: int):
    """Tri-state liveness probe: True = alive, False = definitely dead, None = UNKNOWN (a denied
    probe is NOT proof of death — treating it as dead could reclaim a live lock).

    `os.kill(pid, 0)` is the canonical existence probe on POSIX, but on Windows it TERMINATES the
    target (verified: child process died with exit 0xC0000142). Use `OpenProcess` on Windows."""
    if os.name == "nt":
        try:
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if handle:
                kernel32.CloseHandle(handle)
                return True
            err = ctypes.get_last_error()
            # ERROR_INVALID_PARAMETER (87) = no such pid -> definitely dead.
            # Any other error (e.g. ERROR_ACCESS_DENIED 5) = unknown -> do NOT treat as dead.
            return False if err == 87 else None
        except Exception:
            return None  # cannot determine liveness -> unknown (do not reclaim)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False  # no such process
    except PermissionError:
        return None  # process exists but we cannot signal it -> unknown
    except (OSError, ValueError):
        return None


class _Lock:
    """Host-side exclusive lock (atomic mkdir + lease) serializing mutations, with stale-lease
    recovery so a hard process death does not permanently wedge the policy manager.

    Correctness notes (per critic v6/v7):
    * a LIVE owner always holds the lock regardless of lease age (we never reclaim an active
      mutation); a denied liveness probe (UNKNOWN) is also NOT reclaimed;
    * a missing owner file is NOT treated as stale while the lockdir is young — that window is the
      winner's `mkdir`-to-`owner` write, and treating it as stale would admit two concurrent
      owners (TOCTOU); an OLD missing-owner lockdir (winner crashed before writing) IS reclaimed;
    * stale reclamation and release both use an atomic `os.rename` to quarantine, so two
      contenders cannot both delete the same generation or delete a newly acquired lock."""

    LOCK_TIMEOUT = 300.0  # seconds a dead/missing owner's lockdir must age before reclaim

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
                if self._try_reclaim():
                    continue  # we (or another contender) reclaimed; retry the atomic mkdir
                raise RuntimeError("another policy mutation is in progress")
        raise RuntimeError("another policy mutation is in progress")

    def _owner_alive(self):
        """True if a live pid owns the lock; False if dead; None if no owner file yet or liveness
        cannot be determined (unknown)."""
        try:
            with open(os.path.join(self.path, "owner"), encoding="utf-8") as f:
                parts = f.read().split()
            if not parts:
                return False
            return _pid_alive(int(parts[0]))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return False

    def _owner_pid(self, path=None) -> int | None:
        p = path or self.path
        try:
            with open(os.path.join(p, "owner"), encoding="utf-8") as f:
                parts = f.read().split()
            return int(parts[0]) if parts else None
        except (FileNotFoundError, OSError, ValueError):
            return None

    def _stale(self) -> bool:
        import time
        try:
            age = time.time() - os.stat(self.path).st_mtime
        except OSError:
            return True  # lockdir vanished mid-check -> nothing to contend with
        try:
            with open(os.path.join(self.path, "owner"), encoding="utf-8") as f:
                parts = f.read().split()
        except FileNotFoundError:
            parts = None  # no owner file yet
        except OSError:
            return False  # unreadable metadata -> UNKNOWN ownership -> do NOT reclaim
        if parts is None:
            # no owner file: a young dir is the winner's mkdir->write window (NOT stale); an old
            # dir is a winner that crashed before writing owner (stale).
            return age > self.LOCK_TIMEOUT
        try:
            pid = int(parts[0]) if parts else None
        except ValueError:
            return False  # unparseable owner -> UNKNOWN -> do NOT reclaim
        if pid is None:
            return age > self.LOCK_TIMEOUT  # empty owner file ~ missing -> crashed before write
        alive = _pid_alive(pid)
        if alive is True:
            return False  # live owner holds the lock, even past LOCK_TIMEOUT
        if alive is None:
            return False  # unknown liveness -> do NOT reclaim a possibly-live owner
        return age > self.LOCK_TIMEOUT  # definitely dead -> reclaim after grace

    def _try_reclaim(self) -> bool:
        """Atomically reclaim a stale lockdir by renaming it to a unique quarantine path, then
        RE-VERIFYING the quarantined generation is actually stale before deleting it. This makes
        the rename conditional on the generation inspected: if a live owner's fresh lock snuck in
        between the staleness check and the rename, we restore it and fail closed instead of
        deleting a live lock."""
        import time
        if not self._stale():
            return False
        quarantine = f"{self.path}.reclaim-{os.getpid()}-{int(time.time() * 1000)}"
        try:
            os.rename(self.path, quarantine)
        except FileNotFoundError:
            return True  # another contender already reclaimed, or the owner released it
        except OSError:
            return False  # could not atomically reclaim -> give up (fail closed)
        moved = _Lock()
        moved.path = quarantine
        if moved._stale():
            shutil.rmtree(quarantine, ignore_errors=True)
            return True  # reclaimed a genuinely stale generation
        # We moved a LIVE owner's fresh lock (race). Restore it and fail closed.
        try:
            os.rename(quarantine, self.path)
        except OSError:
            pass
        return False

    def __exit__(self, *exc):
        # Release only the lockdir WE still own: rename to quarantine, then verify the moved
        # generation's owner is our pid before deleting. If we somehow lost ownership, restore it.
        import time
        quarantine = f"{self.path}.release-{os.getpid()}-{int(time.time() * 1000)}"
        try:
            os.rename(self.path, quarantine)
        except OSError:
            return False  # already moved/removed by someone else
        if self._owner_pid(quarantine) == os.getpid():
            shutil.rmtree(quarantine, ignore_errors=True)
        else:
            try:
                os.rename(quarantine, self.path)  # not ours -> put it back
            except OSError:
                pass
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
    (``table name 'filter\n' invalid``). Never raises: a timeout or launch failure is returned as
    a nonzero CompletedProcess so the caller fails closed."""
    try:
        return subprocess.run(
            ["docker", "run", "--rm", "-i", "--privileged", "--pid=host", "--network=host",
             "alpine:latest", "nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--", "iptables-restore"],
            input=table.encode("utf-8"), capture_output=True, timeout=120,
        )
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess([], 124, e.stdout or b"", e.stderr or b"")
    except OSError as e:
        return subprocess.CompletedProcess([], 127, b"", str(e).encode("utf-8", "replace"))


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


def fail_closed_ready() -> bool:
    """True when the two tool networks exist and match the required profile (bridge driver,
    non-internal, IPv6 explicitly disabled, ICC explicitly off, EXACTLY one IPv4 subnet)."""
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
        opts = info.get("Options") or {}
        subnets = [c.get("Subnet") for c in (info.get("IPAM", {}).get("Config") or []) if c.get("Subnet")]
        if (info.get("Driver") != "bridge"
                or info.get("Internal") is not False
                or subnets != [subnet]  # exactly ONE IPv4 subnet, no IPv6 / extra configs
                or info.get("EnableIPv6") is not False  # must be EXPLICITLY false
                or opts.get("com.docker.network.bridge.enable_icc") != "false"):
            return False
    return True


def ensure_networks() -> bool:
    """Create the two isolated tool networks idempotently (fail closed on profile mismatch). Runs
    under the same host-side lock as install/cleanup so it cannot recreate a network mid-cleanup."""
    if not _docker_available():
        return False
    try:
        with _Lock():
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
    error names THIS network as missing."""
    chk = subprocess.run(["docker", "network", "inspect", net], capture_output=True, text=True)
    if chk.returncode == 0:
        return "present"
    err = (chk.stderr or "").lower()
    netl = net.lower()
    # Different backends phrase "absent" differently: "No such network: X" (Docker CLI) vs
    # "network X not found" (Docker Desktop daemon error). Require the network NAME to appear so an
    # unrelated "not found" is not misread as THIS network being absent.
    if netl in err and ("no such network" in err or "not found" in err):
        return "absent"
    return "unknown"


def cleanup() -> bool:
    """Remove the managed networks, hooks, and chain; report success only if every managed object
    is provably gone (not merely "the policy is no longer effective").

    Networks are removed FIRST: if a network cannot be removed (still in use), the firewall stays
    in place (fail-closed), instead of removing the filter and leaving a live network unprotected."""
    if not _docker_available():
        _err("docker CLI unavailable; cannot prove cleanup")
        return False
    try:
        with _Lock():
            nets = (os.environ.get("AGENT_DOCKER_NETWORK", "secbench-scoped"),
                    os.environ.get("AGENT_EXT_NETWORK", "secbench-ext"))
            # 1. Remove networks first (fail-closed: keep the firewall if any network remains).
            for net in nets:
                subprocess.run(["docker", "network", "rm", net], capture_output=True, text=True)
            for net in nets:
                state = _network_state(net)
                if state != "absent":
                    _err(f"network {net} not removed ({state}); keeping firewall")
                    return False
            # 2. Only now remove the firewall policy.
            res = _vm(["sh", "-c", (
                f"iptables -D DOCKER-USER -j {CHAIN} 2>/dev/null || true; "
                f"iptables -D INPUT -s {SCOPED_SUBNET} -j DROP 2>/dev/null || true; "
                f"iptables -D INPUT -s {EXT_SUBNET} -j DROP 2>/dev/null || true; "
                f"iptables -F {CHAIN} 2>/dev/null || true; "
                f"iptables -X {CHAIN} 2>/dev/null || true"
            )])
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
    """The unconditional live-execution gate: OPEN only when the networks match AND the
    effective policy verifies. No env flag or fallback bypasses this."""
    return fail_closed_ready() and verify()
