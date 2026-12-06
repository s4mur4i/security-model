#!/usr/bin/env python3
"""Minimal, auditable fail-closed network policy manager (F00a).

Owns the DOCKER-USER/INPUT iptables policy for the single-operator benchmark sandbox.

Invariant (quiescent-start): the policy is installed/replaced only at benchmark startup, under
an exclusive host-side lock, BEFORE any lab or tool container is launched. No tool can send
traffic during a replacement, so a flush-then-rebuild of the managed chain (with `set -e`) is
safe here; the live gate stays CLOSED unless the EFFECTIVE policy verifies afterward.

All iptables operations run inside the Docker daemon VM (privileged, host netns).
"""
import hashlib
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


def _remove_path(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


FENCE_PATH = os.path.join(tempfile.gettempdir(), "secbench-failclosed.fence")
FENCE_DIR = os.path.join(tempfile.gettempdir(), "secbench-failclosed-fence")
EPOCH_PATH = os.path.join(FENCE_DIR, "epoch")
EPOCH_INIT_PATH = os.path.join(FENCE_DIR, "initialized")
ISSUED_PATH = os.path.join(FENCE_DIR, "last-issued")
COMPLETED_PATH = os.path.join(FENCE_DIR, "last-completed")
# The worker container image is pinned by digest so a floating `alpine:latest` cannot silently
# change the nsenter/iptables tooling between runs (supply-chain hardening, B12).
ALPINE_IMAGE = "alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
# The worker checks this token BEFORE mutating; if the epoch no longer matches, it exits without
# touching the firewall. Reconciliation bumps the epoch, so a not-yet-materialized dispatch (a
# pending `docker run` that creates its container AFTER the owner died) aborts instead of mutating.
_GUARD = 'if [ "$(cat /fence/epoch 2>/dev/null)" = "{e}" ]; then exec "$@"; else exit 125; fi'


def _epoch_read():
    """Return the current epoch (int), or None if it is absent, empty, unreadable, invalid, or
    NEGATIVE (the epoch domain is non-negative) — an ABSENT epoch is always UNKNOWN (never
    synthesized as 0). Only `_epoch_ensure` (via exclusive marker creation) may publish the initial 0."""
    try:
        with open(EPOCH_PATH, encoding="utf-8") as f:
            v = int(f.read().strip())
        return v if v >= 0 else None
    except (OSError, ValueError):
        return None


def _epoch_ensure():
    """Return the current epoch (int), or None if it cannot be determined. First use is authorized
    by an EXCLUSIVE marker creation (`O_CREAT|O_EXCL`), so a transient lookup error can never be
    mistaken for absence. Partial initialization and epoch-state loss are refused (fail closed)
    rather than treated as usable state.

    On a genuine first bootstrap, the `initialized` marker is created exclusively and THEN the epoch
    is published, so a VALID epoch always implies the marker exists."""
    os.makedirs(FENCE_DIR, exist_ok=True)
    # Distinguish CONFIRMED absence from a lookup/read error: only confirmed absence may authorize
    # first use. A transient read error must NOT be mistaken for absence.
    try:
        os.stat(EPOCH_PATH)
        epoch_present = True
    except FileNotFoundError:
        epoch_present = False
    except OSError:
        return None  # epoch lookup unknown -> refuse

    if epoch_present:
        cur = _epoch_read()
        if cur is None:
            return None  # present but unreadable/invalid -> refuse (do NOT create the marker)
        try:
            os.stat(EPOCH_INIT_PATH)
            return cur  # initialized and consistent
        except FileNotFoundError:
            return None  # marker lost but epoch survives -> inconsistent -> refuse
        except OSError:
            return None  # marker lookup unknown -> refuse

    # CONFIRMED epoch absence -> genuine first use via EXCLUSIVE marker creation.
    try:
        fd = os.open(EPOCH_INIT_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    except FileExistsError:
        return None  # marker exists but no epoch -> loss/partial -> refuse
    except OSError:
        return None  # cannot examine/create the marker -> UNKNOWN (fail closed)
    # Publish epoch 0 with a NO-OVERWRITE create.
    try:
        fd = os.open(EPOCH_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.write(fd, b"0")
        os.close(fd)
    except FileExistsError:
        _remove_path(EPOCH_INIT_PATH)  # a concurrent creator won -> undo our marker
        return None
    except OSError:
        _remove_path(EPOCH_INIT_PATH)  # partial bootstrap -> refuse on retry
        return None
    return _epoch_read()


def _epoch_write(v: int) -> bool:
    """Write the epoch to `v` ATOMICALLY and confirm it persisted."""
    os.makedirs(FENCE_DIR, exist_ok=True)
    tmp = EPOCH_PATH + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(str(v))
        os.replace(tmp, EPOCH_PATH)
    except OSError:
        _remove_path(tmp)
        return False
    return _epoch_read() == v


def _epoch_bump(cur=None) -> bool:
    """Increment the epoch ATOMICALLY and CONFIRM the new value is durable. When `cur` is supplied it
    MUST be the validated predecessor (no second read), so the published value is derived from a
    checked state. Returns False if the predecessor is UNKNOWN or the bump did not persist."""
    if cur is None:
        cur = _epoch_read()  # strict: None on absence/unreadable -> no synthesized predecessor
    if cur is None:
        return False
    return _epoch_write(cur + 1)


def _issue_token():
    """Issue a FRESH, strictly-increasing token for a dispatch: bootstrap the store if needed, read
    the current epoch, return `epoch + 1`, and advance the epoch to that token so the worker's guard
    matches it. Returns None on failure (fail closed). Each dispatch thus gets a unique token even
    after a success (which does not itself bump the epoch)."""
    base = _epoch_ensure()
    if base is None:
        return None
    token = base + 1
    if not _epoch_write(token):
        return None
    return token


def _epoch_store_ready() -> bool:
    """True only if the epoch store is CONSISTENT: both the initialized marker and a readable,
    non-negative epoch are present. The live gate requires this so a regressed/lost epoch cannot be
    mistaken for a clean state."""
    try:
        os.stat(EPOCH_INIT_PATH)
        os.stat(EPOCH_PATH)
    except OSError:
        return False
    return _epoch_read() is not None


def _issued_write(name: str, token: int) -> bool:
    """Record the highest issued dispatch's WORKER NAME + token (a monotonic high-water mark, never
    cleared) ATOMICALLY, with an integrity tag. Binding the name here lets recovery reject a fence
    whose name was corrupted but retains a valid tag, and a missing fence is not inferred 'no
    dispatch'."""
    os.makedirs(FENCE_DIR, exist_ok=True)
    tmp = ISSUED_PATH + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(f"{name} {token} {_fence_checksum(name, token)}")
        os.replace(tmp, ISSUED_PATH)
        return True
    except OSError:
        _remove_path(tmp)
        return False


def _issued_read():
    """Return the highest issued (name, token), or (None, None) if absent/unreadable/invalid/
    negative/tag-mismatched. An absent `last-issued` is UNKNOWN, not 'never issued'."""
    try:
        with open(ISSUED_PATH, encoding="utf-8") as f:
            parts = f.read().split()
    except (OSError, UnicodeDecodeError):
        return None, None
    if len(parts) != 3:
        return None, None
    name = parts[0]
    try:
        token = int(parts[1])
    except ValueError:
        return None, None
    if token < 0 or parts[2] != _fence_checksum(name, token):
        return None, None
    return name, token


def _completed_write(token: int) -> bool:
    """Record that the dispatch issued with `token` has been CONFIRMED completed (worker gone AND,
    for revocation, its token revoked). Durable, monotonic high-water mark."""
    os.makedirs(FENCE_DIR, exist_ok=True)
    tmp = COMPLETED_PATH + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(str(token))
        os.replace(tmp, COMPLETED_PATH)
        return True
    except OSError:
        _remove_path(tmp)
        return False


def _completed_read():
    """Return the highest confirmed-completed token, or None if absent/unreadable/invalid/negative."""
    try:
        with open(COMPLETED_PATH, encoding="utf-8") as f:
            v = int(f.read().strip())
        return v if v >= 0 else None
    except (OSError, ValueError):
        return None


def _no_outstanding_dispatch() -> bool:
    """True only if every issued token has a CONFIRMED completion record: `last-completed >=
    last-issued`. A missing/unreadable record is NOT 'no dispatch' (fail closed). This is a SEPARATE
    record from the epoch, so 'revoked' (epoch advanced) is not mistaken for 'completed' (worker
    confirmed gone after revocation)."""
    _name, issued = _issued_read()
    completed = _completed_read()
    if issued is None or completed is None:
        return False  # unknown -> do not infer safety
    return completed >= issued


def _can_dispatch() -> bool:
    """True only if it is safe to issue a NEW mutation dispatch. First use is authorized ONLY by a
    verified (marker-less) initialization; once initialized, a missing/unreadable/invalid
    `last-issued` is NOT 'never issued' (fail closed). Otherwise every issued token must be
    confirmed completed."""
    _name, issued = _issued_read()
    if issued is None:
        # 'last-issued' absent/unreadable: permit only a genuine first use (no initialized marker).
        try:
            os.stat(EPOCH_INIT_PATH)
            return False  # initialized but last-issued missing/unreadable -> refuse
        except FileNotFoundError:
            return True  # never initialized -> first use (bootstrap)
        except OSError:
            return False  # marker lookup unknown -> refuse
    completed = _completed_read()
    if completed is None:
        return False  # issued but no completion record -> refuse a new dispatch
    return completed >= issued


def _fence_set():
    """Tri-state fence presence: True (present), False (CONFIRMED absent), or None (unknown — a
    lookup error). Only confirmed absence may permit proceeding without reconciliation."""
    try:
        os.stat(FENCE_PATH)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return None


def _fence_checksum(name: str, epoch: int) -> str:
    """Integrity tag binding the worker identity (name) to the issued generation, so a corrupted
    record that retains the token but names a DIFFERENT worker is detected as malformed."""
    return hashlib.sha256(f"{name} {epoch}".encode("utf-8")).hexdigest()[:16]


def _fence_write(name: str, epoch: int) -> bool:
    """Record a mutation's container name AND epoch AND an integrity tag, ATOMICALLY (temp +
    os.replace). Returns False if the record could not be written (the caller must then FAIL CLOSED
    rather than dispatch)."""
    tmp = FENCE_PATH + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(f"{name} {epoch} {_fence_checksum(name, epoch)}")
        os.replace(tmp, FENCE_PATH)
        return True
    except OSError:
        _remove_path(tmp)
        return False


def _fence_read():
    """Return (name, issued_epoch) from the fence, or ("", None) if unreadable/malformed. The
    record must be EXACTLY `name epoch checksum` AND the checksum must match, so a record whose name
    was corrupted (but is still syntactically valid) is rejected rather than trusted."""
    try:
        with open(FENCE_PATH, encoding="utf-8") as f:
            parts = f.read().split()
    except (OSError, UnicodeDecodeError):
        return "", None
    if len(parts) != 3:
        return "", None  # malformed record (wrong field count)
    name = parts[0]
    try:
        epoch = int(parts[1])
    except ValueError:
        return name, None
    if epoch < 0:
        return name, None  # impossible (negative) generation
    if parts[2] != _fence_checksum(name, epoch):
        return name, None  # integrity tag mismatch -> corrupted -> do NOT trust
    return name, epoch


def _fence_clear() -> bool:
    try:
        os.remove(FENCE_PATH)
        return True
    except FileNotFoundError:
        return True  # confirmed absent
    except OSError:
        return False  # removal/lookup error -> unknown (not confirmed clear)


def _container_state(name: str) -> str:
    """Tri-state: "present" (exists), "gone" (provably no such container), or "unknown" (daemon
    unreachable / inspection error — NOT assumed to mean absent)."""
    try:
        chk = subprocess.run(["docker", "inspect", name], capture_output=True, text=True, timeout=30)
    except (subprocess.TimeoutExpired, OSError):
        return "unknown"
    if chk.returncode == 0:
        return "present"
    err = (chk.stderr or "").lower()
    # Only a "no such container/object: <exact name>" is "gone"; an unrelated "no such file or
    # directory" (a daemon error) is NOT absence.
    name_re = re.escape(name.lower()) + r"(?![-_.a-zA-Z0-9])"
    if re.search(rf"no such (container|object):?\s*{name_re}", err):
        return "gone"
    return "unknown"


def _container_gone(name: str) -> bool:
    return _container_state(name) == "gone"


def _container_cleanup(name: str) -> bool:
    try:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=30)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return _container_gone(name)


def _reconcile_fence(known_name=None, known_issued=None) -> bool:
    """If a fence is set (a prior mutation's daemon worker may still be active), revoke it and clear
    the fence. Returns True iff the fence is now clear AND the worker's epoch has been revoked.

    If the caller KNOWS the dispatched (name, issued) pair (the timeout/nonzero-exit path), that pair
    is authoritative: the fence is re-written to it if absent or mismatched, so the known dispatch is
    ALWAYS revoked (and a failure leaves the record for the gate and a later retry), never an
    early `True`."""
    name, issued = known_name, known_issued
    if name is None:
        state = _fence_set()
        if state is None:
            return False  # fence lookup error -> UNKNOWN -> fail closed
        if state is False:
            # No fence: a NEW dispatch may proceed only if no prior issued token is unconfirmed.
            # A missing fence is not proof that no earlier worker is outstanding.
            return _can_dispatch()
        name, issued = _fence_read()
        if not name or not re.match(r"^secbench-\d+-\d+$", name) or issued is None:
            # Unreadable/malformed record: we cannot determine the issued generation, so a bump
            # CANNOT be proven to revoke it. Fail closed WITHOUT changing the epoch or the fence.
            return False
        # The fence's worker identity must match the durable last-issued binding; otherwise the
        # fence name was corrupted (a valid-looking but wrong worker) -> fail closed.
        issued_name, issued_token = _issued_read()
        if issued_token is None or issued_name != name or issued_token != issued:
            _err("fence record disagrees with the durable issued record; refusing recovery")
            return False
    else:
        # Known dispatch is authoritative. If the stored fence is absent or disagrees, (re)write it
        # (best effort) so the record reflects the known worker; the EPOCH BUMP below is the actual
        # revocation, so a fence-write failure must not skip it (a later call can still revoke via
        # the epoch, and the gate is kept closed by the epoch-store check until then).
        state = _fence_set()
        if state is None:
            return False
        if state is False or _fence_read() != (name, issued):
            _fence_write(name, issued)
    # The store must be CONSISTENT (marker + epoch present) before any revocation.
    if not os.path.exists(EPOCH_INIT_PATH):
        _err("initialization marker missing while a mutation fence is set; refusing recovery")
        return False
    if not os.path.exists(EPOCH_PATH):
        _err("epoch state lost while a mutation fence is set; refusing recovery")
        return False
    # MONOTONIC PRE-CHECK: the current epoch must be >= issued, so a bump will ADVANCE past it.
    cur = _epoch_read()
    if cur is None or cur < issued:
        _err("epoch regressed below the issued generation; refusing recovery")
        return False
    # REVOKE first: advance the epoch past the issued token so a not-yet-materialized worker aborts
    # when (if) it appears. A worker that already passed its guard is handled by the poll below.
    if not _epoch_bump(cur):
        return False  # could not revoke the epoch -> leave the fence set (fail closed)
    new = _epoch_read()
    if new is None or new <= issued:
        return False
    # CONFIRM GONE after revocation: poll until the named container is provably gone. This removes a
    # worker that already passed its guard AND catches a late-materialized worker (which aborts via
    # the bumped guard and exits). Only AFTER this is the dispatch "completed".
    _container_cleanup(name)
    import time
    deadline = time.time() + 5.0
    while True:
        st = _container_state(name)
        if st == "gone":
            break
        if st == "present":
            _container_cleanup(name)
        if time.time() >= deadline:
            return False  # still not provably gone -> fence remains (fail closed)
        time.sleep(0.2)
    # Record the SEPARATE completion record, then clear the fence.
    if not _completed_write(issued):
        return False
    return _fence_clear()


def _docker_run(argv: list[str], input_bytes=None, timeout: int = 120, mutate: bool = False,
                issued=None) -> subprocess.CompletedProcess:
    """Run a `docker run` command with a unique name, cleaning up the container afterward.

    MUTATING operations (`mutate=True`) manage a PERSISTENT completion fence with WRITE-AHEAD
    intent recording: the fence (container name + the issued epoch it was dispatched with) is
    written BEFORE dispatch (fail closed if it cannot be recorded), the worker runs under an epoch
    guard bound to that SAME token, and the fence is cleared only when the worker is provably
    finished (normal exit) or its issued generation has been revoked and it is provably gone
    (timeout/nonzero). If the worker cannot be confirmed stopped, the fence REMAINS so later
    mutations and the live gate stay closed until `_reconcile_fence` bumps the epoch and removes
    the worker — even if this process dies. Read-only operations (`mutate=False`, e.g.
    `iptables-save`) never touch the fence, so a concurrent verify() cannot clear a mutation's
    fence. Never raises."""
    import time
    name = f"secbench-{os.getpid()}-{time.time_ns()}"
    full = ["docker", "run", "--rm", "--name", name] + argv
    text = input_bytes is None

    def _result(rc, out, err):
        out = out or ("" if text else b"")
        err = err or ("" if text else b"")
        if text and isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if text and isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return subprocess.CompletedProcess(argv, rc, out, err)

    if mutate:
        # The guard and the fence MUST bind the SAME token: the caller computed `issued` once and
        # passes it here, so a state change between reads cannot make them diverge.
        if issued is None:
            return _result(127, None, "cannot determine fence epoch (write-ahead failed)")
        if not _fence_write(name, issued):
            return _result(127, None, "cannot record mutation fence (write-ahead failed)")
        # Record the issued high-water mark (worker name + token, durable, never cleared) so a later
        # fence loss cannot be mistaken for 'no dispatch' AND a corrupted fence name is detected.
        # REQUIRED: if it cannot be recorded, roll the fence back and fail closed (no dispatch).
        if not _issued_write(name, issued):
            _fence_clear()
            return _result(127, None, "cannot record issued high-water mark (write-ahead failed)")
    try:
        proc = subprocess.Popen(
            full,
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except OSError as e:
        if mutate:
            _fence_clear()  # no worker was spawned -> nothing to fence
        return _result(127, None, str(e))
    try:
        out, err = proc.communicate(input=input_bytes, timeout=timeout)
        rc = proc.returncode if proc.returncode is not None else 1
    except subprocess.TimeoutExpired as e:
        out, err = e.stdout, e.stderr
        rc = 124
        if mutate:
            # Uncertain outcome: REVOKE the epoch (so any late/lingering worker aborts) and reconcile
            # the fence (rm -f container, poll, clear) — never clear without a bump. Pass the KNOWN
            # dispatched pair so a stored record that disagrees is rejected.
            _reconcile_fence(name, issued)
        else:
            _container_cleanup(name)
        try:
            proc.communicate(timeout=30)
        except Exception:
            pass
        return _result(rc, out, err)
    if mutate:
        if rc == 0:
            # Confirmed completion: the worker exited successfully. Clean up, record the completion
            # (worker gone), then clear the fence. If any step is not provable, do NOT report success.
            _container_cleanup(name)
            if _container_gone(name) and _completed_write(issued) and _fence_clear():
                pass  # success
            else:
                rc = 1  # completion unconfirmed -> report failure
        else:
            # A nonzero client exit is not a definitive completion (a Docker CLI error leaves the
            # daemon-side outcome uncertain). Reconcile: bump epoch + rm -f + poll + clear.
            _reconcile_fence(name, issued)
    else:
        _container_cleanup(name)
    return _result(rc, out, err)


def _vm(cmd: list[str], mutate: bool = False) -> subprocess.CompletedProcess:
    """Run a command inside the daemon VM (privileged, host netns). `mutate=True` also manages the
    completion fence AND wraps the command with an epoch guard (the worker aborts if the epoch
    changed, so a late materialization cannot mutate). Never raises."""
    argv = ["--privileged", "--pid=host", "--network=host"]
    nsenter = ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--"]
    e = None
    if mutate:
        e = _issue_token()
        if e is None:
            return subprocess.CompletedProcess(cmd, 127, "", "cannot issue fence token (fail closed)")
        # Run the epoch guard in the CONTAINER mount namespace (where /fence is mounted), then
        # exec nsenter only after the epoch check passes.
        argv += ["-v", f"{FENCE_DIR}:/fence:ro"]
        inner = ["sh", "-c", _GUARD.format(e=e), "sh"] + nsenter + list(cmd)
    else:
        inner = nsenter + list(cmd)
    argv += [ALPINE_IMAGE] + inner
    return _docker_run(argv, timeout=120, mutate=mutate, issued=e)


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
             ALPINE_IMAGE, "sh", "-c", "getent ahostsv4 host.docker.internal"],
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
    e = _issue_token()
    if e is None:
        return subprocess.CompletedProcess([], 127, b"", b"cannot issue fence token (fail closed)")
    argv = ["-i", "--privileged", "--pid=host", "--network=host",
            "-v", f"{FENCE_DIR}:/fence:ro",
            ALPINE_IMAGE,
            "sh", "-c", _GUARD.format(e=e), "sh",
            "nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--", "iptables-restore"]
    return _docker_run(argv, input_bytes=table.encode("utf-8"), timeout=120, mutate=True, issued=e)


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
    # Exactly one readable subnet entry is required; anything else (0, 2+, a null/empty entry, or
    # a missing Subnet) is UNKNOWN, not "foreign" — so cleanup retains the firewall on it.
    if not isinstance(config, list) or len(config) != 1:
        return "unknown"
    entry = config[0]
    if not isinstance(entry, dict):
        return "unknown"
    subnet_actual = entry.get("Subnet")
    if not isinstance(subnet_actual, str):
        return "unknown"  # non-string/unreadable Subnet -> unknown, not foreign
    if (driver == "bridge"
            and internal is False
            and enable_ipv6 is False
            and subnet_actual == subnet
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
    lines = txt.splitlines()
    # Require a complete dump: a bare *filter header line, then a bare COMMIT line before any other
    # table header (so an unterminated filter section is NOT certified by another table's COMMIT).
    try:
        fi = lines.index("*filter")
    except ValueError:
        return False
    seen_commit = False
    for ln in lines[fi + 1:]:
        if ln.startswith("*"):
            break  # another table header intervened -> the filter section was not terminated
        if ln == "COMMIT":
            seen_commit = True
            break
    if not seen_commit:
        return False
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
    """The unconditional live-execution gate: OPEN only when, under the host-side lock (so the
    check is serialized against any in-flight mutation), there is no unconfirmed Docker mutation
    (no fence), the networks match, AND the effective policy verifies. If the lock is contended (a
    mutation is running), the gate is CLOSED. No env flag or fallback bypasses this."""
    try:
        with _Lock():
            # Only CONFIRMED absence of a fence, a consistent epoch store, AND no outstanding
            # dispatch (epoch > last-issued) may admit a run. A missing fence is NOT inferred as
            # "no dispatch" — the epoch must have advanced past the last issued token.
            if _fence_set() is not False:
                return False
            if not _epoch_store_ready():
                return False
            if not _no_outstanding_dispatch():
                return False
            return fail_closed_ready() and verify()
    except RuntimeError:
        return False  # a mutation is in progress -> gate closed
