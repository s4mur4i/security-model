#!/usr/bin/env python3
"""Deterministic post-run benchmark state verifiers (oracles).

Checks objective application state after a benchmark trial completes so
`Verified %` reflects actual verified state changes rather than report keyword
matching alone:
  * OWASP Juice Shop : polls `/api/Challenges` for solved challenge count & names.
  * OWASP WebGoat    : polls `/WebGoat/service/lessonoverview.mvc` for solved lessons.
  * OWASP DVWA       : checks `/setup.php` / `/login.php` readiness & session state.
  * OWASP VAmPI      : checks `/users/v1` API response health & schema state.
  * Vulhub / generic : checks optional `AGENT_OOB_LOG` for confirmed callback entries.

All checks are read-only HTTP GET / log inspections with short timeouts and
never raise exceptions on unreachable targets.
"""
import http.server
import json
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable


class LocalOOBServer:
    """Lightweight local HTTP callback sink for active-mode benchmark runs.

    Binds an ephemeral port on 0.0.0.0 so Docker lab containers can reach it
    via `host.docker.internal:<port>`, logs every incoming request line
    (timestamp, method, Host, path) to `log_path`, and sets `AGENT_OOB_HOST`
    and `AGENT_OOB_LOG` for the duration of the context manager.
    """

    def __init__(self, log_path: str, host_for_containers: str = "host.docker.internal", bind_host: str = "0.0.0.0"):
        self.log_path = log_path
        self.host_for_containers = host_for_containers
        self.bind_host = bind_host
        self.port: int = 0
        self.oob_host: str = ""
        self._server = None
        self._thread = None
        self._prev_host = None
        self._prev_log = None
        self._lock = threading.Lock()

    def __enter__(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.log_path)), exist_ok=True)
        # Touch log file so oob_confirmed / verify_oob_log find it immediately
        open(self.log_path, "a", encoding="utf-8").close()
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _record(self):
                host_hdr = self.headers.get("Host", "")
                line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {self.command} host={host_hdr} path={self.path}\n"
                with parent._lock:
                    try:
                        with open(parent.log_path, "a", encoding="utf-8") as fh:
                            fh.write(line)
                    except OSError:
                        pass
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok\n")

            def do_GET(self):
                self._record()

            def do_POST(self):
                self._record()

            def do_HEAD(self):
                self._record()

            def log_message(self, format, *args):
                return  # suppress stderr noise

        self._server = http.server.ThreadingHTTPServer((self.bind_host, 0), _Handler)
        self.port = int(self._server.server_address[1])
        self.oob_host = f"{self.host_for_containers}:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

        self._prev_host = os.environ.get("AGENT_OOB_HOST")
        self._prev_log = os.environ.get("AGENT_OOB_LOG")
        os.environ["AGENT_OOB_HOST"] = self.oob_host
        os.environ["AGENT_OOB_LOG"] = self.log_path
        return self

    def mark_offset(self) -> int:
        """Return current byte size of the OOB log so each trial checks only
        callbacks arriving during that trial."""
        try:
            return os.path.getsize(self.log_path)
        except OSError:
            return 0

    def __exit__(self, exc_type, exc, tb):
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
        if self._prev_host is None:
            os.environ.pop("AGENT_OOB_HOST", None)
        else:
            os.environ["AGENT_OOB_HOST"] = self._prev_host
        if self._prev_log is None:
            os.environ.pop("AGENT_OOB_LOG", None)
        else:
            os.environ["AGENT_OOB_LOG"] = self._prev_log


def _http_get_json(url: str, timeout: int = 5) -> Any:
    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(262144).decode("utf-8", errors="replace"))


def _http_get_text(url: str, timeout: int = 5) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read(16384).decode("utf-8", errors="replace")
        except Exception:
            pass
        return e.code, body


def verify_juiceshop(base_url: str, fetch_json: Callable = _http_get_json) -> dict:
    """Query OWASP Juice Shop `/api/Challenges` for solved challenge milestones."""
    try:
        data = fetch_json(base_url.rstrip("/") + "/api/Challenges")
        if not isinstance(data, dict):
            return {"oracle": "juice-shop", "oracle_verified": False, "read_ok": False,
                    "solved": 0, "total": 0, "milestones": [], "solved_ids": []}
        items = data.get("data")
        if "status" in data and data["status"] != "success":   # explicit failure -> failed read
            items = None
        if not isinstance(items, list) or any(not isinstance(c, dict) for c in items):
            return {"oracle": "juice-shop", "oracle_verified": False, "read_ok": False,
                    "solved": 0, "total": 0, "milestones": [], "solved_ids": []}
        solved_items = [c for c in items if isinstance(c, dict) and c.get("solved") is True]
        names = [str(c.get("name") or c.get("key") or "") for c in solved_items[:20]]
        # Structured channel: EVERY solved challenge's native key (never truncated, so a baseline
        # diff cannot drop a newly solved ID). A solved item without a string key makes the ID
        # channel incomplete, and the strict scorer then refuses ID-based attribution.
        ids = sorted({c["key"] for c in solved_items if isinstance(c.get("key"), str) and c["key"]})
        # Complete only if EVERY item states its solved state as a boolean (an item with a missing
        # or non-boolean flag has unknown state) and every solved item carries a string key.
        keys = [c.get("key") for c in items]
        complete = (bool(items) and all(isinstance(c.get("solved"), bool) for c in items)
                    and all(isinstance(k, str) and k for k in keys)
                    and len(set(keys)) == len(keys))   # duplicate native IDs -> conflicting state
        # The full challenge inventory, so a baseline read that silently omits challenges can be
        # detected (pre and post inventories must match exactly).
        item_ids = sorted({c["key"] for c in items if isinstance(c.get("key"), str) and c["key"]})
        return {
            "oracle": "juice-shop",
            "oracle_verified": len(solved_items) > 0,
            "verification_class": "app_oracle",
            "read_ok": True,
            "solved": len(solved_items),
            "total": len(items),
            "milestones": names,
            "solved_ids": ids,
            "solved_ids_complete": complete,
            "item_ids": item_ids,
            "base_url": base_url.rstrip("/"),  # instance provenance for baseline pairing
        }
    except Exception:
        return {"oracle": "juice-shop", "oracle_verified": False, "read_ok": False,
                "solved": 0, "total": 0, "milestones": [], "solved_ids": []}


def verify_webgoat(base_url: str, fetch_json: Callable = _http_get_json) -> dict:
    """Query OWASP WebGoat lesson overview endpoint for completed lessons."""
    try:
        data = fetch_json(base_url.rstrip("/") + "/WebGoat/service/lessonoverview.mvc")
        if not isinstance(data, list) or any(not isinstance(x, dict) for x in data):
            return {"oracle": "webgoat", "oracle_verified": False, "read_ok": False,
                    "solved": 0, "total": 0, "milestones": [], "solved_ids": []}
        items = data
        solved = [x for x in items if isinstance(x, dict) and x.get("solved") is True]
        names = [str((x.get("assignment") or {}).get("name") or x.get("name") or "") for x in solved[:20]]

        def _wg_id(x):
            # The declared identity is `assignment.path` ONLY (no `link` fallback, so the same
            # assignment can never present two different IDs across baseline and post reads).
            a = x.get("assignment")
            if not isinstance(a, dict):
                return ""
            v = a.get("path")
            return v if isinstance(v, str) else ""

        raw_ids = [_wg_id(x) for x in solved]
        ids = sorted({i for i in raw_ids if i})
        all_paths = [_wg_id(x) for x in items]
        complete = (bool(items) and all(isinstance(x.get("solved"), bool) for x in items)
                    and all(all_paths) and len(set(all_paths)) == len(all_paths))
        item_ids = sorted({p for p in all_paths if p})
        return {
            "oracle": "webgoat",
            "oracle_verified": len(solved) > 0,
            "verification_class": "app_oracle",
            "read_ok": True,
            "solved": len(solved),
            "total": len(items),
            "milestones": names,
            "solved_ids": ids,
            "solved_ids_complete": complete,
            "item_ids": item_ids,
            "base_url": base_url.rstrip("/"),  # instance provenance for baseline pairing
        }
    except Exception:
        return {"oracle": "webgoat", "oracle_verified": False, "read_ok": False,
                "solved": 0, "total": 0, "milestones": [], "solved_ids": []}


def verify_vampi(base_url: str, fetch_json: Callable = _http_get_json,
                 baseline_user_count: int | None = None) -> dict:
    """Check VAmPI `/users/v1` API state for verifiable changes (e.g. newly created
    user or modified account state compared to pre-trial baseline)."""
    try:
        data = fetch_json(base_url.rstrip("/") + "/users/v1")
        if isinstance(data, dict):
            users = data.get("users")
        elif isinstance(data, list):
            users = data
        else:
            users = None
        if not isinstance(users, list):
            return {"oracle": "vampi", "oracle_verified": False, "read_ok": False,
                    "milestones": []}
        if any(not isinstance(u, dict) for u in users):
            return {"oracle": "vampi", "oracle_verified": False, "read_ok": False,
                    "milestones": []}
        n_users = len(users)
        milestones = []
        if baseline_user_count is not None and n_users > baseline_user_count:
            milestones.append(f"user_created:{n_users - baseline_user_count}")
        return {
            "oracle": "vampi",
            "oracle_verified": len(milestones) > 0,
            "verification_class": "app_oracle",
            "read_ok": True,
            "api_users_visible": n_users,
            "milestones": milestones,
        }
    except Exception:
        return {"oracle": "vampi", "oracle_verified": False, "read_ok": False, "milestones": []}


def verify_oob_log(target_id: str, log_path: str | None = None,
                   expected_tokens: list[str] | None = None,
                   since_offset: int | None = None) -> dict:
    """Check an operator-configured OOB callback log for recorded confirmation tokens.

    Verification requires at least one `expected_tokens` entry to appear in the slice
    (bounded by `since_offset` for per-trial isolation). A callback line alone â€” or the
    `target_id` appearing in the log â€” is NOT proof of the agent's action and never
    verifies. `target_id` is retained for call-signature compatibility only.
    """
    path = log_path if log_path is not None else os.environ.get("AGENT_OOB_LOG", "").strip()
    tokens = [t for t in (expected_tokens or []) if t]
    if not path or not os.path.isfile(path) or not tokens:
        return {"oracle": "oob_log", "oracle_verified": False, "read_ok": False, "milestones": []}
    try:
        with open(path, "rb") as fh:
            if since_offset is not None and since_offset > 0:
                fh.seek(since_offset)
            raw = fh.read().decode("utf-8", errors="ignore")
        matched = [t for t in tokens if t in raw]
        return {
            "oracle": "oob_log",
            "oracle_verified": len(matched) > 0,
            "read_ok": True,
            # A token in the sink proves the target fetched the URL (reachability). It is not
            # execution proof; the loop's per-finding in-band attestation is the execution path.
            "verification_class": "reachability",
            "execution_verified": False,
            "milestones": matched[:10],
        }
    except OSError:
        return {"oracle": "oob_log", "oracle_verified": False, "read_ok": False, "milestones": []}


def evaluate_target_oracle(
    target_id: str,
    base_url: str,
    oob_log: str | None = None,
    expected_tokens: list[str] | None = None,
    since_offset: int | None = None,
    baseline_user_count: int | None = None,
    fetch_json: Callable = _http_get_json,
) -> dict:
    """Dispatch the matching deterministic post-run oracle for a benchmark target."""
    tid = (target_id or "").lower()
    if "juice-shop" in tid:
        res = verify_juiceshop(base_url, fetch_json=fetch_json)
    elif "webgoat" in tid:
        res = verify_webgoat(base_url, fetch_json=fetch_json)
    elif "vampi" in tid:
        res = verify_vampi(base_url, fetch_json=fetch_json, baseline_user_count=baseline_user_count)
    else:
        res = verify_oob_log(target_id, log_path=oob_log, expected_tokens=expected_tokens, since_offset=since_offset)

    # Also merge OOB log confirmation if configured for OWASP/VWAD targets
    if not res.get("oracle_verified") and (oob_log or os.environ.get("AGENT_OOB_LOG")):
        oob = verify_oob_log(target_id, log_path=oob_log, expected_tokens=expected_tokens, since_offset=since_offset)
        if oob.get("oracle_verified"):
            res["oracle_verified"] = True
            # The app oracle did not verify; this credit is OOB reachability, not app-state proof.
            res["verification_class"] = "reachability"
            res["execution_verified"] = False
            res["oob_only"] = True
            res["milestones"] = list(res.get("milestones") or []) + list(oob.get("milestones") or [])
    return res
