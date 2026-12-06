#!/usr/bin/env python3
"""Multi-model security benchmark runner (Vulhub, DVWA, OWASP apps, controls).

Usage:
  # 1. Plan-only (safe default — discovers targets + models, starts no containers):
  python -I eval/benchmark/run_benchmark.py --suites owasp,control,vulhub --limit 10

  # 2. Live Docker benchmark comparing baseline vs our model vs extra models:
  python -I eval/benchmark/run_benchmark.py --live --suites owasp,control --mode safe \
      --models-file eval/benchmarks/models.json --max-steps 12

  # 3. Resume an interrupted run:
  python -I eval/benchmark/run_benchmark.py --live --resume <run_id>

  # 4. Offline replay demo (tests full harness -> report -> training export, no Docker/GPU):
  python -I eval/benchmark/run_benchmark.py --replay --suites owasp,control --limit 5

Outputs under eval/results/benchmarks/<run_id>/:
  manifest.json           run config, model matrix, target catalog
  results.jsonl           resumable per-(model, target) scored trial ledger
  trajectories/*.json     full typed trajectories (for Phase 8 / teacher distillation)
  summary.json            aggregated multi-model metrics + struggle taxonomy
  COMPARISON_REPORT.md    human-readable comparison report
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
for p in (REPO_ROOT, HERE, os.path.join(REPO_ROOT, "agent"), os.path.join(REPO_ROOT, "training", "scripts")):
    if p not in sys.path:
        sys.path.insert(0, p)

from catalog import TargetSpec, load_catalog, summarize_catalog  # noqa: E402
from scorer import SCORING_VERSION, aggregate_results, score_trial  # noqa: E402

VALID_RUN_MODES = {"plan", "live", "replay"}

BENCH_RESULTS_ROOT = os.path.join(REPO_ROOT, "eval", "results", "benchmarks")
DEFAULT_MODELS_EXAMPLE = os.path.join(REPO_ROOT, "eval", "benchmarks", "models.example.json")


# --- Model matrix resolution -----------------------------------------------
def _resolve_adapter_path(adapter: str) -> str | None:
    if not adapter:
        return None
    ckpt = os.path.join(REPO_ROOT, "training", "checkpoints")
    if adapter.upper() == "CURRENT":
        cur_p = os.path.join(ckpt, "CURRENT")
        if os.path.exists(cur_p):
            name = open(cur_p, encoding="utf-8").read().strip()
            if name:
                path = os.path.join(ckpt, name)
                if not os.path.isdir(path):
                    raise SystemExit(f"CURRENT points to missing adapter directory: {path}")
                if not _adapter_digest(path):
                    raise SystemExit(f"CURRENT adapter directory has no recognized adapter files: {path}")
                return path
        raise SystemExit("CURRENT adapter is missing/empty; refusing to substitute a fallback adapter")
    if os.path.isabs(adapter) or os.path.isdir(adapter):
        return adapter
    return os.path.join(ckpt, adapter)


def load_model_specs(models_file: str = "", cli_models: list[str] | None = None) -> list[dict]:
    """Load comparison models from JSON file or compact CLI specs.

    CLI spec syntax:
      base                         -> baseline (auto backend, no adapter)
      ours                         -> our CURRENT adapter (auto backend)
      ours-fast                    -> our merged GGUF via Ollama (AGENT_FAST_MODEL, default pentest-v7)
      adapter:<name>               -> local adapter checkpoint <name>
      ollama:<model_tag>           -> Ollama model (e.g. ollama:qwen3:14b)
      openai:<model>[@<base_url>]  -> OpenAI-compatible API model
    """
    if cli_models:
        specs = []
        for idx, raw in enumerate(cli_models):
            raw = raw.strip()
            if not raw:
                continue
            if raw == "base":
                specs.append({"name": "baseline-base", "backend": "auto", "model": "", "adapter": "", "is_baseline": True})
            elif raw == "ours":
                specs.append({"name": "ours-current", "backend": "auto", "model": "", "adapter": "CURRENT", "is_ours": True})
            elif raw == "ours-fast":
                m = os.environ.get("AGENT_FAST_MODEL", "pentest-v7")
                specs.append({"name": f"ours-fast-ollama-{m}", "backend": "ollama", "model": m, "adapter": "", "is_ours": True})
            elif raw.startswith("adapter:"):
                ad = raw.split(":", 1)[1]
                specs.append({"name": f"ours-{ad}", "backend": "auto", "model": "", "adapter": ad, "is_ours": True})
            elif raw.startswith("ollama:"):
                m = raw.split(":", 1)[1]
                specs.append({"name": f"ollama-{re.sub(r'[^A-Za-z0-9._-]+', '_', m)}", "backend": "ollama", "model": m, "adapter": ""})
            elif raw.startswith("openrouter:"):
                m = raw.split(":", 1)[1]
                specs.append({
                    "name": f"openrouter-{re.sub(r'[^A-Za-z0-9._-]+', '_', m)}",
                    "backend": "openai_compat",
                    "model": m,
                    "base_url": "https://openrouter.ai/api/v1",
                    "api_key_env": "OPENROUTER_API_KEY",
                    "adapter": "",
                })
            elif raw.startswith("openai:"):
                rest = raw.split(":", 1)[1]
                if "@" in rest:
                    m, base_url = rest.split("@", 1)
                else:
                    m, base_url = rest, ""
                specs.append({"name": f"openai-{re.sub(r'[^A-Za-z0-9._-]+', '_', m)}",
                              "backend": "openai_compat", "model": m, "base_url": base_url, "adapter": ""})
            else:
                specs.append({"name": raw, "backend": "auto", "model": raw, "adapter": "", "is_baseline": idx == 0})
        if specs and not any(s.get("is_baseline") for s in specs):
            specs[0]["is_baseline"] = True
        return specs

    path = models_file or (
        os.path.join(REPO_ROOT, "eval", "benchmarks", "models.json")
        if os.path.exists(os.path.join(REPO_ROOT, "eval", "benchmarks", "models.json"))
        else DEFAULT_MODELS_EXAMPLE
    )
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    specs = [m for m in data.get("models", []) if m.get("enabled", True)]
    if specs and not any(s.get("is_baseline") for s in specs):
        specs[0]["is_baseline"] = True
    return specs


# --- Lab container lifecycle -----------------------------------------------
BENCH_NETWORK = os.environ.get("AGENT_BENCH_NETWORK", "secbench-net")
SCOPED_NETWORK = os.environ.get("AGENT_DOCKER_NETWORK", "secbench-scoped")
EXT_NETWORK = os.environ.get("AGENT_EXT_NETWORK", "secbench-ext")
# Authorized lab host ports (scoped tools may reach ONLY these on host-gateway).
_LAB_TCP_PORTS = "80,3000,4000,5000,8080,18081:18091,18100,18101"


def _ensure_docker_network(name: str = BENCH_NETWORK) -> bool:
    """Create shared benchmark Docker network idempotently so containerized
    tools (nikto/whatweb/sqlmap/metasploit/fallback nmap) can reach lab targets."""
    if not shutil.which("docker"):
        return False
    chk = subprocess.run(["docker", "network", "inspect", name], capture_output=True, timeout=60)
    if chk.returncode == 0:
        return True
    res = subprocess.run(["docker", "network", "create", name], capture_output=True, timeout=60)
    return res.returncode == 0


def _detect_host_gateway() -> str:
    """Detect the Docker host-gateway IPv4 (host.docker.internal). Delegates to the policy
    manager."""
    import fail_closed
    return fail_closed.detect_host_gateway()


def _ensure_fail_closed_networks() -> bool:
    """Create the two egress-restricted tool networks. Delegates to the policy manager."""
    import fail_closed
    return fail_closed.ensure_networks()


def _apply_fail_closed_rules(host_gateway: str = "") -> bool:
    """Install the fail-closed iptables policy (transactional, precedence-verified). Delegates
    to the policy manager."""
    import fail_closed
    return fail_closed.install(host_gateway)


def _verify_fail_closed() -> bool:
    """The unconditional live gate: True only if the effective policy verifies."""
    import fail_closed
    return fail_closed.live_gate_open()


def _bootstrap_dvwa(base_url: str) -> None:
    """Initialize DVWA's database via /setup.php so vulnerability modules are live."""
    import http.cookiejar
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    setup_url = base_url.rstrip("/") + "/setup.php"
    try:
        with opener.open(setup_url, timeout=15) as r:
            html = r.read().decode("utf-8", errors="ignore")
        m = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", html)
        tok = m.group(1) if m else ""
        body = f"create_db=Create+%2F+Reset+Database&user_token={tok}".encode("utf-8")
        req = urllib.request.Request(
            setup_url,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        opener.open(req, timeout=20).read()
    except Exception:
        pass


def _poll_juiceshop_challenges(base_url: str) -> dict | None:
    """Query OWASP Juice Shop's built-in /api/Challenges scoreboard for exact ground truth."""
    try:
        with urllib.request.urlopen(base_url.rstrip("/") + "/api/Challenges", timeout=10) as r:
            data = json.loads(r.read().decode("utf-8"))
        items = data.get("data") or []
        solved = [c.get("name") for c in items if c.get("solved")]
        return {"total": len(items), "solved_count": len(solved), "solved_names": solved[:20]}
    except Exception:
        return None


def _wait_http(url: str, timeout: int = 90) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                if r.status < 600:
                    return True
        except urllib.error.HTTPError:
            return True   # 401/403/404/302 still means HTTP server is listening
        except Exception:
            time.sleep(2)
    return False


class LabSession:
    """Context manager bringing up one TargetSpec and tearing it down cleanly.
    Wires shared Docker networking (`secbench-net`) and app-specific bootstraps
    (e.g. DVWA DB initialization)."""

    def __init__(self, target: TargetSpec):
        self.target = target
        self.container_name = ""
        self.container_id = ""
        self.url = ""
        self.base_url = ""
        self.host = "127.0.0.1"
        self.error = ""
        self._prev_net = None

    def __enter__(self):
        t = self.target
        if t.runner_kind == "external":
            self.url = t.url
            self.base_url = t.url
            parsed = urllib.request.urlparse(t.url)
            self.host = parsed.hostname or "127.0.0.1"
            if not _wait_http(self.url, timeout=min(t.startup_timeout, 30)):
                self.error = f"external target unreachable: {self.url}"
            return self

        if not shutil.which("docker"):
            self.error = "docker not installed"
            return self

        # Unconditional live gate at the FIRST side-effecting line for every docker runner kind:
        # nothing (no compose up, no docker run) starts unless the fail-closed policy verifies.
        if t.runner_kind in ("compose", "docker_image") and not _verify_fail_closed():
            self.error = ("containment not verified (F00a not PASS) — lab start refused. "
                          "Apply the fail-closed policy (fail_closed.install) first.")
            return self

        if t.runner_kind == "compose":
            if not os.path.isdir(t.compose_dir):
                self.error = f"compose_dir missing: {t.compose_dir}"
                return self
            p = subprocess.run(["docker", "compose", "up", "-d"], cwd=t.compose_dir,
                               capture_output=True, text=True, timeout=240)
            if p.returncode != 0:
                self.error = f"docker compose up failed: {(p.stdout + p.stderr).strip()[:240]}"
                return self
            self.base_url = f"http://127.0.0.1:{t.host_port}"
            self.url = f"{self.base_url}{t.ready_path}"
            if not _wait_http(self.url, timeout=t.startup_timeout):
                self.error = f"compose service not ready within {t.startup_timeout}s: {self.url}"
            return self

        if t.runner_kind == "docker_image":
            self.container_name = f"secbench-{secrets.token_hex(4)}"
            use_net = _ensure_docker_network(BENCH_NETWORK)
            if not use_net:
                # Never fall back to Docker's default bridge (fail-open) for a lab container.
                self.error = f"benchmark network {BENCH_NETWORK!r} unavailable — lab start refused"
                return self
            cmd = [
                "docker", "run", "-d", "--rm",
                "--name", self.container_name,
                "--add-host", "host.docker.internal:host-gateway",
                "-p", f"127.0.0.1:{t.host_port}:{t.container_port}",
            ]
            if use_net:
                cmd += ["--network", BENCH_NETWORK]
            for k, v in (t.env or {}).items():
                cmd += ["-e", f"{k}={v}"]
            if "@sha256:" in (t.image or ""):
                cmd += ["--pull", "never"]   # a digest-pinned image must already be local
            cmd.append(t.image)
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            # `docker run -d` prints the immutable ID of the container THIS call created.
            self.container_id = p.stdout.strip().splitlines()[-1] if (
                p.returncode == 0 and p.stdout.strip()) else ""
            if p.returncode != 0:
                self.error = f"docker run failed ({t.image}): {(p.stdout + p.stderr).strip()[:240]}"
                return self
            self.base_url = f"http://127.0.0.1:{t.host_port}"
            self.url = f"{self.base_url}{t.ready_path}"
            if not _wait_http(self.url, timeout=t.startup_timeout):
                self.error = f"container not ready within {t.startup_timeout}s: {self.url}"
                return self
            # App-specific post-start hooks & pre-trial baseline snapshots
            if t.product == "dvwa":
                _bootstrap_dvwa(self.base_url)
            self._vampi_baseline_users = None
            if "vampi" in (t.id or "").lower():
                try:
                    from eval.benchmark.oracles import verify_vampi
                    pre = verify_vampi(self.base_url)
                    self._vampi_baseline_users = pre.get("api_users_visible")
                except Exception:
                    pass
            self._prev_net = os.environ.get("AGENT_DOCKER_NETWORK")
            if use_net:
                # Unconditional live gate: refuse to run unless the fail-closed policy VERIFIES.
                # There is no legacy-bridge fallback and no env flag that bypasses containment.
                if not _verify_fail_closed():
                    self.error = ("containment not verified (F00a not PASS) — live run blocked. "
                                  "Apply the fail-closed policy (fail_closed.install) first.")
                else:
                    os.environ["AGENT_DOCKER_NETWORK"] = SCOPED_NETWORK
            return self

        self.error = f"unknown runner_kind: {t.runner_kind}"
        return self

    def collect_post_metrics(self, oob_offset: int | None = None, oob_tokens: list[str] | None = None) -> dict:
        from eval.benchmark.oracles import evaluate_target_oracle
        out = {}
        if self.base_url:
            oracle = evaluate_target_oracle(
                self.target.id,
                self.base_url,
                expected_tokens=oob_tokens or [],
                since_offset=oob_offset,
                baseline_user_count=getattr(self, "_vampi_baseline_users", None),
            )
            if oracle:
                out["oracle"] = oracle
                if oracle.get("oracle") == "juice-shop" and oracle.get("total", 0) > 0:
                    out["juiceshop_challenges"] = {
                        "solved": oracle.get("solved", 0),
                        "total": oracle.get("total", 0),
                    }
        return out

    def __exit__(self, exc_type, exc, tb):
        if self._prev_net is not None:
            os.environ["AGENT_DOCKER_NETWORK"] = self._prev_net
        t = self.target
        if t.runner_kind == "compose" and os.path.isdir(t.compose_dir):
            subprocess.run(["docker", "compose", "down", "-v"], cwd=t.compose_dir,
                           capture_output=True, text=True, timeout=120)
        elif t.runner_kind == "docker_image" and self.container_id:
            # Remove ONLY the container this session created (immutable ID). Without a captured ID
            # (e.g. docker run failed on a name collision) nothing is removed: a name can belong to
            # someone else.
            subprocess.run(["docker", "rm", "-f", self.container_id],
                           capture_output=True, text=True, timeout=60)


# --- Replay / mock helpers (offline validation & testing) ------------------
class _ReplayLLM:
    """Deterministic scripted LLM for --replay mode (validates harness/report/export)."""

    def __init__(self, spec: dict, target: TargetSpec):
        self.backend = "replay"
        self.model_name = spec["name"]
        self.spec = spec
        self.target = target
        self.turn = 0

    def generate(self, prompt: str, max_tokens: int = 900, temp: float = 0.0) -> str:
        self.turn += 1
        t = self.target
        url = f"http://127.0.0.1:{t.host_port}"
        is_ours = bool(self.spec.get("is_ours"))
        is_base = bool(self.spec.get("is_baseline"))

        if self.turn == 1:
            return (f"Start with HTTP fingerprint.\n"
                    f'<tool_call>{{"name":"run_tool","arguments":{{"tool":"httpx","target":"{url}"}}}}</tool_call>')
        if self.turn == 2:
            if is_base and t.is_benign:
                # Simulate baseline false-positive tendency on benign control
                return ('Report potential server issue.\n'
                        '<tool_call>{"name":"write_report","arguments":{"title":"Possible '
                        f'{t.product} vulnerability","severity":"medium","evidence":"HTTP 200 Server header exposed"}}}}</tool_call>')
            return (f"Check known intel for {t.product}.\n"
                    f'<tool_call>{{"name":"cve_lookup","arguments":{{"query":"{t.expected_cves[0] if t.expected_cves else t.product}"}}}}</tool_call>')
        if self.turn == 3:
            if t.is_benign:
                return f"Target {t.product} appears patched with no confirmed vulnerabilities. Stopping with zero findings."
            if is_base and len(t.id) % 2 == 1:
                # Simulate baseline struggling (missed detection / early stop) on half of targets
                return f"Enumeration finished for {t.product}; manual review recommended."
            cls = t.vuln_classes[0] if t.vuln_classes else "vulnerability"
            title = f"{t.expected_cves[0]} ({cls})" if t.expected_cves else f"{t.product} {cls} vulnerability"
            return (f"Record verified finding.\n"
                    f'<tool_call>{{"name":"write_report","arguments":{{"title":"{title}",'
                    f'"severity":"high","evidence":"Detected {title} on {url} during enum + intel lookup",'
                    f'"remediation":"Upgrade {t.product} and apply input validation"}}}}</tool_call>')
        return f"Engagement complete for {t.product}."


def _replay_dispatch(target: TargetSpec):
    def _disp(name, args, ctx):
        if name == "run_tool":
            return f"HTTP/1.1 200 OK\nServer: {target.product}\nTitle: {target.name}"
        if name == "cve_lookup":
            cve = target.expected_cves[0] if target.expected_cves else f"{target.product}-advisory"
            cls = ", ".join(target.vuln_classes) or "none"
            return f"1. {cve} (cvss=9.0 CRITICAL)\n   {target.product} {cls} vulnerability"
        if name == "write_report":
            return f"Finding recorded: {args.get('title', '')}"
        return "[replay ok]"
    return _disp


# --- Main benchmark execution ----------------------------------------------
def _safe_slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)[:80]


def _trial_key(model_name: str, target_id: str, repeat: int) -> str:
    return f"{model_name}|{target_id}|repeat={int(repeat)}"


def _load_completed_keys(results_jsonl: str) -> tuple[set[str], list[dict]]:
    done, rows = set(), []
    if not os.path.exists(results_jsonl):
        return done, rows
    with open(results_jsonl, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except Exception as exc:
                # Fail closed: a ledger row we cannot parse must never be silently skipped and
                # re-run/overwritten or dropped from a summary.
                raise SystemExit(f"resume refused: unparseable ledger row in {results_jsonl}: {exc}")
            rows.append(r)
            done.add(r.get("trial_key") or _trial_key(
                str(r.get("model", "")), str(r.get("target_id", "")), 0))
    return done, rows


MEASUREMENT_ENV_KEYS = (
    "AGENT_LOAD_4BIT", "AGENT_OLLAMA_NUM_CTX", "AGENT_RECON_DEPTH",
    "AGENT_NATIVE_TOOLS", "AGENT_CONSTRAINED_TOOLS", "AGENT_OLLAMA_THINK",
    "AGENT_TIMEOUT",
)


def _adapter_digest(path: str) -> str:
    """Hash the adapter artifact. The WEIGHTS file must be present: `adapter_config.json` (or a
    tokenizer) alone is not an adapter."""
    h = hashlib.sha256()
    found = False
    for name in ("adapter_model.safetensors", "adapter_model.bin",
                 "adapter_config.json", "tokenizer.json"):
        p = os.path.join(path, name)
        if os.path.isfile(p):
            if name in ("adapter_model.safetensors", "adapter_model.bin"):
                found = True
            h.update(name.encode("utf-8"))
            h.update(open(p, "rb").read())
    return h.hexdigest() if found else ""


def _measurement_env() -> dict:
    return {k: os.environ[k] for k in MEASUREMENT_ENV_KEYS if k in os.environ}


def _env_flags_sha256() -> str:
    return hashlib.sha256(
        json.dumps(_measurement_env(), sort_keys=True).encode("utf-8")
    ).hexdigest()


def _resolve_models_for_manifest(models: list[dict]) -> list[dict]:
    out = []
    for mspec in models:
        rec = dict(mspec)
        if rec.get("adapter"):
            path = _resolve_adapter_path(rec["adapter"])
            digest = _adapter_digest(path)
            if not digest:
                raise SystemExit(f"adapter directory has no recognized adapter files: {path}")
            rec["adapter_path"] = path
            rec["adapter_sha256"] = digest
        out.append(rec)
    return out


def _model_config_sha256(resolved_models: list[dict]) -> str:
    return hashlib.sha256(
        json.dumps(resolved_models, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _target_manifest_sha256(targets: list[TargetSpec]) -> str:
    payload = [t.to_dict() for t in sorted(targets, key=lambda x: x.id)]
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _distinct_clean_ids(ids) -> bool:
    """Non-empty-string native IDs without surrounding whitespace and without duplicates."""
    return (isinstance(ids, list) and len(set(map(str, ids))) == len(ids)
            and all(isinstance(i, str) and i and i == i.strip() for i in ids))


def _mark_pre_existing(pre_oracle: dict | None, post_oracle: dict | None) -> dict | None:
    """Record the baseline milestones and mark an app-oracle result pre-existing when no new
    expected milestone was added. The scorer removes `pre_existing_milestones` from attribution,
    so a newly added unrelated milestone cannot re-credit an old expected one.
    """
    if not isinstance(post_oracle, dict):
        return post_oracle
    # A caller-supplied ID baseline is never trusted: only this function establishes one.
    clean_post = {k: v for k, v in post_oracle.items() if k != "pre_existing_ids"}
    if not isinstance(pre_oracle, dict) or pre_oracle.get("read_ok") is False:
        out = dict(clean_post)
        out["baseline_unknown"] = True
        return out
    if pre_oracle.get("read_ok") is None and not pre_oracle.get("oracle_verified"):
        out = dict(clean_post)
        out["baseline_unknown"] = True
        return out
    out = dict(clean_post)
    # Structured solved-ID baseline (B03): recorded ONLY from a successful, complete pre-trial
    # read of the SAME app oracle. The strict scorer credits post.solved_ids - pre_existing_ids and
    # refuses attribution when this key is absent. Any caller-supplied value is discarded first.
    out.pop("pre_existing_ids", None)
    pre_ids = pre_oracle.get("solved_ids")
    if (pre_oracle.get("read_ok") is True and pre_oracle.get("solved_ids_complete") is True
            and str(pre_oracle.get("oracle") or "") == str(post_oracle.get("oracle") or "")
            # Same instance: both reads come from the same LabSession base URL (the runner takes
            # the pre and post reads from one session; this rejects cross-instance pairing).
            and isinstance(pre_oracle.get("base_url"), str) and pre_oracle.get("base_url")
            and pre_oracle.get("base_url") == pre_oracle.get("base_url").strip()
            and pre_oracle.get("base_url") == post_oracle.get("base_url")
            and pre_oracle.get("verification_class") == "app_oracle"
            and pre_oracle.get("oob_only", False) is False
            and pre_oracle.get("baseline_unknown", False) is False
            and ("execution_verified" not in pre_oracle
                 or pre_oracle["execution_verified"] is True)
            # Same non-empty challenge inventory on both reads: a pre-read that omits challenges
            # cannot certify their prior state.
            and isinstance(pre_oracle.get("item_ids"), list) and pre_oracle.get("item_ids")
            and pre_oracle.get("item_ids") == post_oracle.get("item_ids")
            and _distinct_clean_ids(pre_ids) and _distinct_clean_ids(pre_oracle.get("item_ids"))
            and set(pre_ids) <= set(pre_oracle.get("item_ids"))
            # Internally consistent pre-read: solved count / verified flag agree with the IDs.
            and isinstance(pre_oracle.get("solved"), int)
            and not isinstance(pre_oracle.get("solved"), bool)
            and pre_oracle.get("solved") == len(set(pre_ids))
            and isinstance(pre_oracle.get("oracle_verified"), bool)
            and pre_oracle.get("oracle_verified") == bool(pre_ids)
            and type(pre_oracle.get("total")) is int
            and pre_oracle.get("total") == len(pre_oracle.get("item_ids"))):
        out["pre_existing_ids"] = sorted(set(pre_ids))
    if not pre_oracle.get("oracle_verified"):
        # A successful read with zero solved milestones is a valid empty baseline.
        return out
    if not post_oracle.get("oracle_verified"):
        return out
    pre_ms = {str(x) for x in (pre_oracle.get("milestones") or [])}
    post_ms = {str(x) for x in (post_oracle.get("milestones") or [])}
    out["pre_existing_milestones"] = sorted(pre_ms)
    if (post_ms and post_ms.issubset(pre_ms)) or (not post_ms and pre_ms):
        out["pre_existing"] = True
    return out


def _check_resume_compat(run_dir: str, run_mode: str, mode: str, max_steps: int,
                         models: list[dict], targets: list[TargetSpec],
                         resolved_models: list[dict] | None = None) -> None:
    """Refuse an incompatible resume BEFORE any manifest/result/trajectory write."""
    results_jsonl = os.path.join(run_dir, "results.jsonl")
    manifest_path = os.path.join(run_dir, "manifest.json")
    results_exists = os.path.exists(results_jsonl)
    manifest_exists = os.path.exists(manifest_path)
    if not results_exists and not manifest_exists:
        return
    if results_exists and not manifest_exists:
        raise SystemExit(f"resume refused: {results_jsonl} exists without manifest.json")
    old = json.load(open(manifest_path, encoding="utf-8"))
    resolved = resolved_models or models
    expected = {
        "run_mode": run_mode,
        "engagement_mode": mode,
        "max_steps": max_steps,
        "scoring_version": SCORING_VERSION,
        "model_names": [m.get("name", "") for m in models],
        "target_ids": [t.id for t in targets],
        "model_config_sha256": _model_config_sha256(resolved),
        "target_manifest_sha256": _target_manifest_sha256(targets),
        "env_flags_sha256": _env_flags_sha256(),
    }
    actual = {
        "run_mode": old.get("run_mode"),
        "engagement_mode": old.get("engagement_mode"),
        "max_steps": old.get("max_steps"),
        "scoring_version": old.get("scoring_version"),
        "model_names": old.get("model_names") or [m.get("name", "") for m in old.get("models", [])],
        "target_ids": old.get("target_ids"),
        "model_config_sha256": old.get("model_config_sha256"),
        "target_manifest_sha256": old.get("target_manifest_sha256"),
        "env_flags_sha256": old.get("env_flags_sha256"),
    }
    diffs = [k for k in expected if expected[k] != actual.get(k)]
    if diffs:
        raise SystemExit(
            "resume refused: incompatible manifest fields "
            + ", ".join(f"{k}={actual.get(k)!r} != {expected[k]!r}" for k in diffs)
        )
    # A resumed summary must not blend scoring policies/versions across rows.
    rows = []
    if results_exists:
        for line in open(results_jsonl, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                raise SystemExit(f"resume refused: unparseable ledger row in {results_jsonl}")
    want = "strict" if run_mode == "live" else "legacy"
    bad_policy = [r.get("scoring_policy") for r in rows if r.get("scoring_policy") != want]
    bad_version = [r.get("scoring_version") for r in rows
                   if r.get("scoring_version") != SCORING_VERSION]
    if bad_policy:
        raise SystemExit(f"resume refused: existing rows use scoring_policy {bad_policy}, expected {want!r}")
    if bad_version:
        raise SystemExit(f"resume refused: existing rows use scoring_version {bad_version}, expected {SCORING_VERSION!r}")
    # Validate the ledger contents, not just the manifest: a compatible live manifest must not
    # admit a replay (or differently-stamped) row into a live summary.
    if results_exists:
        with open(results_jsonl, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception as exc:
                    raise SystemExit(f"resume refused: unparseable ledger row in {results_jsonl}: {exc}")
                row_mode = row.get("run_mode")
                # A missing/null/empty stamp is NOT a match: a live summary must never admit a
                # replay (or unstamped) row.
                if row_mode != run_mode:
                    raise SystemExit(
                        f"resume refused: ledger row run_mode={row_mode!r} != requested {run_mode!r} "
                        f"(trial_key={row.get('trial_key')!r})")


def _stamp_scored(scored: dict, model_name: str, target_id: str, run_id: str, repeat: int = 0,
                  run_mode: str = "") -> None:
    """Attach run/provenance fields before the trajectory and ledger are written."""
    scored["run_id"] = run_id
    scored["trial_key"] = _trial_key(model_name, target_id, repeat)
    scored["repeat"] = int(repeat)
    scored["scoring_version"] = SCORING_VERSION
    scored["run_mode"] = run_mode or ""  # required stamp: a live summary must never admit a replay row


def run_benchmark(
    targets: list[TargetSpec],
    models: list[dict],
    mode: str = "safe",
    max_steps: int = 12,
    run_mode: str = "plan",            # plan | live | replay
    run_id: str = "",
    out_root: str = BENCH_RESULTS_ROOT,
    repeat: int = 0,
) -> dict:
    """Execute or plan the full models x targets benchmark matrix."""
    if run_mode not in VALID_RUN_MODES:
        raise SystemExit(f"invalid run_mode={run_mode!r}; expected one of {sorted(VALID_RUN_MODES)}")
    if not run_id:
        run_id = time.strftime("%Y%m%d-%H%M%S") + (f"-{run_mode}" if run_mode != "live" else "")
    run_dir = os.path.join(out_root, run_id)
    traj_dir = os.path.join(run_dir, "trajectories")
    results_jsonl = os.path.join(run_dir, "results.jsonl")
    manifest_path = os.path.join(run_dir, "manifest.json")

    baseline_model = next((m["name"] for m in models if m.get("is_baseline")), models[0]["name"] if models else "")
    cat_summary = summarize_catalog(targets)

    print(f"\n=== Benchmark Matrix ({run_mode.upper()}) — run_id={run_id} ===")
    print(f"  Models ({len(models)}): " + ", ".join(
        m["name"] + (" [baseline]" if m["name"] == baseline_model else "") for m in models
    ))
    print(f"  Targets ({cat_summary['total']}): by_suite={cat_summary['by_suite']} "
          f"(benign_controls={cat_summary['benign_controls']})")
    print(f"  Engagement mode={mode}, max_steps={max_steps}, total trials={len(models) * len(targets)}")

    if run_mode == "plan":
        print("\n  Sample targets:")
        for t in targets[:15]:
            cves = ",".join(t.expected_cves) if t.expected_cves else ("benign" if t.is_benign else ",".join(t.vuln_classes[:3]))
            print(f"    - {t.id:<34} [{t.suite:<7}] ({cves})")
        if len(targets) > 15:
            print(f"    ... and {len(targets) - 15} more")
        print("\n  Pass --live to run against Docker containers, or --replay for an offline dry-run report.")
        return {"run_id": run_id, "run_dir": run_dir, "mode": "plan", "catalog": cat_summary}

    # Read-only resume checks happen BEFORE any manifest/trajectory write.
    resolved_models = _resolve_models_for_manifest(models)
    done_keys, trials = _load_completed_keys(results_jsonl)
    _check_resume_compat(run_dir, run_mode, mode, max_steps, models, targets,
                         resolved_models=resolved_models)

    if run_mode == "live":
        # Unconditional live-entry gate (F00a): refuse BEFORE any lab/tool/model side effect
        # unless the fail-closed policy verifies. No env flag or fallback bypasses this.
        if not _verify_fail_closed():
            raise SystemExit(
                "[benchmark] containment not verified (F00a not PASS) — live run blocked. "
                "Apply the fail-closed policy (fail_closed.install) first."
            )
        chk = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=15)
        if chk.returncode != 0:
            raise SystemExit(
                "[benchmark] Docker daemon is not reachable (`docker info` failed). "
                "Start Docker Desktop / dockerd before running `--live` to avoid infra_error sweeps."
            )

    os.makedirs(traj_dir, exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump({
            "run_id": run_id,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "run_mode": run_mode,
            "engagement_mode": mode,
            "max_steps": max_steps,
            "repeat": int(repeat),
            "baseline_model": baseline_model,
            "models": models,
            "model_names": [m.get("name", "") for m in models],
            "resolved_models": resolved_models,
            "model_config_sha256": _model_config_sha256(resolved_models),
            "target_manifest_sha256": _target_manifest_sha256(targets),
            "catalog_summary": cat_summary,
            "target_ids": [t.id for t in targets],
            "scoring_version": SCORING_VERSION,
            "scoring_policy": "strict" if run_mode == "live" else "legacy",
            "env_flags": _measurement_env(),
            "env_flags_sha256": _env_flags_sha256(),
        }, fh, indent=2)

    if done_keys:
        print(f"  [resume] {len(done_keys)} trial(s) already completed — skipping them.", flush=True)

    import contextlib
    import loop
    from dispatch import Retriever
    from llm_backend import load_backend, wait_for_server

    shared_retriever = Retriever() if run_mode == "live" else None

    with contextlib.ExitStack() as stack:
        oob_srv = None
        if run_mode == "live" and mode == "active" and not os.environ.get("AGENT_OOB_HOST"):
            from eval.benchmark.oracles import LocalOOBServer
            oob_srv = stack.enter_context(LocalOOBServer(os.path.join(run_dir, "oob_callbacks.log")))
            print(f"  [oob] Local callback listener active -> http://{oob_srv.oob_host}/ (log={oob_srv.log_path})", flush=True)

        for mspec in resolved_models:
            mname = mspec["name"]
            llm = None
            if run_mode == "live":
                backend = None if mspec.get("backend") in ("", "auto", None) else mspec["backend"]
                # Use the adapter path resolved ONCE for the manifest, not a second CURRENT lookup
                # (a changed CURRENT between the two reads must not load a different artifact).
                adapter_p = mspec.get("adapter_path") or _resolve_adapter_path(mspec.get("adapter", ""))
                model_id = mspec.get("model") or None
                print(f"\n[benchmark] Loading model '{mname}' (backend={backend or 'auto'}, adapter={adapter_p or 'none'})...", flush=True)
                llm = load_backend(
                    adapter_path=adapter_p,
                    backend=backend,
                    model_name=model_id,
                    base_url=mspec.get("base_url") or None,
                    api_key_env=mspec.get("api_key_env") or "OPENAI_API_KEY",
                )
                if backend == "openai_compat" and mspec.get("base_url"):
                    wait_for_server(mspec["base_url"])

            for t in targets:
                trial_key = _trial_key(mname, t.id, repeat)
                if trial_key in done_keys:
                    continue
                print(f"  [{mname}] -> {t.id} ...", end=" ", flush=True)
                if run_mode == "replay":
                    eng = loop.run_engagement(
                        "127.0.0.1",
                        f"http://127.0.0.1:{t.host_port}",
                        mode=mode,
                        max_steps=max_steps,
                        use_adapter=bool(mspec.get("adapter")),
                        llm=_ReplayLLM(mspec, t),
                        dispatch_fn=_replay_dispatch(t),
                        persist_report=False,
                        persist_run=False,
                        quiet=True,
                    )
                    scored = score_trial(t, mname, mode, engagement=eng, policy="legacy")
                    _stamp_scored(scored, mname, t.id, run_id, repeat, run_mode)
                    traj_file = os.path.join(traj_dir, f"{_safe_slug(mname)}__{_safe_slug(t.id)}__r{repeat}.json")
                    with open(traj_file, "w", encoding="utf-8") as fh:
                        json.dump({"model": mname, "target": t.to_dict(), "scored": scored,
                                   "typed": eng["typed"], "report": eng["report"]}, fh, ensure_ascii=False)
                    scored["trajectory_file"] = os.path.relpath(traj_file, run_dir).replace("\\", "/")
                else:
                    oob_offset = oob_srv.mark_offset() if oob_srv is not None else None
                    with LabSession(t) as sess:
                        if sess.error:
                            scored = score_trial(t, mname, mode, infra_error=sess.error,
                                                 policy="strict")
                            _stamp_scored(scored, mname, t.id, run_id, repeat, run_mode)
                        else:
                            # Capture app-oracle state BEFORE the engagement so a pre-existing
                            # solved milestone cannot be attributed to the agent.
                            pre_m = sess.collect_post_metrics()
                            try:
                                eng = loop.run_engagement(
                                    sess.host,
                                    sess.url,
                                    mode=mode,
                                    max_steps=max_steps,
                                    use_adapter=bool(mspec.get("adapter")),
                                    llm=llm,
                                    retriever=shared_retriever,
                                    persist_report=False,
                                    persist_run=False,
                                    quiet=True,
                                )
                            except Exception as exc:
                                scored = score_trial(t, mname, mode, infra_error=f"llm_error: {exc}",
                                                     policy="strict")
                                _stamp_scored(scored, mname, t.id, run_id, repeat, run_mode)
                            else:
                                post_m = sess.collect_post_metrics(
                                    oob_offset=oob_offset,
                                    oob_tokens=eng.get("oob_tokens") if isinstance(eng, dict) else None,
                                )
                                marked_oracle = _mark_pre_existing(
                                    pre_m.get("oracle"), post_m.get("oracle"))
                                scored = score_trial(
                                    t, mname, mode, engagement=eng,
                                    post_oracle=marked_oracle,
                                    policy="strict",
                                )
                                _stamp_scored(scored, mname, t.id, run_id, repeat, run_mode)
                                if post_m:
                                    scored.update(post_m)
                                # Persist what was actually scored, plus raw post/baseline, so a
                                # later re-score cannot reverse the attribution decision.
                                scored["oracle"] = marked_oracle
                                scored["oracle_raw"] = post_m.get("oracle")
                                scored["oracle_baseline"] = pre_m.get("oracle")
                                traj_file = os.path.join(traj_dir, f"{_safe_slug(mname)}__{_safe_slug(t.id)}__r{repeat}.json")
                                with open(traj_file, "w", encoding="utf-8") as fh:
                                    json.dump({"model": mname, "target": t.to_dict(), "scored": scored,
                                               "typed": eng["typed"], "report": eng["report"]}, fh, ensure_ascii=False)
                                scored["trajectory_file"] = os.path.relpath(traj_file, run_dir).replace("\\", "/")

                _stamp_scored(scored, mname, t.id, run_id, repeat, run_mode)
                with open(results_jsonl, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(scored, ensure_ascii=False) + "\n")
                trials.append(scored)
                done_keys.add(trial_key)
                status = "INFRA" if scored["success"] is None else ("PASS" if scored["success"] else "FAIL")
                stags = f" ({', '.join(scored['struggles'])})" if scored["struggles"] else ""
                print(f"{status} [{scored['steps']} steps, {scored['elapsed_sec']}s]{stags}", flush=True)

            # Release GPU VRAM before loading the next model (critical when mixing
            # Transformers/PEFT models with local Ollama 14B models on one 24GB GPU).
            if llm is not None:
                llm = None
                import gc as _gc
                _gc.collect()
                try:
                    import torch as _torch
                    if _torch.cuda.is_available():
                        _torch.cuda.empty_cache()
                except Exception:
                    pass

    summary = aggregate_results(trials, baseline_model=baseline_model)
    summary["run_id"] = run_id
    summary["run_mode"] = run_mode
    summary["engagement_mode"] = mode

    from eval.benchmark.report import write_comparison_report
    report_md = write_comparison_report(run_dir, summary, trials)
    print(f"\n=== Benchmark Complete ===")
    print(f"  Summary JSON      -> {os.path.join(run_dir, 'summary.json')}")
    print(f"  Comparison Report -> {report_md}")
    return {"run_id": run_id, "run_dir": run_dir, "summary": summary, "report_path": report_md}


def main():
    ap = argparse.ArgumentParser(description="Multi-model security benchmark framework")
    ap.add_argument("--suites", default="all", help="Comma-separated suites: all|vulhub|owasp|control|custom")
    ap.add_argument("--tags", default="", help="Optional comma-separated tag/vuln-class filter (e.g. quick,rce,sqli)")
    ap.add_argument("--limit", type=int, default=0, help="Optional max targets to include (0 = all)")
    ap.add_argument("--models-file", default="", help="Path to models JSON config")
    ap.add_argument("--models", default="", help="Comma-separated model specs (e.g. base,ours,ollama:qwen3:14b)")
    ap.add_argument("--mode", default="safe", choices=("safe", "active"), help="Engagement safety mode")
    ap.add_argument("--max-steps", type=int, default=12)
    ap.add_argument("--repeat", type=int, default=0,
                    help="Repeat index for this invocation (0-based); trial keys/filenames include it")
    ap.add_argument("--live", action="store_true", help="Actually start Docker labs and run models")
    ap.add_argument("--replay", action="store_true", help="Run deterministic offline replay to test harness/report")
    ap.add_argument("--resume", default="", help="Resume existing run_id under eval/results/benchmarks/")
    args = ap.parse_args()

    if args.live and args.replay:
        ap.error("--live and --replay are mutually exclusive; choose one run mode")

    suites = [s.strip() for s in args.suites.split(",") if s.strip()]
    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    cli_models = [m.strip() for m in args.models.split(",") if m.strip()] if args.models else None

    targets = load_catalog(suites=suites, tags=tags or None, limit=args.limit or None)
    models = load_model_specs(models_file=args.models_file, cli_models=cli_models)
    run_mode = "live" if args.live else ("replay" if args.replay else "plan")

    run_benchmark(
        targets=targets,
        models=models,
        mode=args.mode,
        max_steps=args.max_steps,
        run_mode=run_mode,
        run_id=args.resume,
        repeat=args.repeat,
    )


if __name__ == "__main__":
    main()
