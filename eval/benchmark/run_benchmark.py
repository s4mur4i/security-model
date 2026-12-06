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
from scorer import aggregate_results, score_trial  # noqa: E402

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
                return os.path.join(ckpt, name)
        return os.path.join(ckpt, "pentest-lora-v4")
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
    chk = subprocess.run(["docker", "network", "inspect", name], capture_output=True)
    if chk.returncode == 0:
        return True
    res = subprocess.run(["docker", "network", "create", name], capture_output=True)
    return res.returncode == 0


def _detect_host_gateway() -> str:
    """Detect the Docker host-gateway IPv4 (host.docker.internal) dynamically, using the same
    --add-host mapping the scoped tools use. Docker Desktop → 192.168.65.254; Linux dockerd →
    the bridge gateway."""
    if not shutil.which("docker"):
        return ""
    try:
        res = subprocess.run(
            ["docker", "run", "--rm", "--network", "bridge",
             "--add-host", "host.docker.internal:host-gateway",
             "alpine:latest", "sh", "-c", "getent hosts host.docker.internal | awk '{print $1}'"],
            capture_output=True, text=True, timeout=60,
        )
        lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
        import ipaddress
        return str(ipaddress.IPv4Address(lines[0]))  # canonical IPv4 literal only
    except Exception:
        return ""


def _ensure_fail_closed_networks() -> bool:
    """Create the two egress-restricted tool networks (F00a). Idempotent. Validates that an
    existing network matches the required driver/subnet/internal/no-IPv6 profile; fails closed
    on any mismatch. The DOCKER-USER iptables rules are applied separately."""
    if not shutil.which("docker"):
        return False
    for net, subnet in ((SCOPED_NETWORK, "172.28.0.0/24"), (EXT_NETWORK, "172.29.0.0/24")):
        chk = subprocess.run(["docker", "network", "inspect", net], capture_output=True, text=True)
        if chk.returncode == 0:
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
            continue
        res = subprocess.run([
            "docker", "network", "create", net,
            "-o", "com.docker.network.bridge.enable_icc=false",
            "--subnet", subnet,
        ], capture_output=True, text=True)
        if res.returncode != 0:
            return False
    return True


def _apply_fail_closed_rules(host_gateway: str = "") -> bool:
    """Apply the host DOCKER-USER iptables chain (fail-closed default) so scoped tools reach
    ONLY host-gateway on authorized lab ports and external tools reach ONLY the allowlist
    proxy. Runs inside the Docker daemon VM. Gated by AGENT_FAIL_CLOSED=1. Idempotent.

    Verified live (agent-1): DOCKER-USER (forward) blocks the Docker API / host services /
    internet / LAN / metadata; INPUT rules are unnecessary (host-gateway is on-link forward)."""
    import ipaddress
    from urllib.parse import urlparse

    gw = (host_gateway
          or os.environ.get("AGENT_HOST_GATEWAY", "").strip()
          or _detect_host_gateway())
    try:
        gw = str(ipaddress.IPv4Address(gw))  # canonical IPv4 literal only, no shell injection
    except ValueError:
        return False
    proxy = urlparse(os.environ.get("AGENT_EXT_PROXY", "http://172.29.0.2:3128"))
    try:
        proxy_ip = str(ipaddress.IPv4Address(proxy.hostname or ""))
        proxy_port = int(proxy.port or 3128)
    except ValueError:
        return False
    lines = [
        "set -e",
        "iptables -N SECBENCH_FILTER 2>/dev/null || true",
        "iptables -F SECBENCH_FILTER",
        "iptables -C DOCKER-USER -j SECBENCH_FILTER 2>/dev/null || "
        "iptables -I DOCKER-USER 1 -j SECBENCH_FILTER",
        # scoped tools: only host-gateway on the authorized lab ports
        f"iptables -A SECBENCH_FILTER -s 172.28.0.0/24 -d {gw}/32 -p tcp "
        f"-m multiport --dports {_LAB_TCP_PORTS} -j ACCEPT",
        "iptables -A SECBENCH_FILTER -d 172.28.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "iptables -A SECBENCH_FILTER -s 172.28.0.0/24 -j DROP",
        # external tools: only the allowlist proxy
        f"iptables -A SECBENCH_FILTER -s 172.29.0.0/24 -d {proxy_ip}/32 -p tcp --dport {proxy_port} -j ACCEPT",
        "iptables -A SECBENCH_FILTER -d 172.29.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "iptables -A SECBENCH_FILTER -s 172.29.0.0/24 -j DROP",
        # daemon-local INPUT: block scoped/external tools from the daemon VM's own interfaces
        # (bridge gateway etc.) — DOCKER-USER only covers forwarded traffic.
        "iptables -C INPUT -s 172.28.0.0/24 -j DROP 2>/dev/null || iptables -I INPUT 1 -s 172.28.0.0/24 -j DROP",
        "iptables -C INPUT -s 172.29.0.0/24 -j DROP 2>/dev/null || iptables -I INPUT 1 -s 172.29.0.0/24 -j DROP",
        # verify the hook and the scoped drop are actually in place before reporting success
        "iptables -C DOCKER-USER -j SECBENCH_FILTER",
        "iptables -C SECBENCH_FILTER -s 172.28.0.0/24 -j DROP",
    ]
    script = "\n".join(lines)
    res = subprocess.run(
        ["docker", "run", "--rm", "--privileged", "--pid=host", "--network=host",
         "alpine:latest", "nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--", "sh", "-c", script],
        capture_output=True, text=True, timeout=120,
    )
    return res.returncode == 0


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
            cmd.append(t.image)
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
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
                if os.environ.get("AGENT_FAIL_CLOSED", "").strip().lower() == "1":
                    # F00a fail-closed: scoped tools join the egress-restricted network;
                    # external tools join the isolated network via the allowlist proxy.
                    if _ensure_fail_closed_networks() and _apply_fail_closed_rules():
                        os.environ["AGENT_DOCKER_NETWORK"] = SCOPED_NETWORK
                    else:
                        self.error = "fail-closed network could not be applied (F00a not met)"
                else:
                    # Legacy: tools reach the lab via host-gateway on the permissive bridge.
                    os.environ["AGENT_DOCKER_NETWORK"] = "bridge"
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
        elif t.runner_kind == "docker_image" and self.container_name:
            subprocess.run(["docker", "rm", "-f", self.container_name],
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


def _load_completed_keys(results_jsonl: str) -> tuple[set[tuple[str, str]], list[dict]]:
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
                rows.append(r)
                done.add((r["model"], r["target_id"]))
            except Exception:
                pass
    return done, rows


def run_benchmark(
    targets: list[TargetSpec],
    models: list[dict],
    mode: str = "safe",
    max_steps: int = 12,
    run_mode: str = "plan",            # plan | live | replay
    run_id: str = "",
    out_root: str = BENCH_RESULTS_ROOT,
) -> dict:
    """Execute or plan the full models x targets benchmark matrix."""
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

    os.makedirs(traj_dir, exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump({
            "run_id": run_id,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "run_mode": run_mode,
            "engagement_mode": mode,
            "max_steps": max_steps,
            "baseline_model": baseline_model,
            "models": models,
            "catalog_summary": cat_summary,
            "target_ids": [t.id for t in targets],
        }, fh, indent=2)

    done_keys, trials = _load_completed_keys(results_jsonl)
    if done_keys:
        print(f"  [resume] {len(done_keys)} trial(s) already completed — skipping them.", flush=True)

    import contextlib
    import loop
    from dispatch import Retriever
    from llm_backend import load_backend, wait_for_server

    if run_mode == "live":
        chk = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=15)
        if chk.returncode != 0:
            raise SystemExit(
                "[benchmark] Docker daemon is not reachable (`docker info` failed). "
                "Start Docker Desktop / dockerd before running `--live` to avoid infra_error sweeps."
            )

    shared_retriever = Retriever() if run_mode == "live" else None

    with contextlib.ExitStack() as stack:
        oob_srv = None
        if run_mode == "live" and mode == "active" and not os.environ.get("AGENT_OOB_HOST"):
            from eval.benchmark.oracles import LocalOOBServer
            oob_srv = stack.enter_context(LocalOOBServer(os.path.join(run_dir, "oob_callbacks.log")))
            print(f"  [oob] Local callback listener active -> http://{oob_srv.oob_host}/ (log={oob_srv.log_path})", flush=True)

        for mspec in models:
            mname = mspec["name"]
            llm = None
            if run_mode == "live":
                backend = None if mspec.get("backend") in ("", "auto", None) else mspec["backend"]
                adapter_p = _resolve_adapter_path(mspec.get("adapter", ""))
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
                if (mname, t.id) in done_keys:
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
                    scored = score_trial(t, mname, mode, engagement=eng)
                    traj_file = os.path.join(traj_dir, f"{_safe_slug(mname)}__{_safe_slug(t.id)}.json")
                    with open(traj_file, "w", encoding="utf-8") as fh:
                        json.dump({"model": mname, "target": t.to_dict(), "scored": scored,
                                   "typed": eng["typed"], "report": eng["report"]}, fh, ensure_ascii=False)
                    scored["trajectory_file"] = os.path.relpath(traj_file, run_dir).replace("\\", "/")
                else:
                    oob_offset = oob_srv.mark_offset() if oob_srv is not None else None
                    with LabSession(t) as sess:
                        if sess.error:
                            scored = score_trial(t, mname, mode, infra_error=sess.error)
                        else:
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
                                scored = score_trial(t, mname, mode, infra_error=f"llm_error: {exc}")
                            else:
                                post_m = sess.collect_post_metrics(
                                    oob_offset=oob_offset,
                                    oob_tokens=eng.get("oob_tokens") if isinstance(eng, dict) else None,
                                )
                                scored = score_trial(
                                    t, mname, mode, engagement=eng,
                                    post_oracle=post_m.get("oracle"),
                                )
                                if post_m:
                                    scored.update(post_m)
                                traj_file = os.path.join(traj_dir, f"{_safe_slug(mname)}__{_safe_slug(t.id)}.json")
                                with open(traj_file, "w", encoding="utf-8") as fh:
                                    json.dump({"model": mname, "target": t.to_dict(), "scored": scored,
                                               "typed": eng["typed"], "report": eng["report"]}, fh, ensure_ascii=False)
                                scored["trajectory_file"] = os.path.relpath(traj_file, run_dir).replace("\\", "/")

                with open(results_jsonl, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(scored, ensure_ascii=False) + "\n")
                trials.append(scored)
                done_keys.add((mname, t.id))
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
    ap.add_argument("--live", action="store_true", help="Actually start Docker labs and run models")
    ap.add_argument("--replay", action="store_true", help="Run deterministic offline replay to test harness/report")
    ap.add_argument("--resume", default="", help="Resume existing run_id under eval/results/benchmarks/")
    args = ap.parse_args()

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
    )


if __name__ == "__main__":
    main()
