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


