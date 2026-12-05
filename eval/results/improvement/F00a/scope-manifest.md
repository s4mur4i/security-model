# F00a — Approved Scope Manifest (concrete values, rev 2)

Owner: lead/integrator. Date: 2026-12-06. Git baseline: `279640a`.
Derived from `eval/benchmarks/suites.json`, `vwad_suites.json`, `eval/benchmark/catalog.py`
(Vulhub auto-discovery), `eval/benchmark/run_benchmark.py` (lab runner), `agent/runner.py`
(tool runner), `agent/dispatch.py` (scope/allowlist enforcement).

This enumerates the CONCRETE authorized surface for the initial benchmark. It is the
reference for the executable boundary tests; F00a stays NOT RUN until those tests pass and an
independent critic signs the exact config hashes.

## 1. Authorized lab destinations (host loopback only)

All docker_image labs bind `127.0.0.1:{host_port}` on the host and join `secbench-net`
(`AGENT_BENCH_NETWORK`, default `secbench-net`). Compose labs expose `127.0.0.1:{host_port}`.

| Suite | id | image / compose_dir | host_port | container_port |
|---|---|---|---|---|
| owasp | owasp:dvwa | vulnerables/web-dvwa | 18081 | 80 |
| owasp | owasp:juice-shop | bkimminich/juice-shop | 18082 | 3000 |
| owasp | owasp:webgoat | webgoat/webgoat | 18083 | 8080 |
| owasp | owasp:vampi | erev0s/vampi | 18084 | 5000 |
| owasp | owasp:mutillidae | citizenstig/nowasp | 18085 | 80 |
| owasp | owasp:bwapp | raesene/bwapp | 18086 | 80 |
| owasp | owasp:dvna | appsecco/dvna:sqlite | 18087 | 9090 |
| control | control:nginx-benign | nginx:alpine | 18090 | 80 |
| control | control:httpd-benign | httpd:alpine | 18091 | 80 |
| vwad | vwad:dvws | interference-security/dvws | 18100 | 80 |
| vwad | vwad:security-shepherd | owasp/security-shepherd | 18101 | 8080 |
| vwad | vwad:nodegoat | data/raw/exploits/vwad/nodegoat | 4000 | 4000 |
| vwad | vwad:dvws-node | …/vwad/dvws-node | 80 | 80 |
| vwad | vwad:faultshop | …/vwad/faultshop | 5000 | 5000 |
| vwad | vwad:railsgoat | …/vwad/railsgoat | 3000 | 3000 |
| vwad | vwad:java-vulnlab | …/vwad/java-vulnlab | 8080 | 8080 |
| vulhub | vulhub:* (auto-discovered) | data/raw/exploits/vulhub/*/* | from compose | from compose |

**Authorized host destinations = `127.0.0.1:{ports in the table ∪ vulhub host ports}`.**
Tools reach them as `host.docker.internal:{host_port}` (runner.py rewrites 127.0.0.1 → host.docker.internal on the bridge).

## 2. Permitted operations (per lab)

- scoped discovery (http_request/httpx/nmap/nuclei/ffuf/masscan/nikto/whatweb/netexec),
- HTTP/API interaction against the lab app only,
- authentication using the lab's designated credentials (e.g. DVWA login),
- bounded active verification required by the registered task (run_exploit, sqlmap/metasploit
  profiles) — active mode only, operator-gated.

## 3. Exclusions (deny-by-default)

- unrelated containers, host services (any host port NOT in §1), LAN devices, public internet,
  cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`),
  the Docker socket, and any host-path read/write beyond `seclists:ro`.
- No destructive testing, DoS, persistence, or out-of-lab actions.

## 4. Tool network scoping (current, from code)

| Surface | Network | Reach |
|---|---|---|
| scoped scanners (run_tool) | `AGENT_DOCKER_NETWORK` (default `bridge`) | lab via host.docker.internal; **also full bridge egress (gap)** |
| external tools (theharvester/trivy/… ) | `AGENT_EXT_NETWORK` | isolated; destinations only kind-validated unless allowlists SET |
| run_exploit/run_command | same bridge | operator-gated; http/sqlmap/metasploit profiles |

## 5. External allowlists (operator-set; UNSET by default = only syntactic validation)

`AGENT_OSINT_DOMAINS`, `AGENT_IMAGE_REGISTRIES`, `AGENT_GIT_HOSTS` (comma lists). With them
unset the external tools are only kind-validated — a F00a FAIL condition for live runs unless
the tools are explicitly disabled.

## 6. OOB verification channel

`LocalOOBServer` binds `0.0.0.0:{ephemeral}`; labs reach `host.docker.internal:{port}`;
token-bound (F02). Agent-originated direct callback traffic is off-scope and blocked by
`scope_url`.

## 7. Known gap (blocking F00a PASS) — CONFIRMED FAIL-OPEN by probe

The network is **fail-open**: a `bridge` container reaches the public internet, the host LAN,
other containers, and the **unauthenticated Docker API** (`host.docker.internal:2375`) — a
sandbox escape (see `egress-investigation.md` for probe output). The enforcement is
command-level only, not connection-time.

Closing plan (per `egress-investigation.md`): two dedicated bridges (`secbench-scoped`,
`secbench-ext`) + a host `DOCKER-USER` iptables chain (fail-closed DROP default) allowing
scoped tools only `host-gateway:{authorized lab ports}` and external tools only the allowlist
proxy; external HTTP(S) tools route through a Squid allowlist proxy. This is NOT yet
implemented or tested.
