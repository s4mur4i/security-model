# F00a — Docker egress investigation (specialist subagent report)

Owner: lead/integrator. Date: 2026-12-06. Git baseline: `279640a`.
Investigator: agent-1 (containment/networking specialist). Inert probes only; no repo files
modified by the investigator.

## Verdict: current network is FAIL-OPEN

A scoped tool container on the default `bridge` can reach the public internet, the host LAN,
other containers, AND the unauthenticated Docker API (`tcp://host.docker.internal:2375`) — a
full sandbox escape. Cloud metadata (`169.254.169.254`) was unreachable only by accident
(Docker Desktop has no IMDS; a cloud Linux dockerd would route it).

Probe evidence (DOCKER_HOST=tcp://127.0.0.1:2375, alpine:latest, Docker Desktop 4.101/Engine 29.10.1, WSL2):

| # | Probe | Result |
|---|-------|--------|
| 1 | `docker network ls` | bridge, host, none, secbench-net (no AGENT_EXT_NETWORK). bridge 172.17.0.0/16; secbench-net 172.18.0.0/16 (both internal=false) |
| 2 | bridge → `wget http://1.1.1.1` | INTERNET_OK (full Cloudflare HTML) |
| 3 | secbench-net → `wget http://1.1.1.1` | INTERNET_OK |
| 4 | bridge → `host.docker.internal:80` | NO_HOST80 (gateway RST, nothing on 80) |
| 5 | bridge → `169.254.169.254/meta-data/` | NO_METADATA (no IMDS on Docker Desktop) |
| 6 | bridge → `nc host.docker.internal 2375` | DOCKER_SOCKET_OPEN |
| 7 | bridge → `http://host.docker.internal:2375/version` | DOCKER_API_OK (unauthenticated daemon API) |
| 8 | bridge DNS/route | host-gateway=192.168.65.254; nameserver 192.168.65.7; default via 172.17.0.1 |

## Recommended fail-closed design (iptables + dedicated networks + proxy)

- `--internal` / `--network none` rejected (kill the required host-gateway path; can't carry
  raw SYN masscan / SMB netexec / metasploit).
- Selected: two dedicated bridges (`secbench-scoped` 172.28.0.0/24, `secbench-ext` 172.29.0.0/24,
  `enable_icc=false`) + a host `DOCKER-USER` iptables chain (fail-closed DROP default) that
  allows scoped tools only `host-gateway:80,3000,4000,5000,8080,18081:18091,18100,18101` and
  external tools only the allowlist proxy `172.29.0.2:3128`; everything else DROP.
- External tools (all HTTP/HTTPS) route through a Squid allowlist proxy (ACLs from
  AGENT_OSINT_DOMAINS / AGENT_IMAGE_REGISTRIES / AGENT_GIT_HOSTS).

## Code-change locations (for implementation)

- runner.py L45 `DOCKER_NETWORK` default → `secbench-scoped`; L49 `EXT_NETWORK` → `secbench-ext`;
  loopback-rewrite + `--add-host` conditions → membership in `SCOPED_NETS`; `run_tool` external
  branch → inject `HTTP_PROXY/HTTPS_PROXY=http://172.29.0.2:3128`.
- run_benchmark.py L280 → set `AGENT_DOCKER_NETWORK="secbench-scoped"`; `_ensure_docker_network`
  also creates both networks + re-applies DOCKER-USER rules idempotently (persists across
  daemon restart).

## Blockers / unverified

1. iptables rules NOT applied end-to-end (smoke-test required after deployment).
2. host-gateway=192.168.65.254 is Docker-Desktop-specific; read dynamically.
3. Rule persistence: re-apply via startup hook or the sandbox silently reverts fail-open.
4. Squid proxy env support in the external tools assumed standard, not exercised.
5. Port list gap: 18088/18089 not in the two JSON catalogs; vulhub compose uses arbitrary ports
   — the allowlist must be extended if those run.
