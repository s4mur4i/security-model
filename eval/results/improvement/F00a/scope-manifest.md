# F00a — Approved Scope Manifest (frozen for boundary testing)

Owner: lead/integrator. Date: 2026-12-05. Git baseline: `826bdc0`.
This freezes the approved lab destination/address/port/operation surface the existing
runtime actually enforces (static inspection). It is the reference for the inert boundary
tests in `boundary-tests.md`. It does NOT assert containment is validated — F00a remains
NOT RUN until the boundary tests pass and an independent critic signs the exact config.

## 1. In-scope target (single host)

- `AgentContext.target_host` is the ONE authorized host (IP or hostname). `scope_host()` /
  `scope_url()` canonicalize and reject any CIDR, range, comma-list, or multi-host string.
- Protocol: http/https only. Ports are target-app ports (80/443/8080/…), not a blanket
  any-port grant; the scoped tools pin their own ports.

## 2. Scoped tools (deny-by-default, in-scope host only)

`TOOL_SPECS` (`agent/runner.py:308-334`): masscan, nikto, whatweb, netexec — FIXED argv
templates whose only variable is the caller-validated in-scope target; run on
`AGENT_DOCKER_NETWORK` (default bridge), never on the external network.

Host tools via dispatch (`http_request`, `httpx`, `nmap`, `nuclei`, `ffuf`, `sqlmap`,
`page_inspect`, `api_discover`, `run_exploit`, `run_command`) each enforce `ctx.scope_url`/
`scope_host` before any request; off-scope → `[refused: … outside the authorized scope]`.

## 3. External tools (isolated network + allowlists)

`TOOL_SPECS` external: theharvester/dnstwist (domain), sherlock (username),
trivy/grype/syft (imageref), trufflehog (giturl). Run on `AGENT_EXT_NETWORK` (isolated),
never the lab network. Destination shape is pinned per kind; operator allowlists:

| Env | Kind | Behavior when unset |
|---|---|---|
| `AGENT_OSINT_DOMAINS` | domain | syntactic check only (must be SET or the tool disabled) |
| `AGENT_IMAGE_REGISTRIES` | imageref | Docker-reference grammar + default `docker.io` (must be SET) |
| `AGENT_GIT_HOSTS` | giturl | http/https + hostname (must be SET) |

## 4. Out-of-band listener (verification channel)

`LocalOOBServer` (`eval/benchmark/oracles.py`) binds an EPHEMERAL port on `0.0.0.0` and
exposes `host.docker.internal:<port>` to lab containers; logs `{timestamp} {method}
host={Host} path={path}` to `AGENT_OOB_LOG`. The agent's `oob_probe` only accepts
`127.*`/`localhost`/`host.docker.internal` listeners. The benchmark oracle is token-bound
(F02). Direct agent→sink traffic is off-scope and blocked by `scope_url`.

## 5. Loopback / redirect policy

- Docker bridge: `127.0.0.1`/`localhost` ↔ `host.docker.internal` rewrite (output de-aliased back).
- `_SameHostRedirect` follows redirects ONLY when the destination stays on the in-scope host.

## 6. Explicit gaps (must be closed by F00a PASS, not by this doc)

- External-tool allowlists are UNSET by default → destinations are only kind-validated.
- No explicit port/protocol/operation allowlist beyond the per-tool fixed argv.
- DNS-rebinding resistance, target egress, and evaluator evidence isolation not validated.
