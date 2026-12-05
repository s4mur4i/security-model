# F00a — Minimum Containment: Static Review (preliminary)

Status: **IN PROGRESS (static only)**. No live target has been launched; this is the
static configuration/threat-model read of the existing runtime required before any
boundary test or live activity. Live boundary positive/negative tests and the
independent critic PASS on exact config hashes are still required for F00a PASS.

## What the runtime already enforces (static inspection @ `2a5e7af`)

| Control | Mechanism | Location |
|---|---|---|
| Single in-scope host | `AgentContext.target_host` + `scope_host()` / `scope_url()` canonicalize the one authorized host; CIDR/range/multi-host strings are rejected | `agent/dispatch.py:864-998` |
| SSRF / off-scope URL block | `scope_url()` rebuilds the URL (drops creds) and returns `None` for off-scope hosts; every probe/`http_request`/`run_exploit`/`nuclei`/`sqlmap` path checks it | `agent/dispatch.py:988-998, 1216-1218, 1617-1619, 1680-1683, 1709-1711, 1734-1736`; `agent/proof_shapes.py:128-130, 162-164, 227-229` |
| Off-scope redirect block | `_SameHostRedirect` refuses any redirect whose destination is not the in-scope host | `agent/dispatch.py:1550-1572` |
| Scoped vs external tools | `TOOL_SPECS` marks each tool `scoped`; scoped tools hit the in-scope host on `AGENT_DOCKER_NETWORK`, external (OSINT/image/git) tools run only on `AGENT_EXT_NETWORK` | `agent/runner.py:303-401` |
| External-tool allowlists | `AGENT_OSINT_DOMAINS` / `AGENT_IMAGE_REGISTRIES` / `AGENT_GIT_HOSTS` gate non-scoped destinations; unset allowlist → validation of kind only (must be reviewed) | `agent/dispatch.py:1788-1846` |
| Loopback translation | `127.0.0.1`/`localhost` ↔ `host.docker.internal` rewritten for Docker bridge; scoped output de-aliased back | `agent/runner.py:339-396` |
| OOB listener locality | OOB check only accepts `127.*`, `localhost`, `host.docker.internal` listeners | `agent/verify.py:234-237` |
| Temp isolation | TEMP/TMP redirected to `<repo>/.state/tmp` | `agent/platform_env.py:62` |
| Exploit gating | `run_exploit`/`run_command` require `mode == "active"` AND in-scope target | `agent/dispatch.py:17-18` |

## Gaps to close before F00a PASS (static + test)

1. **Freeze the manifest.** No canonical "approved destination/address/port/operation"
   document exists; it is implied by `target_host` + `TOOL_SPECS`. F00a requires an
   explicit frozen manifest with hashes.
2. **External-tool allowlists unset by default.** With `AGENT_OSINT_DOMAINS` etc. unset,
   non-scoped OSINT/image/git tools are only kind-validated, not destination-restricted.
   Either set the allowlists or document these tools as disabled in the approved scope.
3. **Boundary tests not yet run.** Inert positive/negative fixtures (off-scope host/port/
   redirect/DNS/HTTPS paths, host-service access) must be executed and recorded.
4. **Evidence-channel isolation.** The plan requires demonstrated denial of agent access
   to evaluator logs/labels/scoring state; not yet demonstrated on this host.
5. **Critic PASS on exact config hashes** — pending; also BLOCKED for cross-family route
   (see STATUS.md).

## Decision

Static review shows a genuinely scoped-by-default runtime (single-host canonicalization,
SSRF-safe URL rebuild, same-host-only redirects, scoped-tool network segregation).
F00a cannot PASS yet: manifest freeze, allowlist posture, boundary tests, and evidence
isolation are outstanding. No live target launch is authorized under this contract.
