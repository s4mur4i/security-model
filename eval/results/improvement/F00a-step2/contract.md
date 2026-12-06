# F00a (step 2) — fail-closed network: static implementation

Task ID: `F00a-step2`. Revision: v3. Owner: lead/integrator. Date: 2026-12-06.
Git baseline: `6a92729`. Parent: `F00a/egress-investigation.md`.

> **v4 amendments (after GPT-6.2 Astra review v3 = INCONCLUSIVE).** Added: daemon-local INPUT
> DROP for the two tool subnets (covers the bridge-gateway path DOCKER-USER does not);
> `enable_icc=false` validated on existing networks; gateway/proxy canonicalized to
> `IPv4Address` (reject IPv6 + injection); `_detect_host_gateway` uses the same `--add-host`
> mapping as the tools; DNS blackhole gated by `AGENT_FAIL_CLOSED=1` (legacy bridge unchanged).
> Residual (operational, needs live re-verification): embedded-resolver upstream observation;
> atomic policy replacement (rules applied at startup before tools; re-apply on restart).

## Hypothesis

The tool network is fail-open (`bridge` → internet + LAN + unauthenticated Docker API; probe
evidence in `egress-investigation.md`). This change implements the STATIC half of the fail-closed
design: fail-closed network defaults, scoped-net loopback handling, an allowlist-proxy env for
external tools, and the network + iptables scaffolding (gated by `AGENT_FAIL_CLOSED=1` so it is
inert until deployed and smoke-tested).

## Change (allowed files: `agent/runner.py`, `eval/benchmark/run_benchmark.py`, `tests/test_improvements.py`)

- `runner.py`: `DOCKER_NETWORK` default → `secbench-scoped`; `EXT_NETWORK` → `secbench-ext`;
  add `SCOPED_NETS` (bridge retained for back-compat) so loopback rewrite + `--add-host` fire
  on the scoped net; external tools inject `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` from
  `AGENT_EXT_PROXY`.
- `run_benchmark.py`: add `_ensure_fail_closed_networks` (create the two isolated bridges) and
  `_apply_fail_closed_rules` (host DOCKER-USER iptables: scoped → host-gateway lab ports only,
  external → proxy only, else DROP). The lab runner uses them (and `secbench-scoped`) only when
  `AGENT_FAIL_CLOSED=1`; otherwise it keeps the legacy `bridge` path.

NOT in this step: the live iptables/proxy DEPLOYMENT + the executable `Q-CONTAIN-*` smoke tests
(next step). The code is inert until `AGENT_FAIL_CLOSED=1`.

## Acceptance tests

1. Fail-closed defaults (`secbench-scoped`/`secbench-ext`) + `SCOPED_NETS` membership.
2. Loopback rewrite fires on `secbench-scoped`, not on a custom network.
3. External tool gets proxy env + isolated net; scoped tool gets host-gateway on scoped net.
4. `_apply_fail_closed_rules` builds the exact iptables script (host-gateway, lab ports, proxy, DROP).

All other tests still pass (`117` baseline).

## Reviewer route

GPT-6.2 Astra (`openai/gpt-6.2-astra`, OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
