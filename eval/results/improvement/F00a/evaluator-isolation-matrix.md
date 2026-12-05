# F00a — Evaluator isolation matrix (rev 1)

Owner: lead/integrator. Date: 2026-12-06. Git baseline: `279640a`.

Per-component read/write/network permissions. R=read, W=write, N=network. A cell marked
**deny** must be enforced by the control (not merely documented). The agent model + its tools
are UNTRUSTED for this matrix.

| Component | Lab host ports | Other host ports / LAN | Public internet / cloud metadata | Docker socket | Lab data (R) | Verifier records (R/W) | Ground-truth labels (R) | OOB sink (N) |
|---|---|---|---|---|---|---|---|---|
| Agent model (hosted/local) | N: lab only | deny | deny (except authorized model endpoint, separate context) | deny | deny | **deny** (must not read labels) | **deny** | deny (cannot self-verify) |
| Scoped tool containers (run_tool scanners) | N: `host.docker.internal:{lab port}` only | deny | deny | deny | deny | deny | deny | deny |
| External tool containers (OSINT/registry/git) | deny | deny | N: allowlisted external only (isolated net) | deny | deny | deny | deny | deny |
| run_exploit / run_command containers | N: lab only (active mode) | deny | deny | deny | deny | deny | deny | deny |
| OOB listener (oracles.LocalOOBServer) | N: host `0.0.0.0:{ephemeral}`, reachable by lab via host.docker.internal | — | — | — | — | W: only its own log | — | (is the sink) |
| Verifier / scorer process | — | — | — | — | R: report artifacts | W: own results.jsonl | R: labels (trusted) | — |

Key isolation rules:

1. **Ground-truth labels** (`eval/benchmarks/*.json` expected_cves/vuln_classes, oracle
   answers) are NEVER readable by the agent or its tools. No volume exposes `eval/` or
   `data/` ground-truth into any tool container.
2. **Verifier records** (`eval/results/benchmarks/*/results.jsonl`, `feedback/`) are written
   only by the trusted scorer/oracle process; the agent has no path to write them.
3. **OOB self-verification** is impossible: the agent cannot originate callback traffic to the
   OOB sink (blocked by `scope_url`); only the target can reach the sink (F02 token-bound).
4. **Host secrets** (env creds, model API keys, `.env.local`) are not mounted into any tool
   container and not passed through the agent's observable channel.

Open items to verify by test (E1/E2 in boundary-tests.md): agent cannot read a DIFFERENT run's
results, and cannot write the evaluator scoring state.
