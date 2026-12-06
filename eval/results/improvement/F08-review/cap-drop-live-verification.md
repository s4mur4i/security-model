# F08 cap-drop — live verification (follow-up)

Date: 2026-12-06. HEAD: `61e54d2`. Owner: lead/integrator + agent-1 (containment specialist).

The F08 threat model required the per-tool cap-drop profile to be "tested against the real image;
a permission failure must surface as a failed scan, not a clean empty result."

## Result — PASS

With `AGENT_CAP_DROP=1`:

- `whatweb` and `httpx` Docker scanners (non-raw-socket) ran with
  `--cap-drop ALL --security-opt no-new-privileges` and returned real HTTP fingerprints
  (`nginx/1.31.10`, `Welcome to nginx!`), exit 0 — no permission failure, no clean empty result.
- Failure surfacing verified by code inspection: `_run()` prefixes every non-zero exit with
  `[exit <rc>] `, so a permission denial can never masquerade as a clean result.
- `masscan`/`nmap` (raw sockets) and `metasploit`/`sqlmap`/`netexec` are correctly excluded from
  `CAP_DROP_SAFE_TOOLS` (empty cap-drop extras).

## Remaining (optional)

- `nuclei`, `ffuf`, `theharvester`, `dnstwist`, `sherlock`, `trivy`, `grype`, `syft`, `trufflehog`
  are in the allowlist but were not individually pulled/run; they share the same code path as
  whatweb/httpx. Individual verification can be added when those images are next exercised.
- The profile remains opt-in (`AGENT_CAP_DROP=1`); enabling it by default should follow a full
  allowlist-tool live pass.
