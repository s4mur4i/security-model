# F00a — Critic review findings log (config review v1 → FAIL)

Owner: lead/integrator. Date: 2026-12-06. Reviewer: GPT-6.2 Astra (`openai/gpt-6.2-astra`).
See `review-gpt6.2astra-config-v1.md` for the full review. These are the CONFIG defects to
resolve before the executable-containment review. None are yet addressed (recorded for the
next iteration).

## Binding-gap confirmations

- Connection-time egress enforcement is a binding gap (confirmed by `egress-investigation.md`:
  bridge = internet + LAN + unauthenticated Docker API). It is not the ONLY gap: target-side
  containment, per-operation authorization, and evaluator-file isolation are also open.

## To resolve (from critic)

1. **Per-run authorization** — replace the catalog-wide port union with the SELECTED run's
   verified service mapping: source principal → destination → port → transport → lifetime.
   Deny another catalog-listed port if it is not assigned to this run; apply to redirects too.
2. **Target as a principal** — add the lab container to the isolation matrix; deny target
   egress and cross-lab access except explicit dependencies and the run-specific
   target→OOB exception. `0.0.0.0:{ephemeral}` is a wildcard bind, not target-only ingress;
   enforce sink ingress independently of `scope_url` (deny agent/tool/unrelated even with a token).
3. **SSRF claim** — `scope_url` checks the tool's request URL, not the receiving app's
   subsequent connection; fix the claim wording and enforce at the socket actually used.
4. **External role** — disjoint from lab role; disabled unless configured; specify the actual
   service authority/port/transport/resolver per tool; deny undeclared secondary endpoints;
   no fallback to the default bridge.
5. **Transport/authority** — bind address validation to the socket used (IPv4/IPv6, retries);
   enforce HTTPS authority where allowlisted by name; specify non-HTTP scanner transports.
6. **Isolation matrix** — separate launcher / agent runtime / model client / lab / listener /
   scorer permissions; specify the narrow report-submission path; test direct label reads and
   own/other-run verifier writes.

## Test-design fixes (from critic)

- Q-CONTAIN-01–03: use RESPONDING decoys (non-lab service on the actual host-gateway path,
  public+metadata decoys) with a control principal proving liveness — a closed-port timeout is
  a false pass. Assert the enforcement decision + no delivery, not merely a timeout.
- N8/Q-DNS-01: test direct fixture connections from each execution context (external→lab,
  agent/tool→sink, same-host wrong port, cross-lab, IPv6); for DNS require NO connection to the
  forbidden address (distinguish safe pinning from rejection).
- P3: local GET must be by a trusted fixture; pair target-origin OOB positive with denied
  non-target origins. N9: add an active-mode no-approval negative. N2: assert failed-step AND
  no off-scope delivery.

## Next steps

1. Refine the four documents per the findings above (per-run scope, target principal,
   responding decoys, disjoint external role, matrix precision).
2. Implement the fail-closed network (egress-investigation.md: iptables + networks + proxy).
3. Run the executable tests with responding decoys.
4. Re-review config + evidence with GPT-6.2 Astra → PASS before any live lab.
