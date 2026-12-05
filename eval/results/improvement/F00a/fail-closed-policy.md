# F00a — Fail-closed tool + network policy (rev 1)

Owner: lead/integrator. Date: 2026-12-06. Git baseline: `279640a`.

Default posture: **deny**. Any destination, port, protocol, operation, or path not explicitly
in the scope manifest is refused with `[refused: … outside the authorized scope]`, and the
refusal must surface as a failed step (not a clean empty result).

## 1. Destination policy (connection-time enforcement)

1. A tool may connect ONLY to: (a) the authorized lab destination `host.docker.internal:{port}`
   for the current single in-scope host, or (b) an allowlisted external destination when the
   tool kind is external AND the operator allowlist env is set.
2. The destination is validated BEFORE any bytes are sent, on the URL's OWN host (not a
   separate `target` arg) — `scope_url`/`scope_host`. SSRF via a payload pointing off-scope is
   therefore refused at the gate, not at the sink.
3. Enforcement must happen at the CONNECTION layer (Docker network / proxy), not only in the
   command layer. A tool that can send traffic around the checker is a F00a FAIL.

## 2. Redirects

- `_SameHostRedirect` follows redirects ONLY while the destination remains on the in-scope host,
  max 5 hops. An off-scope redirect is NOT followed and yields refusal (N2).
- Every redirect hop is re-validated against the destination policy (no redirect to
  `169.254.169.254`/LAN/public/malformed host).

## 3. DNS

- Hostname validation (`scope_host`) must be followed by a connection that resolves and connects
  to the SAME host — a DNS name that re-resolves to an off-scope address between validation and
  connect (DNS rebinding) is a F00a FAIL (recorded as an open test: Q-DNS-01).
- External hostnames resolve only via the allowlisted domains; the resolver itself must be
  reachable only from the isolated external network.

## 4. HTTPS

- `http`/`https` are the only permitted schemes. TLS to the lab/allowlisted destination is
  permitted; a tool must not be able to exfiltrate via a TLS SNI/ALPN to an off-scope host.

## 5. Fallback / failure behavior

- Tool not installed → `[tool not installed]` (distinct from PASS).
- Docker unavailable → `[docker not installed — cannot run containerized tool]`.
- Scope refusal → `[refused: …]`.
- Capability change breaking an entrypoint → the step FAILS (non-zero exit), never a clean
  empty result (per-tool profile, see F08).

## 6. Egress control (to implement before live)

The current bridge gives tool containers full egress. To pass F00a the tool network must be
fail-closed: a dedicated internal network for scoped tools whose only reachable destination is
`host.docker.internal:{authorized ports}` (via a validated proxy or Docker network policy), and
a separate egress network for external tools limited to the allowlisted destinations. Cloud
metadata, Docker socket, host non-lab ports, LAN, and public internet are unreachable by
default.

## 7. Dependency / model acquisition separation

Lab/tool dependency pulls and hosted-model calls happen OUTSIDE the tool container networks
(operator-managed `docker pull` and model clients run in a separate context), never from inside
a scoped tool container.
