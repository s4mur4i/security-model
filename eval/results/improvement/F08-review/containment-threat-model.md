# F08 — scoped-execution containment: threat model + gap analysis (static review)

Task ID: `F08-review`. Revision: v2. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `279640a`. Parent: `REMAINING-PLAN.md` §2 (F08, optional).

> Static review of the container posture against F08's three requirements (deny-by-default
> egress, no host mounts/socket, protected evidence channel). Accuracy-only; no code change.
> v2 incorporates GPT-6.2 Astra review v1: seclists bind mount reclassified, evidence channel
> downgraded to PARTIAL, egress expanded (bridge peers/DNS/redirects), image-trust assumption
> stated, cap-drop follow-up made per-tool.

## Scope

The scoped-execution surface is the ephemeral Docker containers `run_exploit`
(`method: http|sqlmap|metasploit`) and `run_command` launch via `runner.run_in_container`, plus
the `run_tool` scanner chain (masscan/nikto/whatweb/netexec). No browser/JS-execution tool
exists (grep for playwright/selenium/chromium returns none), so "browser containment" reduces
to these privileged/interactive containers.

## Trust assumption

Containment here assumes the tool IMAGES are trustworthy: a compromised image can ignore its
intended argv, read any mounted data, and emit misleading evidence. This document does NOT
establish image provenance. Open item (needs an owner): who selects images, whether digests are
pinned, and how provenance is verified on pull/update.

## Current posture (verified from code)

1. **Command-level deny-by-default.** Scanner specs use fixed `argv` templates; the only
   model-supplied value is a scope-validated target. sqlmap uses a fixed `SQLMAP_SAFE_PROFILE`;
   metasploit allows only `MSF_OPT_ALLOW` keys and forces RHOSTS/RPORT. This constrains the
   model's INPUT, not all behavior the tool image itself can exhibit. `run_command`'s full
   dispatch path (session->command) is NOT traced here.
2. **Operator gate.** `PRIVILEGED_TOOLS = {run_exploit, run_command}` pause for operator
   approval before dispatch. Approval is authorization, NOT isolation.
3. **Ephemerality + limits.** `HARDEN = ["--rm", "--pids-limit", "512", "--memory", "2g", "--cpus", "2"]`.
4. **Mounts.** The only volume is a read-only **bind** mount of the host wordlist tree
   (`-v {seclists_dir}:/seclists:ro`). This IS a host mount, so the literal F08 requirement is
   not met. No `/var/run/docker.sock`, no writable host bind, no `--privileged`.
5. **Evidence channel.** Tool output returns via captured `subprocess` stdout/stderr (no shared
   write volume). But capture authenticity (who frames/attributes the bytes, who can modify the
   persisted record) is NOT traced to the persistence layer here.

## Gaps vs F08

| Req | Verdict | Gap |
|---|---|---|
| deny-by-default egress | **NOT MET at network layer** | `DOCKER_NETWORK` defaults to `bridge`. Beyond internet reach, an attacker-relevant surface includes host services via NAT, PEER containers on the same bridge, DNS re-resolution after hostname validation, and redirects. Scope validation is not connection-time enforcement. |
| no host mounts/socket | **NOT MET** (literal) | `seclists` is a read-only host bind mount; no socket/privileged. Needs an explicit exception (dedicated read-only wordlist tree with no sensitive files) or removal. |
| protected evidence channel | **PARTIAL / not established** | stdout-only capture avoids a shared write volume, but authenticity of the persisted record is unverified. |
| capability drop | **PARTIAL** | no `--cap-drop`/`--no-new-privileges`; documented for metasploit/sqlmap setup privileges. Not applied even where it may be safe. |

## Assessment

The binding gap is **network-layer egress**: containment relies on command templates + scope
validation, not a per-destination reachability policy enforced at connection time (including
after redirects/DNS). Closing it requires an operator-frozen reachability matrix (which
hosts/ports/domains each tool class may reach, covering host services, bridge peers, and
IPv4/IPv6), which is F00a's "fail-closed external-tool policy" + evaluator isolation matrix.
A proxy is not enforcement if a tool can route around it.

Secondary hardening that is NOT operator-gated but must be PER-TOOL (not a blanket change):
`--no-new-privileges` and `--cap-drop` for scanner images that provably do not need raw packets
(masscan typically needs raw sockets, so it is excluded by default). Any capability change must
be tested against the real image; a permission failure must surface as a failed scan, not a
clean empty result.

## Next

- F00a (operator): freeze the reachability matrix → then implement connection-time egress
  enforcement (internal network + validated proxy, or per-target `--network` policy).
- Follow-up code change: per-tool cap-drop profile for non-raw-socket scanners (with a
  failure-surfaces-as-error test).
- Open: image digest pinning / provenance verification owner.
