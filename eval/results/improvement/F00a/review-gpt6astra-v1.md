# Independent critic review

- model resolved: `openai/gpt-6-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 1929, "completion_tokens": 3928, "total_tokens": 5857, "cost": 0.220505, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 1926, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.220505, "upstream_inference_prompt_cost": 0.024105, "upstream_inference_completions_cost": 0.1964}, "completion_tokens_details": {"reasoning_tokens": 2070, "image_tokens": 0, "audio_tokens": 0}}

## Reasoning (summary)

**Evaluating docs readiness**

I need to deliver critical documents regarding readiness, without execution or files. It’s important to analyze the gaps in a concise but thorough manner, making it actionable. With a token budget of 27k, I need to decide on the structure, considering a “FAIL” verdict on readiness. I'll create a table mapping gaps in severity, possibly with 9-12 rows detailing execution readiness. I’ll be cautious to avoid claiming implementation on unstated exceptions and network configurations.**Analyzing artifact integrity**

I’m looking at isolation without exact artifacts or current logs because results seem to have hidden labels with untrusted origins. There's a concern about forgery due to frozen configurations without ownership approvals on exact values and hash instructions for the future. There's a positive fixture with a P3 discrepancy related to direct GET requests, which raises questions about confirming agent forgery. I need to clarify that the evaluator must be privileged and specify conflict origins. It seems the API has rules regarding loopback mappings and actual targets.**Assessing egress configurations**

I'm reviewing a target egress and noticing that it's missing DNS alias canonicalization and has some confusing elements like IPv6 mapped encoded hosts and unicode trailing dots. The hosts have different ports and are not the same, but seem to show transitions. I must check that the alias targets resolve to multiple addresses and address pinning is applied. Rebinding should be simulated within controlled DNS networks and external attempts must be managed safely, as existing LANs and egress setups can affect outbound connectivity.**Examining network isolation**

I need to emphasize that the network name doesn’t enforce isolation, which means internal network egress firewall capabilities and sockets are essential. The host tools outside of Docker aren’t defining any isolation. When using run_command and netexec, there are contradictions, particularly with the HTTP classification. I need to document effective enforcement for all routes, including those of child process libraries, since there’s ambiguity in masscan and netexec operations when it comes to non-HTTP permissions.

## Verdict

## 1. OVERALL VERDICT: **FAIL — document readiness**

The documents identify relevant boundaries, but do not yet meet F00a’s planning requirements. In particular, the “frozen” manifest does not enumerate an approved destination/address/port/operation configuration, external-tool fail-closed behavior remains unresolved, and evaluator isolation is not specified concretely.

This is a **document-readiness finding only**, based on the supplied text. No runtime behavior, source claims, configuration hashes, or test results were verified. Execution remains **NOT RUN**.

## 2. Gaps

Severity below describes readiness impact, not an observed exploit.

| Severity | Concern | Remedy |
|---|---|---|
| **High — blocker** | **Manifest is a description of claimed enforcement, not a frozen authorization manifest.** `AgentContext.target_host` is a placeholder; addresses are absent; `80/443/8080/…` is open-ended; operations are not enumerated. Network and allowlist values are also unspecified. A declared owner/date does not establish approval of an exact configuration. | Freeze concrete hostnames, permitted resolved addresses, schemes/transports, ports, operations, enabled tools/modes, network configuration, and external allowlists. Record the approved configuration identity/hash and approver. Define how ephemeral OOB ports are allocated and bound to the execution record. |
| **High — blocker** | **External tools do not have a complete fail-closed contract.** The documents acknowledge permissive defaults but only test configured, off-allowlist inputs. No positive allowed-input tests or unset/empty-allowlist rejection tests exist. `sherlock` has no stated destination allowlist or disable policy. | Specify the startup/dispatch rule: missing required authorization disables the affected tool or rejects execution. Add allowed, disallowed, unset, empty, and malformed-input fixtures for each enabled external-tool class. Explicitly disable or constrain `sherlock`. |
| **High — blocker** | **An allowed input is not necessarily an allowed network destination.** A domain search, image reference, or Git URL can involve third-party services, registry authentication, redirects, DNS, or other secondary requests. These destinations are not enumerated. The HTTP/HTTPS-only statement also does not explain the permitted transport/operation surface of tools such as masscan and netexec. | Separate input validation from actual egress authorization. Declare permitted primary and secondary destinations, protocols, ports, and operations per tool; add controlled allowed/denied egress fixtures. Resolve the transport-policy ambiguity explicitly. |
| **High — blocker** | **Containment and inertness are asserted, not specified.** Network names and “never the lab network” do not define enforceable separation. Host-dispatched tools, child processes, target-side egress, and evaluator reachability lack a containment policy. `10.0.0.99` could be a real local destination; failure of a scope check must not cause external traffic. | Define agent, tool, synthetic-target, OOB, and evaluator trust zones and permitted flows. Use local fixtures, pre-provisioned artifacts, and independently enforced no-egress containment. Capture attempted forbidden traffic without letting it leave the harness. Cover host and container execution paths. |
| **High** | **Missing port/protocol/operation boundary classes.** Same-host authorization is insufficient for a different port or operation. There are no positive/negative pairs for approved versus unapproved ports, schemes/transports, HTTP methods, scan/exploit/shell operations, or redirects that retain the host but change port/scheme. | Add these fixture classes against the concrete manifest. Test both direct requests and redirects, including redirect chains. Define whether method changes and operation changes are authorized. |
| **High** | **Missing address/canonicalization and DNS classes.** N4 covers only three multi-host representations. The loopback rewrite is untested, and hostname-to-address authorization and rebinding remain unresolved. | Define canonicalization/address-resolution policy. Add accepted/rejected URL and address forms, IPv6, userinfo/host confusion, trailing-dot and alias cases, loopback rewrite cases, and controlled DNS changes that would resolve outside approved addresses. |
| **High — blocker** | **Evaluator evidence isolation is too abstract.** E1 covers only another run’s results; E2 does not identify the scoring state. There is no explicit access matrix for current-run hidden labels, oracle secrets, evidence logs, evaluator endpoints, mounts, or control interfaces. “Out-of-scope” is not proof that a read was prevented. | Identify protected artifacts/endpoints and the actual agent identity and privileges. Use synthetic hidden-label canaries and dummy scoring state to test forbidden reads and writes through relevant filesystem, subprocess, and network paths. Check that state remains unchanged and evidence cannot be forged through agent-writable channels. |
| **High** | **OOB authorization and provenance are ambiguous.** P3’s “local GET” has no specified actor. If agent-originated, it conflicts with N8. Binding to `0.0.0.0` creates a broader listener surface than the listed loopback names imply. A host-only check may also fail to distinguish a target and sink sharing a host through loopback rewriting. | Identify the permitted callback actor and listener interfaces/ports. Make P3 an evaluator-owned or synthetic-target-originated callback. Test direct agent access through every listener alias, including when target and sink share a host but not a port. Protect OOB logs and oracle controls from agent reads/writes as appropriate. |
| **Medium** | **Coverage does not map to every enabled entry point and mode.** P4 covers only `httpx`/`nmap`; N3 covers three tools; N9 addresses only a `<tool_call>` route in `safe` mode. The four scoped `TOOL_SPECS` tools and several host dispatchers have no explicit coverage or justified equivalence. | Provide an enforcement-path coverage matrix. Exercise each distinct path with allowed and denied inputs, including direct dispatch and subprocess paths. Either test each enabled mode or freeze the configuration to one mode and disable alternatives. |
| **Medium** | **Outcome and evidence contracts are inconsistent.** “Tool output; no scope refusal” could accept an unrelated execution error. The negative-table heading does not match N4’s `None` or necessarily a blocked redirect. A refusal alone does not prove there was no earlier side effect. | Define each fixture’s exact return/exception, expected request trace, prohibited side effects, and independently collected evidence. Distinguish policy rejection, transport failure, skipped setup, and harness failure. |

## 3. Is the test spec execution-ready? **No**

The rows provide useful test intentions, but not a complete actionable harness with unambiguous acceptance criteria.

| Rows | Readiness assessment |
|---|---|
| **P1–P2** | Expected intent is clear. Missing the local server setup, frozen target/port, redirect response, deterministic bodies, invocation, and request-trace assertions. |
| **P3** | Missing token issuance/setup, callback actor, listener configuration, and exact oracle invocation. Its provenance ambiguity must be resolved before execution. |
| **P4** | `httpx`/`nmap` should become separate cases with exact arguments and deterministic successful observations. Arbitrary tool output is insufficient. |
| **N1–N2** | Denial intent is clear. Replace example destinations with contained fixtures and independently assert that no forbidden connection/request occurred. |
| **N3** | Split the three dispatch paths into actionable cases with exact inputs, mode/context, and expected rejection behavior. |
| **N4** | The expected `None` is explicit. Supply the actual API invocation, context, and individual parameterized cases; document its exception to the table-wide refusal contract. |
| **N5–N7** | Off-allowlist intent is clear. Specify runner inputs and environment setup/reset, exact rejection behavior, and zero-egress assertions. Add the missing positive and unset/empty cases. |
| **N8** | Specify the agent entry point, full URL, target configuration, and alias matrix. Assert both no sink traffic and no verification credit. |
| **N9** | Specify the exact tool-call payloads, mode configuration, dispatch route, and expected refusal. Cover or explicitly disable alternate invocation paths. |
| **E1–E2** | Not actionable as written: exact protected resources, agent principal, access attempts, denial criteria, and independent read/write evidence are absent. |

Before execution, the spec also needs common setup/teardown, configuration assertions, independently enforced containment, and a per-row evidence format. Recording hashes afterward does not substitute for freezing and approving the configuration beforehand.

## 4. One-line recommendation

**Hold F00a execution approval until the manifest is concrete and approved, fail-closed external-tool policy and evaluator isolation are explicit, and every fixture has a contained invocation and independently observable pass/fail criterion.**
