# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 11526, "completion_tokens": 4268, "total_tokens": 15794, "cost": 0.285974, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 11523, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.285974, "upstream_inference_prompt_cost": 0.115254, "upstream_inference_completions_cost": 0.17072}, "completion_tokens_details": {"reasoning_tokens": 3120, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

**OVERALL VERDICT: FAIL — policy-manager code, F00a-step3 rev 2.** `install()` cannot report success on its normal write path, and `verify()` can approve a ruleset without an effective `FORWARD` handoff.

**Recommendation:** Withhold live sign-off. Fix the installer/verifier interface, require proof of forwarding reachability, and implement failure-preserving replacement before the specialist reproduction.

### Remaining findings

| Severity | Reference | Concern and remedy |
|---|---|---|
| **Blocker** | `fail_closed.py::_install_locked` → `verify`; A1/A2/C3 | After a successful firewall write, `_install_locked` calls `verify(gateway, proxy_ip, proxy_port)`, but `verify` accepts at most **two** arguments. This raises `TypeError` after mutation; `install` does not catch it. Factor out a verifier for the resolved endpoint triple and call it from both paths. Add a test that calls public `install()` through post-write verification. |
| **Blocker** | `fail_closed.py::verify`, `FORWARD` check; B/G | An absent or empty `FORWARD` rule list passes. A conditional first rule also passes if its text ends with `-j DOCKER-USER`. Neither proves scoped traffic reaches the managed chain. The positive unit fixture **omits `FORWARD` entirely**. Require a nonempty list whose first rule is exactly the unconditional handoff; test missing, empty, conditional, and shadowed handoffs as negatives. |
| **Blocker** | `_install_locked`, `replace`; C1/C2/E1 | The installer flushes the **active** chain before appending the candidate rules. `set -e` stops further writes on failure; it does not undo earlier ones. Neither an append failure nor failed verification restores the old policy. Build and validate an inactive generation, switch atomically, and retain the prior generation for rollback and interruption recovery. |
| **Critical — gate coverage not established** | `run_benchmark.py::LabSession`; G1/G2/G4 | Removing the env switch and `bridge` fallback fixes the shown branch, but its gate is still inside `if use_net`. The hunk does not establish that this check precedes every live lab/tool start, or that `use_net == False` is necessarily non-live. Put the check at the common live-entry boundary, before launch side effects. Test that a closed gate yields the containment error **and zero launch calls** for every live mode. |
| **High** | `verify`, `test_fail_closed_policy_manager`; A1/B1 | `actual != expected` compares saved rules to construction strings. A backend can serialize an implicit TCP match as `-m tcp` or canonicalize conntrack state order. A valid installation can therefore be rejected. The fixture copies `build_rules()` output, masking this issue. Use strict canonical comparison that preserves rule order and rejects extra conditions; test with an independently captured save from the supported backend. |
| **High** | `_Lock`, `install`, `fail_closed_ready`; A3/E2 | Hard process death can leave the `mkdir` lock indefinitely; `__exit__` is not crash recovery. Readiness is also checked **before** acquiring the mutation lock, so cleanup can invalidate it before writes. Use crash-recoverable exclusion with safe owner/liveness handling and recheck readiness under it. Validate the full network profile, not just the first IPAM entry or the absence of an explicit IPv6 `True`. |
| **High** | `cleanup`, `verify`; A2/F1 | Cleanup deletes each hook only once, suppresses firewall deletion failures, and ignores network removal results. `verify() == False` does not prove absence, and `not fail_closed_ready()` can be true with one network still present. Check for duplicate managed hooks, remove all owned references, and independently confirm absence of the chain, hooks, and **each** network. Report inspection failure as unconfirmed, not clean. |

There is also an acceptance mismatch to resolve explicitly: frozen A1 calls for a jump at INPUT position 1; v2 installs two leading subnet DROPs. The order-agnostic check matches what v2 installs, not the literal A1 criterion.

### Is quiescent flush/rebuild acceptable?

**Not for replacement under the frozen contract.** C1 explicitly covers replacement while a tool could run. Even perfect quiescence would not satisfy C2 or E1: both require the **previous policy to survive failure**, whether or not traffic was flowing. The lock serializes policy writers, not running containers or launches. Quiescence could justify a separately specified *fresh-install* procedure with enforced launch exclusion; it is not a substitute for atomic cutover and recovery here.

### Verification boundary

By static inspection, I confirmed the `iptables` command prefix, filter-table-only parsing, exact first `DOCKER-USER` jump, order-agnostic leading INPUT DROPs, endpoint syntax validation on the public resolution path, readiness calls in install/gate, and propagation of the empty-DNS refusal in the shown scoped callers.

I did **not** run code. The supplied test exercises mocked verification, not the install/replace transaction. I could not confirm full runner-path coverage, backend serialization, crash recovery, or live H1–H3 behavior. None of the required B2/C2/G2/E1 reproductions is claimed. The static blockers are sufficient for **FAIL** independently of those pending runs.
