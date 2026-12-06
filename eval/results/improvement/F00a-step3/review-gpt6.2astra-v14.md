# Independent critic review

- model resolved: `openai/gpt-6.2-astra`
- finish_reason: `stop`
- usage: {"prompt_tokens": 17410, "completion_tokens": 1999, "total_tokens": 19409, "cost": 0.254054, "is_byok": false, "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 17407, "audio_tokens": 0, "video_tokens": 0}, "cost_details": {"upstream_inference_cost": 0.254054, "upstream_inference_prompt_cost": 0.174094, "upstream_inference_completions_cost": 0.07996}, "completion_tokens_details": {"reasoning_tokens": 1309, "image_tokens": 0, "audio_tokens": 0}}

## Verdict

OVERALL VERDICT: FAIL

**Recommendation:** Keep live execution blocked after an uncertain dispatch until recovery has confirmed completion or both revoked the worker’s epoch and accounted for any worker that already passed the guard.

### Recovery proof

**No. The decisive residual is that `_docker_run()` can clear the fence after a timeout without changing the epoch.** It attempts to kill the dispatcher, but does not require that termination be confirmed. It then clears the fence if `_container_gone(name)` is true. The next `_reconcile_fence()` sees no record and returns without bumping the epoch.

That leaves precisely the case the guard was meant to cover: a delayed cleanup worker needs no stdin, and if it materializes later, its recorded epoch is still valid. The host lock serializes the next gate check against other lock holders, not against that worker. This is a missing guarantee in the source, not a claim that a late mutation was observed live.

### Prior findings

| Finding | Status | Reason |
|---|---|---|
| Late-materialization fence | **REMAINING** | The guard rejects a stale worker *if the epoch changes*. The timeout path can discard the only record that would trigger that change. |
| Container-gone precision | **RESOLVED** | `_container_state()` checks for a missing container/object diagnostic naming the requested container, with a name boundary. An unrelated “no such file or directory” is `unknown`. |
| Snapshot completeness | **REMAINING** | `_iptables_absent()` now rejects text missing either substring, but does not require a `COMMIT` **record closing the `*filter` table**. For example, `COMMIT` in a rule comment can satisfy the check in a truncated dump. |
| Non-string `Subnet` | **RESOLVED** | `_network_profile()` returns `unknown` before profile comparison, so cleanup retains the firewall on that input. |
| Gate serialization | **RESOLVED** | `live_gate_open()` holds `_Lock` across the fence, readiness, and verification checks and returns false on contention. This resolves serialization of the check, not orphan-worker recovery. |

### Additional recovery defects

- **Epoch publication can fail silently.** `_epoch_bump()` suppresses write errors and returns the intended value even if the old token remains visible. Reconciliation can then clear the fence without having revoked anything.
- **The PID update can destroy the write-ahead record.** After `Popen`, `_fence_write(name, proc.pid)` truncates the existing file in place. Owner death at that point can leave an empty record for an already-dispatched worker. `_reconcile_fence()` clears an empty or unreadable record without bumping the epoch.
- **A Docker process name is not dispatcher identity.** `_process_is_docker()` does not distinguish the original client from a different Docker client that reused its PID.

### Verification limits

I traced these branches in the supplied source and compared them with the contract, acceptance criteria, and reproduction report. Round 11 **reports** normal lifecycle success and an epoch change for a planted stale fence; it does not demonstrate revocation on the timeout path or recovery from an interrupted PID update. I did not run Docker, independently reproduce B2/C2/G2/E1, verify the checkout, or modify files.
