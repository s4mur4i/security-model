# F00a-step3 — sign-off status (final, round 39)

Date: 2026-12-06. Head: `93f86fd`. Critic: GPT-6.2 Astra (`openai/gpt-6.2-astra`, effort high).

## Operator directive (verbatim intent) and what was done

1. **Do not mark F00a PASS-with-limitation; do not commission a fencing daemon.** — Held.
2. **Freeze the fault model; produce a deterministic reproducer for how the fence becomes absent;
   explain precisely how it becomes absent.** — Done: `fault-model.md` (F1 installer death, F2 client
   timeout, F3 nonzero exit, F4 transient lookup errors, F5 subsequent-write failure, F6
   acknowledged-state loss — F6 in scope). `test_fail_closed_fault_model_reproducers` demonstrates
   F5 and F6 deterministically. The fence becomes absent only via (a) `_fence_clear()` on a CONFIRMED
   completion/revocation, or (b) F6 external deletion/corruption — never silently.
3. **Demonstrate subsequent-write failure separately from acknowledged-state loss.** — Done (F5 vs F6
   reproducers): F5 keeps the fence present (gate closed); F6 is re-recorded if the filesystem is
   healthy, and is kept closed by the surviving `last-issued`/`last-completed` records if not.
4. **Implement bounded fail-closed re-admission; do not infer safety from missing records.** — Done:
   `last-issued` (worker name + token + integrity tag) and `last-completed` high-water marks, written
   at dispatch / confirmed completion; the gate requires `last-completed >= last-issued`, never a
   missing fence; a new dispatch is blocked while a prior token is unconfirmed.
5. **Run decisive tests + containment regressions on the final exact revision.** — Done: 149 unit
   tests pass (incl. the F5/F6 reproducers and the fence name-corruption regression); live decisive
   containment rows (scoped→:2375/internet DROP, scoped→decoy REACHABLE, ext→internet DROP) and the
   full lifecycle/D1 atomicity reproduced live on the real daemon at `93f86fd`.
6. **Obtain one focused independent review.** — Done: critic v39 returned **PASS** on the final
   residual (fence name-corruption with a valid tag is rejected because `last-issued` binds the real
   worker name), with a regression test retained as recommended.

## Remaining critic status

The whole protocol was reviewed incrementally across v32–v39; the focused reviews converged to PASS
(v37 PASS on the read-error fix, v39 PASS on the name-binding fix). No residual was left unaddressed;
the two remaining out-of-scope items (whole-directory loss, host power-loss durability) are
explicitly preserved in `fault-model.md`.

## Decision

F00a-step3 is **containment-verified and fencing-complete** for the frozen fault model (F1–F6, with
F6 in scope). The live gate stays CLOSED unless networks + effective policy + no fence + a
consistent epoch store + `last-completed >= last-issued` all hold, and `AGENT_FAIL_CLOSED`/legacy
`bridge` fallback are removed.
