# F00a — frozen fault model

Owner: lead/integrator. Date: 2026-12-06. Head under test: see `DECISION.md`.
This freezes the failure modes the policy manager's fencing must tolerate, and separates two
classes the operator asked to keep distinct.

## F1. Installer process death
The process may die at any instruction boundary. The OS-held lock releases; the epoch store and
fence must leave the manager recoverable or provably fail-closed.

## F2. Client-side timeout of a `docker run` mutation
The client times out; the daemon-side worker may still be running or may materialize later.

## F3. Nonzero client exit of a `docker run` mutation
A nonzero exit is not a definitive daemon-side outcome (a Docker CLI error leaves it uncertain).

## F4. Transient filesystem LOOKUP errors
`stat`/`open` return an error while the file actually exists. Distinguished from absence everywhere
(absence is confirmed only by `FileNotFoundError`; any other error is UNKNOWN and fails closed).

## F5. Subsequent-write failure (fence already recorded)
The write-ahead fence was recorded successfully, and a LATER write (the epoch bump, or a fence
rewrite/clear) fails. **The fence record remains present**, so the live gate stays closed via the
fence. Deterministic reproducer: `test_fail_closed_subsequent_write_failure`.

## F6. Acknowledged-state loss (a recorded file is later deleted/corrupted) — IN SCOPE
A successfully-written record (fence, epoch, marker, or the new `last-issued` high-water mark) is
later deleted or corrupted by an external actor or storage fault. **A missing record must NOT be
inferred as safety** ("no fence" is not "no outstanding dispatch"). Mitigation: a monotonic
`last-issued` high-water mark (written at dispatch, never cleared) plus an epoch that advances on
every CONFIRMED completion, so the gate can require `epoch > last-issued` instead of trusting a
missing fence. If `last-issued` is itself unreadable/absent, the gate stays closed (fail closed).

## Out of scope (explicitly preserved)
- Simultaneous loss/corruption of BOTH the fence AND the `last-issued`/epoch store (the whole
  `secbench-failclosed-fence` directory) with no recoverable copy — recorded as requiring operator
  intervention, not inferred safe.
- Host power-loss durability (atomic `os.replace` + readback establishes visibility, not a
  power-loss fsync guarantee).
