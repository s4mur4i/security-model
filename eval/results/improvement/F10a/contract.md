# F10a — Reject zero-supervision examples (no full-token fallback)

Task ID: `F10a` (child of F10). Revision: v1. Owner: lead/integrator. Date: 2026-12-05.
Git baseline: `2a5e7af`. Parent plan: `dramatic_lift_improvement_plan.md` §4/F10.

## Hypothesis

The PEFT trainer silently converts an all-masked (zero-supervision) example into
full-sequence next-token supervision, so it trains on system/user/tool text and on the
very mistake turns SRFT intended to mask. Rejecting (quarantining) zero-supervision
examples instead of falling back to full tokens eliminates this corruption without
changing any correctly-supervised example.

## Defect (re-verified)

`training/scripts/train_lora.py:91-93`:
```python
if all(x == -100 for x in labels):
    labels = list(input_ids)
```
Reachable via (a) all assistant turns SRFT-masked, (b) `max_length` truncation cutting
off the assistant turn(s), (c) malformed/plain-text record with no `<|im_start|>assistant`.
Scope: PEFT/CUDA path only (`run_peft` → `mask_labels_to_assistant`); MLX path is separate.

## Allowed files

- `training/scripts/train_lora.py` (the fallback + caller `load_rows`)
- `tests/test_improvements.py` (regression test)

## Change (implementation)

1. `mask_labels_to_assistant` returns `None` when `all(x == -100 for x in labels)`
   instead of `labels = list(input_ids)`.
2. `load_rows` skips `None` results and prints a rejection count.

## Acceptance tests (frozen)

1. Normal ChatML record → non-empty labels with assistant tokens supervised, non-assistant
   tokens `-100`.
2. Record whose only assistant turn is masked (`masked_turns={0}`) → `None` (rejected).
3. `max_length` truncation that cuts off the assistant turn → `None` (rejected).
4. Plain text with no `<|im_start|>assistant` → `None` (rejected).
5. `load_rows` over a file containing one good + one all-masked row returns 1 row and
   reports 1 rejection.

All other tests must still pass (`98` baseline).

## Rollback

Revert the two edits to `train_lora.py` and the added test.

## Reviewer route

Cross-family critic: `openai/gpt-6-astra` (OpenRouter, effort high) via
`eval/results/improvement/_tools/critic_call.py`.
