---
id: TASK-041
title: "Track leases, undo windows and target changes"
milestone: "M8: Harden and approved execution"
priority: 2
estimate: 5
blockedBy: [TASK-038]
blocks: [TASK-042]
areas: [actuation, ledger]
parent: null
---

## Summary

Manage every active effect using its action type and the state left on the target.

## Scope

### In scope

- Start each lease at execution. Persist actual `lease_until`, undo window and on-failure behavior. Retain the values the action set for the attributes listed in `carried_out.state_before`. Keep those expected values in execution state outside A.9.
- For a finite window, ask a person to confirm or undo while at least the band's approval interval remains. When the window is shorter than that interval, ask as the action is carried out. Keep the type eligible for activation and execution.
- Support confirmation without expiry, extension by a stated time and early end. Grade any requested undo as a new action. At expiry read the target and compare only the attributes in `state_before` with the values the action set. Use the original authorization for the end.

### Out of scope

- Overwriting an intervening change or treating an independently requested undo as a lease end.

## Deliverables

- `src/actuation/leases.rs`, reconciliation worker and expiry/undo fixtures.

## Acceptance Criteria

- [ ] The same type duration applies after A1 approval, A2 and A3. Without a lease the action persists until a person or verified condition ends it. Test confirmation, extension and an early undo request independently.
- [ ] Expiry needs no new decision or approval, runs during pause and consumes no rate count. Restart reconciles an overdue end once.
- [ ] When all listed values match, run the undo even after a same-value write, a change followed by restoration or an unrelated edit. Preserve unrelated values. A person who wants the action kept as applied confirms it before expiry.
- [ ] If any listed value differs, whoever changed it, skip the undo. Record `ended` with `result: left` and `verified: true`. The read confirms the difference. Close the action without requiring notice, even if the original effect remains.
- [ ] An unreadable target at expiry means no undo, `ended` with `result: failed` and `verified: unverifiable`. For this and any failed or unverified end, keep the action in force and notify the approvers named by defaults for its band.
- [ ] Verify an executed end with the undo type's condition. Record `true` when it holds, `false` when it fails and `unverifiable` when the type gives a reason or evaluation is impossible. Link `confirmed`, `extended`, `ended` and `undone` to the authorizing decision.
- [ ] Test 15m, 30m and 45m windows against a 30m approval deadline. The short and equal windows prompt at execution. The longer window prompts no later than 15m after execution. The prompt does not change the gate level.

## Test Plan

- Delay execution after approval. Check notification lead time, extension, pause at expiry, a concurrent target edit and a failed or unverified end. Compare decision, event and counter deltas for requested undo versus expiry.
- Change one of two affected attributes, first manually and then through another service. Contrast each with edits outside that set, an unchanged rewrite and an unreadable target. Check undo calls, `ended` fields, in-force state and notifications across restart. Give the undo and original type opposite verification conditions.
- Verify `by` and `lease_until` on confirmation and extension and `by` and `undo_decision` for a human versus requested early end. Check the execution-time prompt on an approved action as well as an automated one.

## Context

- `.adf-spec/spec/core.md` §§7.2, 8.2, 8.4-8.5, 9-10, A.1, A.9.
- `.adf-spec/docs/authority-model.md` under Reversibility and `docs/implementation/implementation-brief.md` acceptance 2 and 10.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-038](038-prepare-fix.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] Each lease fixture records the exact post-state and the authorized undo contract.

## Notes

The original allow covers the end at expiry. Preserve that authority without extending the broker credential's life.
