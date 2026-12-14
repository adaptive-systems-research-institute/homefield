---
id: TASK-044
title: "Qualify Hold under expiry, overload and loss of access"
milestone: "M9: Hold and isolation"
priority: 2
estimate: 5
blockedBy: [TASK-043, TASK-045]
blocks: [TASK-046, TASK-047, TASK-048]
areas: [range, actuation, conformance]
parent: null
---

## Summary

Prove the running system protects service continuity when authority or access disappears.

## Scope

### In scope

- Exercise Isolate at A2 and A3 on addresses and hosts, including moderate A2, plus approved A1 and a stricter signed guard. Test credential isolation and confirm expiry using the actual range clock.
- Stop Homefield or revoke access during active controls. Exercise both declared hold and release behaviors using target-side mechanisms that survive loss of the binary.

### Out of scope

- Selecting one universal on-failure behavior.

## Deliverables

- `tests/range/hold/`, service health trace, timeline of expiry, notification and recovery, and a Hold profile declaration.

## Acceptance Criteria

- [ ] Each lease starts at execution. Process expiry once even during pause. A reached limit requires approval for an otherwise automatic action and notifies the right people. The approved action runs and counts.
- [ ] A difference in any attribute the action set prevents undo at expiry. The `ended` record shows `result: left` and `verified: true`. The action ends without requiring notice. With all these values unchanged, expect one undo and verification using the undo type.
- [ ] When the target cannot be read at expiry, expect zero undo calls and `ended` with `result: failed` and `verified: unverifiable`. This and other failed or unverified ends keep the action in force and notify the band's approvers.
- [ ] Credentials stop working by the allow decision's exclusive `valid_until` and cannot authorize another target. No access revocation takes down the estate. Both hold and release match the declaration.
- [ ] Restart reconciles state to ledger without duplicate dispatch. Map and Harden checks still pass for one person.

## Test Plan

- Test simultaneous pending allows, a full trailing hour, a late credential issue and a confirmation or extension. Fail a notification channel, stop access and compare an external health probe and target state with the evidence timeline. Verify the ledger offline.
- Exercise a short undo window and confirm the prompt coincides with execution. Compare a manual edit, an automated edit, an unrelated edit, a same-value write and a failed read at expiry. Match the changed attributes against `state_before` and the applied values. Check call counts, evidence, notices and status after restart. Confirm before expiry in a separate run.

## Context

- `.adf-spec/spec/core.md` §§8.4-8.7, 9, 10.7-10.8, 13, A.9.
- `docs/implementation/implementation-brief.md` acceptance 10 and `docs/research-program.md` rules of conduct.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-043](043-low-regret-adapters.md), [TASK-045](045-host-isolation.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] An external observer can measure estate health after Homefield loses access.

## Notes

Reject an adapter configuration whose promised release requires Homefield to remain online. Use a single owner key and no Later features for the acceptance path. Exercise effects only in the qualified disposable range.
