---
id: TASK-046
title: "Revoke credentials and check eviction for recurrence"
milestone: "M10: Respond and core qualification"
priority: 3
estimate: 5
blockedBy: [TASK-044]
blocks: [TASK-049]
areas: [actuation, sensing, range]
parent: null
---

## Summary

Close a bounded response task only after the affected property is verified again.

## Scope

### In scope

- Implement the Evict adapter for a disposable exposed credential. Verify effective loss of access independently, including a surviving session case. Use a benign simulated foothold, session and shared coordination marker in a synthetic store. Scope and gate each containment, eviction and repeat check separately.
- Monitor for re-formation and preserve room in signed hourly limits for a second response. Prepare owner evidence for a third-party incident. Outside notice is high regret and waits for a person under shipped defaults. Keep real contact with the institute.

### Out of scope

- Contacting another organization or pursuing a system outside the estate.

## Deliverables

- Credential revocation and eviction adapters, follow-up checks, a local owner handoff and a reappearance test under `tests/range/respond/`.

## Acceptance Criteria

- [ ] With a counted public-exposure exception, mechanical strength and no critical dependency, revocation runs at low A3 without a lease. A critical dependency yields high A1. A corroborated noncritical revocation yields moderate A1 because A2 is excluded.
- [ ] An initial cleanup alone cannot close the task. Reintroducing the marker raises a new finding and a fresh gated request. A quiet repeat check records verified recovery.
- [ ] A second round below the threshold follows the gate level. At the threshold, a person can approve it and the execution counts. A grant cannot override a reached ceiling.
- [ ] With no grants an outside notice yields A1 for strong evidence and A0 for single. A synthetic high grant exercises ordinary B.3 without sending a message. No profile overrides the gate.

## Test Plan

- Run the three published revocation cases and check actual effect on synthetic credentials. Replay removal, reappearance and a clean interval, then repeat with the hourly budget exhausted. Inspect the evidence links and assert zero external sends.

## Context

- `.adf-spec/spec/core.md` §§3, 5.3, 7-8, 10-11.
- `.adf-spec/docs/threat-model.md` items 4, 6-8 and `docs/implementation/implementation-brief.md` acceptance 11.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-044](044-hold-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The synthetic recurrence fixture has a known reappearance time and a clean control.

## Notes

Track observed behavior even when the source's intent is unavailable. Use a single owner key and no Later features for the acceptance path. Exercise effects only in the qualified disposable range.
