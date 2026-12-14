---
id: TASK-043
title: "Exercise address isolation and release on the range"
milestone: "M9: Hold and isolation"
priority: 3
estimate: 5
blockedBy: [TASK-070]
blocks: [TASK-044]
areas: [actuation, range]
parent: null
---

## Summary

Connect a typed service block and its inverse to real defensive controls in the disposable range.

## Scope

### In scope

- Resolve the address independently of the enforcement service in `where`. Verify the preconditions, request strength, caller, actual effect and inverse. Exercise an unregistered address and a mapped partner.
- Notify on execution and recheck service access independently. Compare a second backend contract for portability. Verify both execution and expiry against the same allow.

### Out of scope

- External endpoints, credential revocation and changes to the profile's gate levels.

## Deliverables

- `src/actuation/adapters/` address control, signed catalog entries and `tests/range/hold/` cases.

## Acceptance Criteria

- [ ] A mechanical ban on an unregistered address runs at A3 for ten minutes. An unanswered recheck gives single and A2. Both end with evidence.
- [ ] A protected partner waits at A1. Without protection the same moderate block runs at A2. A missing service argument asset refuses the request.
- [ ] No effect escapes the seeded estate. One broker credential serves one allowed action. Verify expiry during pause. A change to a value set by the action produces `left` and no release call. An unrelated edit survives a normal undo.

## Test Plan

- Reset between the four controls. Compare real service observations and ledger records before, during and after the lease. Check pre-execution and post-lease boundary times.

## Context

- `.adf-spec/spec/core.md` §§6-8, 10-11, 13.
- `.adf-spec/spec/conformance/README.md` address and recheck cases, `docs/implementation/implementation-brief.md` acceptance 10.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-070](070-harden-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The target backend supports independent checks of service access and credential validity.

## Notes

Hold adds the Isolate function at the levels the gate decides. Use one owner and synthetic endpoints.
