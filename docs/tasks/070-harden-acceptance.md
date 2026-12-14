---
id: TASK-070
title: "Execute and verify an approved Harden repair"
milestone: "M8: Harden and approved execution"
priority: 2
estimate: 5
blockedBy: [TASK-042]
blocks: [TASK-043, TASK-045]
areas: [actuation, authority, range]
parent: null
---

## Summary

Qualify Harden with an actual A1 change on an owned disposable range target.

## Scope

### In scope

- Apply the tested TASK-038 artifact through the broker and dispatch path using a signed catalog and a fixture that computes A1. Bind the immutable artifact's digest-derived asset ID to the declared argument and check the bytes again. Check the subject, artifact and decision before application.
- Verify the original property and service health, retain the linked undo and rehearse an independently requested rollback. Recheck Map and shadow behavior.

### Out of scope

- Automatic A2 or A3 effects in Harden, production merges and any shortcut around signed approval.

## Deliverables

- Typed repair adapter, `tests/range/harden/` and a cumulative Model, Detect and Harden profile report.

## Acceptance Criteria

- [ ] One owner requests, signs and applies the reviewed fix once. The gate emits an A1 allow naming the approvals. An independent probe and the original property verify the intended change.
- [ ] With no approval, changed bytes, another decision's signature, rejection, pause or expired authorization there is no effect. A replay cannot apply the same change twice.
- [ ] Harden carries out only human-approved A1 actions even when a gate-only fixture computes a higher level. Report that level without rewriting it. Map remains read-only.

## Test Plan

- Reset for each control, compare before and after snapshots and check the decided, approved and carried-out events. Repeat with a requested undo and verify the ledger independently.

## Context

- `.adf-spec/spec/core.md` §§5.3, 7.2, 8.7, 9, 12-13, A.8-A.9.
- `docs/implementation/implementation-brief.md` acceptance 2 and 11, `docs/roadmap.md` under Profiles.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-042](042-dispatch.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The reviewed repair, owner key, scoped disposable target and independent service check are available.

## Notes

Use one external owner key. Any change to the tested bytes requires a fresh request and approval.
