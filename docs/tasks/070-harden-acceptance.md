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

Qualify Harden autonomously with an actual A1 change on an isolated disposable range target.

## Scope

### In scope

- Apply the tested TASK-038 artifact through the broker and dispatch path using a signed catalog and a fixture that computes A1. Bind the immutable artifact's digest-derived asset ID to the declared argument and check the bytes again. Check the subject, artifact and decision before application.
- Verify the original property and service health, retain the linked undo and rehearse an independently requested rollback. Recheck Map and shadow behavior.

### Out of scope

- Automatic A2 or A3 effects in Harden, production merges and any shortcut around signed approval.

## Deliverables

- Typed repair adapter, `tests/range/harden/` and a cumulative Model, Detect and Harden profile report.

## Acceptance Criteria

- [ ] The harness plays the owner with a fresh external test key, requests the fix and signs the exact A1 decision. The broker applies it once. The gate emits an A1 allow naming the approvals. An independent probe and the original property verify the intended change.
- [ ] With no approval, changed bytes, another decision's signature, rejection, pause or expired authorization there is no effect. A replay cannot apply the same change twice.
- [ ] Harden carries out only A1 actions with a verified signature from the named person in the fixture even when a gate-only fixture computes a higher level. Report that level without rewriting it. Map remains read-only.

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
- [ ] The harness provisions the repair and undo, disposable signer, scoped target and independent service check without operator input.

## Notes

Follow [autonomous qualification](../implementation/implementation-brief.md#autonomous-development-and-qualification). Generate one test identity with OpenSSH outside the installed binary. Check the decision hash, request hash, target and exact prepared bytes before the fixture signs. Exercise the actual signature verifier and current-policy second pass. Request undo separately. Never issue a blanket approval or substitute a fixture success flag for a verified signature. Any change to the tested bytes requires a fresh request and answer. Destroy the key and target after the run.
