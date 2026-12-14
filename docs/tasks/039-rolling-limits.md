---
id: TASK-039
title: "Serialize rolling action counts and pause checks"
milestone: "M8: Harden and approved execution"
priority: 2
estimate: 5
blockedBy: [TASK-038]
blocks: [TASK-042]
areas: [authority, ledger]
parent: null
---

## Summary

Keep each action type's count consistent across requests, authorization and execution.

## Scope

### In scope

- Use each distinct decision as the unit of accounting. Count every execution of that type in the trailing hour across the estate plus every still-valid, unexecuted allow. Exclude the current request, the exact one-hour boundary and lease-expiry ends. Types without limits have no counter.
- Serialize decisions and transition a live allow into one execution without double counting. Release unused allows at validity expiry. Apply restrictions and pause immediately and recheck on use.

### Out of scope

- Per-host or per-grant buckets and treating the approval threshold as an absolute execution cap.

## Deliverables

- `src/authority/limits.rs`, durable reservations, notifications and concurrency tests.

## Acceptance Criteria

- [ ] At limit minus one, a single automated allow takes the last slot before execution. Concurrent requests see that live decision. The same request's recheck excludes its own reservation.
- [ ] Reached or unreadable counts cap at A1 and notify the band's approvers. Emit the A.4 unreadable error for an unavailable count. A person-approved action runs at the limit and counts once even above it.
- [ ] Actions exactly one hour old are out. Invalidated or expired unused allows drop out. Lower limits tighten immediately. A pause lift releases no requests.
- [ ] Two identical requests decided in one second receive separate IDs and hashes. Approve, execute and count each separately. One allow contributes at most one pending or executed entry. No shadow decision enters this count.

## Test Plan

- Run two targets and parallel allows at the boundary. Move through execution, expiry and restart. Check exact-hour exclusion, an A1 approved execution at capacity and a paused expiry end. Repeat with no limit and an unreadable count.
- Execute one of two identical allows and let the other expire unused. Repeat with both executed. Reconcile with TASK-024's separate shadow counts, which count each allow as carried out at decision time.

## Context

- `.adf-spec/spec/core.md` §§8.5-8.7, B.3, B.6.
- `docs/implementation/implementation-brief.md` acceptance 2 and 10.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-038](038-prepare-fix.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The clock and counters can model two simultaneous claims on one remaining slot.

## Notes

TASK-042 integrates the count with durable decisions and dispatch. Check the last slot at decision time even when an adapter has yet to run.
