---
id: TASK-038
title: "Prepare a tested fix and its undo for owner review"
milestone: "M8: Harden and approved execution"
priority: 3
estimate: 5
blockedBy: [TASK-037]
blocks: [TASK-039, TASK-040, TASK-041]
areas: [agents, properties, authority]
parent: null
---

## Summary

Prepare a reviewable Harden change with a repeatable test and a one-step approval request.

## Scope

### In scope

- Use known synthetic configuration drift and an isolated copy. Connect its property task to a typed proposed fix, before state, preparation proof, scoped diff, expected effect and separately graded undo.
- Test the change and inverse on the copy. Register the immutable artifact by a digest-derived asset ID. Bind its declared `asset` argument in the request hash and recheck the bytes on use. Route A1 to owner review and A0 to advice. Pass the reviewed request and decision hashes to the Harden execution path in TASK-070.

### Out of scope

- Discovery of vulnerabilities, automatic merge or deployment to live systems.

## Deliverables

- Harden prompt and skill, `src/harden/` staging logic and an operator review bundle.

## Acceptance Criteria

- [ ] The original check fails on the initial fixture, passes after the fix and returns to its prior result after undo. A failed test or stale diff blocks submission for execution.
- [ ] The harness uses a disposable external signer for the exact decision and tested artifact. Changed bytes require a fresh request. A1 authorization governs application to the target. The code PR follows repository checks.
- [ ] The original estate stays unchanged throughout preparation. Approval alone never executes an unverified artifact. Evidence records successes, failed tests and rejection.

## Test Plan

- Run a configuration repair against a copy, tamper with its digest and compare the original snapshot. Exercise approval and rejection without connecting a live merge adapter.

## Context

- `.adf-spec/spec/core.md` §§3, 5.3, 7.2, 8.2, 10.8, 11-13.
- `docs/roadmap.md` under Harden and `.adf-spec/docs/references.md` E6-E8 for design context.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#homefield-tests).
- Requires [TASK-037](037-approval-timeout.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] A disposable copy and an independently checkable configuration defect are available.

## Notes

Prefer plain checks and reuse compatible review patterns. No extra model provider or external service is required. Use a single owner key and no Later features for the acceptance path. Exercise effects only in the qualified disposable range.
