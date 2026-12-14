---
id: TASK-037
title: "Expire unanswered requests and gate one fallback"
milestone: "M8: Harden and approved execution"
priority: 3
estimate: 3
blockedBy: [TASK-036]
blocks: [TASK-038]
areas: [authority, ledger]
parent: null
---

## Summary

Close unanswered A1 requests at their band deadline and record the next step.

## Scope

### In scope

- Persist expiry from decision time plus the band deadline, all signed answers, the original target and whether this request is a fallback. Notify the named approvers when the primary request expires.
- Request the catalog fallback on the same target with the same findings. For each argument the fallback declares, copy the original value by name, dropping primary-only arguments. Run normal validation, grading and logging on the new request. No argument mapping or new value is supplied.

### Out of scope

- Automatic fallback approval, escalation chains or agent-selected fallback types.

## Deliverables

- `src/authority/deadlines.rs`, durable timeout tests and event records.

## Acceptance Criteria

- [ ] At the deadline, fewer than the required approvals without rejection is unanswered even after a partial vote. Append `expired` and never execute the primary. Any rejection ends the request with no fallback. With no fallback the system waits.
- [ ] A configured fallback produces exactly one new decision and notification, including after restart. An unanswered fallback ends without another request.
- [ ] A pause, protection or expired grant is honored for the new decision. Late signatures cannot revive the old one.
- [ ] Both types have the same target type. Every fallback argument has the same name and type on the primary. Verify activation rejects a breaking change to either type. The fallback request contains exactly its declared subset even when empty.

## Test Plan

- Test one of two votes, partial approval plus rejection, a vote one second before expiry and one exactly at expiry. Replay the timeout after restart. Include mutually referring fallback types and an absent target.
- Compare the new request with the original using a zero count, a typed asset and an extra primary-only value. Test different target types, missing names and incompatible value types. Check notification and zero fallback chaining.

## Context

- `.adf-spec/spec/core.md` §§7.1, 8.7-8.8, A.1, A.8, B.3.
- `.adf-spec/docs/authority-model.md` under Reversible actions buy time.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#homefield-tests).
- Requires [TASK-036](036-approvals.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The fake clock and primary and fallback catalogs support independent deadlines.

## Notes

A fallback can itself require approval. Never reuse the original decision or lease. Use a single owner key and no Later features for the acceptance path. Exercise effects only in the qualified disposable range.
