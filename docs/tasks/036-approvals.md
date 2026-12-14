---
id: TASK-036
title: "Verify one-use approvals against band terms"
milestone: "M8: Harden and approved execution"
priority: 2
estimate: 5
blockedBy: [TASK-035]
blocks: [TASK-037]
areas: [authority, cli]
parent: null
---

## Summary

Stage A1 requests for the band's approvers and verify their signed answers against the exact decision.

## Scope

### In scope

- Read the named people, required count and deadline from complete signed defaults for the computed band. Verify A.8 `decision` against the hash of the requesting A.4 and `request_hash` against the same four B.4 fields. Verify `answer`, `approver`, `decided` and the armored signature with the person's A.10 `approvals` key.
- Expose owner review with evidence and undo. Record every answer on the asking decision. Once enough distinct approvals arrive before its deadline, claim the answers for exactly one pass through [TASK-071](071-approval-pass.md) with current policy and fresh facts. Persist the resulting decision. An allow is good for one execution.

### Out of scope

- Requiring a second person, agent approvals or executing a staged action.

## Deliverables

- `src/authority/approvals.rs`, review CLI and one-key fixtures for every band.

## Acceptance Criteria

- [ ] The owner can request and approve the same action. One approval ships for each band with 30m, 30m and 1h deadlines from the decision. Test higher thresholds with distinct eligible people.
- [ ] An approval for another decision never counts, even for the same request hash. Reject wrong request hash, invalid signature, wrong key role, non-person, unlisted approver, replay and responses at or beyond expiry.
- [ ] Apply current approvers and required count for the recomputed band. At A1 or higher with sufficient eligible answers, allow once at A1 with each counted approval hash. Otherwise apply ordinary B.3 step 8. A new A1 ask has its own ID and deadline, with no answers carried over. An independently authorized A2 or A3 has empty `approvals`.
- [ ] Advice or refusal ends the request. Rejection by a named approver ends the pending request without fallback. An answer serves one pass only, even if no action follows.

## Test Plan

- Sign externally for one decision, then try another with identical arguments. Vary each bound field, pause before replay and race two consumers across restart. Check `approved` and `rejected` event hashes and the resulting A1 allow window.
- Change the band, named people and required count independently between collection and replay. Exercise an A3 grant with valid quorum and an autonomous A2 with insufficient current votes. Restart after a new A1 ask and try to reuse an old vote.

## Context

- `.adf-spec/spec/core.md` §§8.2-8.3, 8.7-8.8, A.3-A.4, A.8-A.9, B.3-B.5.
- `.adf-spec/spec/conformance/README.md` second-pass cases and `docs/implementation/implementation-brief.md` acceptance 2.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-035](035-read-only-exit.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The review fixture includes owner public keys, band terms and a pending decision.

## Notes

An approval names a decision. The approval deadline belongs to the A1 request, and `valid_until` belongs to the subsequent allow.
