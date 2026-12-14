---
id: TASK-042
title: "Recheck authority and consume one execution atomically"
milestone: "M8: Harden and approved execution"
priority: 2
estimate: 5
blockedBy: [TASK-039, TASK-040, TASK-041]
blocks: [TASK-070]
areas: [actuation, authority, ledger]
parent: null
---

## Summary

Join durable authorization and one typed adapter attempt in a single dispatch path.

## Scope

### In scope

- Check the original allow's target, one-use claim and exclusive `valid_until`. Require readable catalog, defaults with locks and signer list. Re-read grant states, restrictions, pause, rate count and verified facts. Recheck the request and terms without double counting the pending allow. Persist each decision before credential issuance.
- Consume TASK-071's resulting allow once, without reusing the answers. Keep the approval pass separate from the execution-time state recheck. Enforce the profile's supported functions and execution modes outside the decision. Serialize handoff and count transitions. Reconcile uncertain completion without blind retry. Record old values of the attributes actually changed in `state_before`, retain their applied values for TASK-041, verify the effect and schedule any lease from execution.

### Out of scope

- A general command runner, bypasses for fallbacks or requested undo and reauthorizing the automatic lease end.

## Deliverables

- `src/actuation/dispatch.rs`, durable claim records, failure injection and end-to-end tests with a counting adapter.

## Acceptance Criteria

- [ ] Refusal, advice, shadow, unmapped estate, ledger failure and expired allow produce zero calls. Equality with `valid_until` is expired. A credential cannot outlive its decision.
- [ ] Two consumers of one allow produce one call. Two identical requests in the same second produce distinct IDs and hashes, each with independent approval, execution and rate accounting. A person may approve their own A1 request. An approved action runs and counts at the limit. Rejection, a changed target or a pause before dispatch prevents execution.
- [ ] Evaluate the acting type's verification condition on fresh facts for `carried_out` and the undo type's for an executed end. Record `verified` as `true` or `false` for a definite answer and `unverifiable` for a declared reason or a condition that cannot be evaluated. Log the result and actual lease end. A requested undo takes this path. TASK-041 handles expiry under the original authorization.

## Test Plan

- Stop the process before and after claim, ledger append, issuance and adapter return. Reconcile against observed state, then try reusing the approval, decision and credential independently.
- Correlate two simultaneous requests by decision hash through `decided`, `approved` and `carried_out`. Try swapping their approvals. Ensure the execution record names the allow and never repeats the approvals list.
- Test a false condition, an absent or stale fact and a type with only an `unverifiable` reason. Verify the recorded values for both execution and undo. Check `state_before` against an independent snapshot and exclude unchanged attributes.

## Context

- `.adf-spec/spec/core.md` §§3, 8.4-8.8, 9-10, A.1, A.4, A.9, B.3, B.6.
- `docs/implementation/implementation-brief.md` acceptance 2, 6 and 10.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-039](039-rolling-limits.md), [TASK-040](040-credential-broker.md), [TASK-041](041-lease-lifecycle.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] A counting adapter and durable recovery harness can observe each dispatch boundary.

## Notes

An uncertain effect requires reconciliation. Never treat a `require_approval` decision as an allow.
