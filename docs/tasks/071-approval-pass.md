---
id: TASK-071
title: "Re-evaluate a request with the supplied approvals"
milestone: "M2: Deterministic gate and conformance"
priority: 2
estimate: 5
blockedBy: [TASK-005, TASK-011]
blocks: [TASK-013]
areas: [gate, authority, conformance]
parent: null
---

## Summary

Implement the second pass of B.3 as a pure gate operation over the same request, current policy and fresh facts. Make it available to conformance tests before the approval service exists.

## Scope

### In scope

- Accept the asking decision's hash and the answers presented for this pass. Reuse TASK-011's mandatory policy reads before step 1 and all eight steps, including early exits. Recompute the band and authority with the policy in force now.
- Count only verified approvals answering `approve` for that asking hash and request hash, given before its deadline, from distinct people eligible under the defaults for the newly computed band. Use the current number required. Take validity and timeliness evidence as inputs.
- Give this decision a fresh ID. Return the hashes of the approvals that counted in `approvals` only for a resulting approval-based allow. Keep `approval` for a new request's terms.

### Out of scope

- Collecting signatures, scheduling deadlines, notifying people, persisting the one-pass claim or executing effects. TASK-036 and TASK-042 handle those services.

## Deliverables

- A Rust gate operation, typed second-pass inputs and tests for policy and fact changes, including the five published approval cases.

## Acceptance Criteria

- [ ] At A1 or above with enough current approvals, allow at A1 even when a grant gives A3. Include the counted hashes, current validity window and declared lease. A reached rate limit permits this approved action.
- [ ] Without enough qualifying approvals, use ordinary step 8. A1 asks again with a new hash, current terms and new deadline. No previous approval counts toward the new decision. A2 or A3 can independently allow with `approvals: []`.
- [ ] If the catalog, defaults, locks or signer list cannot be read, refuse with `policy_unreadable` even with enough approvals and pause on. With readable policy and a valid request, pause returns advice. Advice or refusal ends the request. All outcomes except approval-based allows have `approvals: []`. Duplicate votes from one person cannot meet a two-person threshold.
- [ ] The five published second passes use the supplied `state.asking_decision` and `state.approvals`. The runner assumes timely signatures from approval-capable keys only for conformance. The pass still checks answer, identity, both hashes and current terms.

## Test Plan

- Exercise `approved-request-allowed`, `approved-request-approver-no-longer-named`, `approved-request-more-approvals-now-needed`, `approved-request-while-paused` and `approval-names-another-decision` from the pin. The asking document is absent. Check the successful A1 allow against the published approval hash.
- Fail each mandatory policy read between passes with pause on and off. Check the refusal and null digests. Restore the policy and vary the band, threshold, approver set and grant between passes. Include a wrong request hash, duplicate voter, late vote, a new A1 request and an independently permitted A2. Verify no credential or adapter is involved.

## Context

- `.adf-spec/spec/core.md` §§8.3, 8.5, 8.7-8.8, A.4, A.8, B.3-B.6.
- `.adf-spec/spec/conformance/README.md` and [first cases](coverage.md#first-cases).
- Requires [TASK-005](005-vector-reader.md), [TASK-011](011-decide.md).

## Definition of Ready

- [ ] The first-pass gate accepts a current snapshot and a gate-issued ID.
- [ ] The vector reader supplies the five published states and the B.4 approval hash function is available.
- [ ] Test inputs distinguish the original decision's deadline from the current band's approval terms.

## Notes

The production service starts this pass when enough approvals for the asking decision have arrived in time. A conformance input already represents that pass. Do not infer the old threshold from the new defaults.
