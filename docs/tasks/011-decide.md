---
id: TASK-011
title: "Evaluate B.3 and explain every raising and lowering rule"
milestone: "M2: Deterministic gate and conformance"
priority: 2
estimate: 5
blockedBy: [TASK-009, TASK-010]
blocks: [TASK-012, TASK-071]
areas: [gate]
parent: null
---

## Summary

Expose a pure decision function over typed snapshots, policy, time and runtime state.

## Scope

### In scope

- Before reading a request on either pass, read the catalog, the defaults with their locks and the signer list. If any is unreadable, refuse with `policy_unreadable` before step 1. Leave `policy_digest` and `compiled_digest` null and explain the failure. Keep decoding errors from preempting this check.
- Step 1 reads only the request and catalog. Check the A.8 structure and validate `requested` as a B.5 time. Use `unknown_action_type` only for a well-formed request naming a type the catalog lacks. Use `invalid_request` for every other step 1 failure, including a wrong target prefix, missing, extra or mistyped arguments and negative counts.
- Step 2 stops on pause. Step 3 resolves target and asset arguments, computes facts and validates requester, resource and request against the schema. Step 4 refuses false or unreadable preconditions.
- Collect all raises and ceilings. Inspect Cedar diagnostics on every A3, A2 and A1 query, including an allow. A failing forbid applies at the levels it bars, a failing permit is absent and an unattributable error refuses the request. Emit A.4 with typed errors, refusal code, requester, times, shadow flag and digests when readable.

### Out of scope

- Durable state, approval collection, second-pass filtering and action execution.

## Deliverables

- `src/gate/decide.rs`, the decision projection and tests using an injected clock and counter snapshot.

## Acceptance Criteria

- [ ] With readable policy, step 1 failures precede pause. Valid paused requests give `advise` at A0, `computed: null`, no raises and a `pause_switch` lowering. Record an unreadable switch as an error. Every refusal has null `autonomy` and `computed`, empty `raised_by`, `lowered_by` and `approvals`, and its exact refusal code, including after computation.
- [ ] Report the resolved target, request strength, count and highest criticality, computed reversibility, disruption, value and band. When evaluation reaches the raising rules, record the default even at A0, every matching grant with its level and every applicable ceiling or single-level forbid, including ones that did not decide the result.
- [ ] Use `missing_fact`, `stale_fact`, `evaluation` and `unreadable` as in A.4. Map gaps and unanswered rechecks add no error. Step 3 gives `facts` for schema errors, argument asset misses and name collisions. Step 4 gives `precondition`. An unwritable ledger for writes gives `ledger` and unattributable diagnostics give `error`.
- [ ] On the first pass A0 advises, A1 requests approval with expiry at decision time plus deadline, and A2/A3 allow. Only allows carry `valid_until`, determined by `decision_valid_for` in defaults and shipped as five minutes. Return lease duration for allow and approval when declared. Never project an end before execution.
- [ ] Emit every A.4 field. Assign a fresh gate-issued `id` to every decision, including refusals and shadow. Supply the identifier to the pure calculation as an explicit input. `approvals` is empty except on an allow based on counted approvals. `approval` holds terms only while asking.
- [ ] Repeat the request's `action_type`, `target`, `arguments`, `findings` and `requested_by` in A.4, null where absent on malformed input. Store findings by identifier. Bind the first four fields with `request_hash`. No rule reads `requested`. Omit it from the decision. Use gate time for every decision and deadline.

## Test Plan

- Exercise all nine cells, multiple grants and all B.6 outcomes with fixed time and no network, model or clock I/O. Reproduce the probe's missing criticality and inject a failed permit, failed forbid and unidentified error.
- Test validation while paused, schema failure before preconditions, a valid unknown target with a failing precondition, and an unknown dependent with no applicable grant.
- Use a deterministic ID source in isolated test runs. Two requests identical down to the second in the same run have the same request hash and distinct decision IDs and hashes. Verify no map reads on pause and no computed fields on any refusal.
- Fail each mandatory policy read with pause on and off, for valid, unknown and malformed requests. Assert `policy_unreadable`, null digests and no validation, pause, fact or rule evaluation. Restore policy and combine a malformed time with an unknown action to require `invalid_request`. Vary valid requester times and check for the same `request_hash`, outcome and deadlines.
- Omit each of the five repeated fields in turn. With readable policy, require `invalid_request`, preserve the supplied values and check that the missing field is null in A.4.

## Context

- `.adf-spec/spec/core.md` §§8.2-8.7, 9, A.4, A.8, B.3-B.6.
- `experiments/cedar-probe/output.txt` and `docs/implementation/architecture.md` under Errors.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#unreadable-inputs).
- Requires [TASK-009](009-regret.md), [TASK-010](010-compile-cedar.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The decision input includes an explicit time, policy revision, caller and runtime snapshot.

## Notes

TASK-071 reuses this evaluation for the second pass before TASK-013. Keep the gate offline, preserve complete rule attribution and separate the production ID allocator from fixture inputs.
