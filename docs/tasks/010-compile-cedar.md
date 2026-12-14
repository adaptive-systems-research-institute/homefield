---
id: TASK-010
title: "Compile authenticated rules into a strict Cedar policy set"
milestone: "M2: Deterministic gate and conformance"
priority: 2
estimate: 5
blockedBy: [TASK-003, TASK-004, TASK-006]
blocks: [TASK-011]
areas: [gate, authority]
parent: null
---

## Summary

Create an immutable policy set with stable rule identifiers and separate source and compiled digests.

## Scope

### In scope

- Compile the nine cells and each eligible grant as downward-closed permits with stable IDs. Match action, scope, band and request strength. Unknown reach disables all grants. Consume the gate's grant states, restrictions and time instead of trusting a file's state.
- Compile the conjunction of each lock's specified selectors, catalog locks, applicable restrictions, protections and reached limits as forbids. Exclude A2 alone only for writes with no declared lease or declared restore none, regardless of computed restore. Keep dynamic counts and approvals in gate state.

### Out of scope

- Hand-editing compiled policies or trusting the probe as a complete evaluator.

## Deliverables

- `src/gate/compiler.rs`, strict schema and a deterministic rule-to-document index with SHA-256 digests.

## Acceptance Criteria

- [ ] The shipped matrix is A3/A2/A2, A2/A2/A1, A1/A1/A0 in mechanical, corroborated, single order. No initial band lock or protection ships.
- [ ] Absent highest band ends at moderate. Omitted strength above low requires corroborated or mechanical. Unverified, proposed, paused, revoked and expired grants give no permit. Include a proposed grant that reaches the threshold only if an unnamed rules signer is counted. An allow for a read at A2 needs no lease.
- [ ] Compute the B.4 policy digest from the sorted hashes of current action types, classes, properties, defaults, signer list, active and paused grants, and effective restrictions. Exclude superseded or pending versions, proposed, revoked and expired grants, ended restrictions and all lifts. Record a separate SHA-256 of the unsigned compiled set. Reordering grants is stable. Signed content changes regenerate the set and change its digest.
- [ ] A paused grant is in the digest but gives no permit. Remove the grant and its pause at expiry and remove a revoked grant and its restrictions immediately. Shadow adds the proposed documents evaluated alongside all in-force members. Test the selected set independently of the compiled digest.

## Test Plan

- Strictly validate each candidate. Compare identical grants in different orders, add a restriction, alter a signed field and test a leased write with untested undo. Confirm the read-on-critical-host case remains A2.
- Reproduce `policy-digest-membership` with the B.4 selector. Check before, at and after expiry, a lift, replacement and shadow evaluation. Distinguish the six included hashes from the nine excluded examples.

## Context

- `.adf-spec/spec/core.md` §§8.1-8.3, B.1-B.4, C.
- `experiments/cedar-probe/{src/main.rs,output.txt}` and `docs/implementation/architecture.md`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-003](003-canonical-signatures.md), [TASK-004](004-catalog.md), [TASK-006](006-conditions.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The schema, current signer set and trusted default cells are available as deterministic fixtures.

## Notes

Verify signatures before compilation. Compile only trusted policy for execution. Keep proposed shadow inputs isolated and follow §9 if policy cannot be read.
