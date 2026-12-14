---
id: TASK-007
title: "Resolve a snapshot and compute reach and criticality"
milestone: "M2: Deterministic gate and conformance"
priority: 2
estimate: 5
blockedBy: [TASK-002]
blocks: [TASK-008]
areas: [estate, gate]
parent: null
---

## Summary

Supply a deterministic view of the assets and people touched by a request.

## Scope

### In scope

- Resolve targets by typed ID or address. Apply `target` or `dependents`, taking the transitive union of edges declared at either end, counting each affected asset once even with cycles. Exclude the provenance field `source`.
- Add the named `reach_count` argument to the count. An asset argument stays outside reach. Resolve it only at B.3 step 3. A missing or unreadable asset argument there gives `refuse` with `facts`. The target prefix is checked at step 1. Use the asset record's `type` for grading. Compute maximum criticality, treating null as 3.

### Out of scope

- Building a live inventory or treating a lookup failure as an unregistered address.

## Deliverables

- `src/estate/snapshot.rs`, `src/gate/reach.rs` and graph fixtures.

## Acceptance Criteria

- [ ] The registered gateway and its billing dependent yield count 2 and highest criticality 2. A confirmed address miss yields a synthetic `ip_address` target, count 1, criticality 0, no tags, owner, facts or dependents, and a null resolved asset.
- [ ] An ambiguous address, unresolved target or required dependent, or stale record gives unknown reach, criticality 3 and no grant. A stale asset retains its resolved ID. Independently fresh facts can still satisfy preconditions.
- [ ] One mail service and 40 mailboxes yield 41. An argument naming the enforcement service does not add it to reach. Known count with null criticality and unknown reach remain distinct.

## Test Plan

- Test both edge directions, diamonds, cycles, duplicate addresses, clean misses and missing argument assets. Compare the partner, stale-record, missing-dependent and count-argument vectors. Add a matching high grant to a local unknown-reach case.
- Present the same well-typed missing asset with and without pause. Assert zero map reads and A0 advice when paused, and step 3 refusal when unpaused. Exercise a zero value for the argument named by `reach_count` and reject a missing count at step 1.

## Context

- `.adf-spec/spec/core.md` §§3, 5.1, 7.3, A.5, B.2, B.6.
- `.adf-spec/spec/conformance/core/block-registered-partner-address.yaml`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#unreadable-inputs).
- Requires [TASK-002](002-core-documents.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The partner map, a known address miss and an incomplete graph can be tested separately.

## Notes

Compute reach using snapshots outside live I/O. Preserve the distinction between a valid unknown and a schema failure.
