---
id: TASK-055
title: "Enforce position filters and trusted scoping"
milestone: "M16: L6 Intruder position"
priority: 3
estimate: 5
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [gate, findings, authority]
parent: null
---

## Summary

Add class `position`, finding `scoped`, action `visibility` and `positions` on grants and locks.

## Scope

### In scope

- Derive the deepest position over counted findings in order outside, foothold, established. If none count or any counted class lacks position, use unknown. A `scoped` mark must name a person or deterministic producer. A model's mark has no effect.
- For a known position, match a listed grant. Apply a listed lock if at least one finding giving the deepest position lacks a trusted mark. Unknown misses a filtered grant and applies a position lock. `visibility` informs authors only. The gate never reads it.

### Out of scope

- Changing §7.4 band rules or inferring position from intent.

## Deliverables

- `src/later/l6/`, five field extensions, position-aware witness tests and examples for the two observable action types.
- Add schema coverage and local candidate cases in `tests/vectors/later/l6/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] A deepest tie with one unscoped finding keeps the example A1 ceiling. All deepest findings scoped by trusted actors remove that test even when a shallower one remains unscoped. Ignore model-set marks.
- [ ] An unknown position with a relevant restriction misses the grant and applies the lock. Outside visibility alone leaves the mechanical block unchanged.
- [ ] Position adds no fourth band and cannot raise a core ceiling.
- [ ] With only L6 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.

## Test Plan

- Permute mixed depths and ties, omit one class position, vary marks and provide zero counted findings. Changing only visibility cannot change the gate's grade or level.
- Run `cargo test --locked --no-default-features --features l6` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.

## Context

- `.adf-spec/spec/core.md` §§6-8, B.3, B.6. Read `.adf-spec/spec/later.md` L6 and its opening rules.
- `.adf-spec/docs/authority-model.md` under Warning the intruder and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L6 test plan covers enabled and disabled builds.
- [ ] Position declarations and scoping evidence have independently verifiable sources.

## Notes

A scoped finding changes the lock test. It does not waive a grant's position test. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
