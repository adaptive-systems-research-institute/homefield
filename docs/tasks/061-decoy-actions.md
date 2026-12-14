---
id: TASK-061
title: "Lease decoy placement and verify permanent removal on owned systems"
milestone: "M21: L11 Decoys and content for intruding agents"
priority: 3
estimate: 5
blockedBy: [TASK-049, TASK-060]
blocks: [TASK-063]
areas: [actuation, estate, range]
parent: null
---

## Summary

Add gated placement and removal with ownership checks and no effects outside the estate.

## Scope

### In scope

- Declare and record placement with a lease and removal with `lease: none` for inert assets, locally reporting synthetic credentials and passive text. Choose a necessary path in a controlled test workflow. Check ownership at planning and execution.
- Coordinate map registration, activation, expiry and cleanup. Fail safely on partial registration and exercise skip behavior before exposure. Document the owner's legal review step for real use.

### Out of scope

- Payloads, callbacks, external deployment or directing activity on another system.

## Deliverables

- `src/later/l11/actions.rs`, catalog declarations, placement lifecycle tests and documentation declaring Deceive beside the supported profile.
- Add schema coverage and local candidate cases in `tests/vectors/later/l11/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] Operating an asset without owning it is insufficient. Missing or disputed ownership stops placement. No content runs on, connects to or changes another organization's system. No external destination is contacted.
- [ ] Placement expires into removal unless confirmed by a person. Removal has no lease and never reinstalls the item. Register every item, verify first-party exclusion and raise a finding on simulated contact.
- [ ] Failure halfway through placement leaves no unregistered active item. Cleanup preserves unrelated later human changes.
- [ ] With only L11 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.

## Test Plan

- Test owned, unknown and third-party fixture labels in a disconnected range. Check the boundary log, map and ledger through placement failure, expiry, confirmation and independent removal. Advance beyond the former lease and assert no replacement.
- Run `cargo test --locked --no-default-features --features l11` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.

## Context

- `.adf-spec/spec/core.md` §§7-11, 16.5. Read `.adf-spec/spec/later.md` L11 and its opening rules.
- `docs/research-program.md` rules 1-10 and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md), [TASK-060](060-decoy-inventory.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L11 test plan covers enabled and disabled builds.
- [ ] Ownership, isolation and inventory skip checks cover the intended test path.

## Notes

Use only inert synthetic content. Keep detection and prevention outcomes separate. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
