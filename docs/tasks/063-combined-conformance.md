---
id: TASK-063
title: "Compare every core decision across optional builds"
milestone: "M23: Combined conformance and Cedar experiments"
priority: 2
estimate: 5
blockedBy: [TASK-050, TASK-051, TASK-052, TASK-053, TASK-054, TASK-055, TASK-056, TASK-057, TASK-058, TASK-059, TASK-061, TASK-062]
blocks: [TASK-066, TASK-067, TASK-068]
areas: [conformance, translation]
parent: null
---

## Summary

Qualify the supported additions together and account for every deferred translation rule.

## Scope

### In scope

- Test core-only, each of twelve single items, all items, and all-minus-one combinations against the fixed reference. Run each enabled item's vectors and disabled-input checks by kind.
- Reconcile `src/formats/mod.rs` and `homefield inspect` with all twelve Cargo features. Extend `tests/install.rs` and check actual CLI output against the independently selected feature set in the matrix.
- Exercise interactions among filters, scoped ceilings, timed holds, pins, proposals, dispositions and decoy actions. Repeat native comparisons for all five projects in the range.

### Out of scope

- Changing a core expectation to fit an addition or publishing project findings.

## Deliverables

- CI feature matrix, supported-item report, private translation comparison and `tests/combined.rs`.

## Acceptance Criteria

- [ ] All 26 configurations build. Each configuration passes all 49 published decisions under the README comparator and eleven B.4 known answers. All 13 builds with L10 also pass `tool-definition`, for 12/12 answers. Rerun the 27 local case groups and compare the independent fixed-input core reference with TASK-049. Each enabled suite has positive and negative cases and an explicit case count.
- [ ] `supported_additions` lists exactly the enabled items in numeric order with no duplicates for every build. Expect an empty list for core, one item for each standalone build, L1 through L12 together and exactly eleven in each omission build. Include L4, L5, L7, L8, L9, L10, L11 and L12.
- [ ] Disabled fields never become permissive by omission. In combined cases, filters narrow only grants, applicable locks dominate and A1 terms remain band-owned.
- [ ] All deferred project rules are either tested or explicitly outside the format with reasons. Core reruns independently with every addition removed.

## Test Plan

- Remove an enabled entry from an inspection result and verify the matrix rejects it. Use separate target directories for concurrent configurations and create a local `target/` for scratch fixtures.
- Run a clean matrix including `cargo test --locked --all-features` and the core-only command. Mutate an asserted level, omit an item suite and mishandle a disabled field as negative controls. A reason-only change passes the published comparator. Separately replay the TASK-049 reference with the same test ID sequence and clock. Unique operational IDs must never be normalized away in signed documents.
- Verify active signed Later documents enter the policy digest when in force. Exercise L2 expiry, inert L8 proposals and a removed L10 pin. Check changes to approval hashes, omission of empty lists versus null and cross-pass reuse of a vote.

## Context

- `.adf-spec/spec/core.md` Appendix C, §§15-16.
- `.adf-spec/spec/later.md`, `.adf-spec/docs/existing-systems.md` and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-050](050-earned-autonomy.md), [TASK-051](051-reversal-hold.md), [TASK-052](052-time-conditions.md), [TASK-053](053-request-origin.md), [TASK-054](054-confidence.md), [TASK-055](055-position.md), [TASK-056](056-layers.md), [TASK-057](057-proposals.md), [TASK-058](058-dispositions.md), [TASK-059](059-tool-pins.md), [TASK-061](061-decoy-actions.md), [TASK-062](062-class-filter.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The permitted inputs, evidence boundary and stopping point are recorded.
- [ ] The fixed corpus and all twelve independent feature suites are available.

## Notes

Use deterministic clocks, seeds and policy bytes. Report nondeterministic operational timings outside the decision comparison. Keep experimental evidence separate from core conformance and release claims.
