---
id: TASK-060
title: "Register decoy assets and observe synthetic contact"
milestone: "M21: L11 Decoys and content for intruding agents"
priority: 3
estimate: 3
blockedBy: [TASK-049]
blocks: [TASK-061]
areas: [estate, sensing, agents]
parent: null
---

## Summary

Add `decoy` to assets, safe skip behavior and a structured finding for contact.

## Scope

### In scope

- Register each `decoy: true` asset on owned systems only and keep its state in the map and give the organization's agents and tools a mandatory exclusion path. Track coverage for consumers that do not consult the map.
- Register a deterministic sensor for contact with inert test assets or synthetic markers. Keep raw content out of planner context.

### Out of scope

- Placement, active content or contacting a third-party system.

## Deliverables

- `src/later/l11/inventory.rs`, asset schema extension, skip checks and contact fixtures.
- Add schema coverage and local candidate cases in `tests/vectors/later/l11/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] Every test decoy is registered and excluded from routine first-party agent and tool work. Missing registration blocks placement readiness.
- [ ] Synthetic contact emits a valid finding with asset, source and evidence reference. Test routine visits to real assets independently.
- [ ] An inventory gap is reported for outside consumers that cannot demonstrate skip behavior.
- [ ] With only L11 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.

## Test Plan

- Replay the same synthetic inventory with and without a decoy flag. Count first-party interactions and correlate one benign test contact with its finding.
- Run `cargo test --locked --no-default-features --features l11` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.

## Context

- `.adf-spec/spec/core.md` §§5-6, 10-11. Read `.adf-spec/spec/later.md` L11 and its opening rules.
- `.adf-spec/docs/threat-model.md` and `.adf-spec/docs/thesis.md` under The asymmetric answer.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L11 test plan covers enabled and disabled builds.
- [ ] The inventory can distinguish monitored contact from a first-party agent visit.

## Notes

The sensing path can record contact while routine agents skip the decoy. Keep those paths separate. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
