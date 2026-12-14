---
id: TASK-009
title: "Grade preparation, reversibility and regret in order"
milestone: "M2: Deterministic gate and conformance"
priority: 2
estimate: 5
blockedBy: [TASK-008]
blocks: [TASK-011]
areas: [gate, catalog]
parent: null
---

## Summary

Compute the six-part profile and first matching band from verified facts for one action and target.

## Scope

### In scope

- Take the best of declared restore and each `preparation` whose `confirmed_by` fact is true. Unreadable confirms nothing without error. Then degrade one step unless `tested_on` includes the asset type or `ip_address` for an unassigned address. Unknown type is untested. Retain persistence, effort, window, loss and residue.
- Apply high tests only to writes, then the three low alternatives and finally moderate. Use `destroys_value` unless any counted class is in `no_value_for`. Upgrade only `one` disruption to service if the target has dependents or that is unknown.

### Out of scope

- Changing thresholds based on intuition or reading the band from a planner.

## Deliverables

- `src/gate/regret.rs`, boundary fixtures and an explanation of which predicate selected each band.

## Acceptance Criteria

- [ ] A read is low even on a critical host. Only `outside_notice` among residue values triggers high for a write. Other high triggers are criticality 3, unknown or wide reach, coordinated undo or no computed restore with value destroyed. Otherwise low requires criticality at most 1 plus either mechanical strength and no value loss, or exact automatic undo with a short lease, small reach and disruption of none, outside or one. All other writes are moderate.
- [ ] Apply short lease and small reach inclusively and wide reach strictly above the threshold. Test 15m/16m, 1/2, 25/26 and signed replacements. An absent lease counts as indefinite and cannot meet the short-lease test.
- [ ] Compare best preparation followed by exact to partial, partial to none and none to none. A visible ban and qualifying mechanical workstation isolation are low. Noncritical corroborated revocation is moderate.

## Test Plan

- Compare multiple verified preparations, missing confirmation and stale asset type. Exercise value exceptions with counted and unrelated findings. Separate the computed profile from the declared values used for the A2 exclusion.
- Hold the other predicates fixed on a low write. Test `warning`, `evidence` and `lost_business` individually, then include `outside_notice`. Repeat as a read.

## Context

- `.adf-spec/spec/core.md` §§7.1-7.4, 8.7, B.2.
- `.adf-spec/docs/authority-model.md` under Reversibility and How the decision is made.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-008](008-strength.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The fixture records actual preparation and undo rehearsal by target kind.

## Notes

Use B.2 order for restore. The planner chooses between equal effects. A gate decision records the candidate actually requested.
