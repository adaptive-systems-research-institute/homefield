---
id: TASK-019
title: "Schedule per-asset checks and track bounded work"
milestone: "M4: Map and continuous verification"
priority: 3
estimate: 5
blockedBy: [TASK-017]
blocks: [TASK-020]
areas: [properties, findings]
parent: null
---

## Summary

Evaluate signed properties on schedule and keep a task open until the original check passes.

## Scope

### In scope

- Evaluate scope for each asset and check each selected asset once. Retain per-asset results, report the number selected and track verification against `verify_every`. A readable empty selection is true with count zero.
- Create structured findings for violations and unverified results. Bind each to the property, owner, subject, sources and check version. Create or update a bounded task with the same finishing test.

### Out of scope

- Using an agent to decide truth or allowing an unsigned suggestion to become a rule.

## Deliverables

- `src/properties/`, scheduler and task lifecycle tests with an injected clock.

## Acceptance Criteria

- [ ] Any failed check makes the property violated even alongside unknowns. With none false, any undecidable scope or check, unreadable inventory or overdue verification is unverified. All selected checks true gives true, including an empty selection on a readable map.
- [ ] Emit one finding per failed or unchecked asset. If assets cannot be listed, emit exactly one finding with `subject: property:<id>`, `assets: []` and `property` equal to that property's ID. The class must list `property` among its permitted subjects. Preserve gaps even in a violated aggregate. Repeated observations do not create unbounded work.
- [ ] Only passing the original check closes work. No planner assertion can override it. Signed property changes pass the ordinary policy checks.

## Test Plan

- Test empty versus unreadable maps, a false result plus unknown scope, stale values, interval expiry and recovery after restart. Compare exact subjects, counts, aggregate and task state.
- Match the published `finding-about-a-property` shape. Assert no map lookup for the property subject and no contribution to request strength. Re-run the original check once enumeration recovers.

## Context

- `.adf-spec/spec/core.md` §§5.2-5.3, 6, A.6-A.7, B.1, B.5.
- `.adf-spec/docs/threat-model.md` item 3.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-017](017-estate-store.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The clock, signed property version and check that closes the task are fixed.

## Notes

Separate a deterministic check that observed a failure from a gap in evidence. Record why a result is unverified. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
