---
id: TASK-006
title: "Restrict signed conditions and guard optional facts"
milestone: "M2: Deterministic gate and conformance"
priority: 2
estimate: 5
blockedBy: [TASK-002]
blocks: [TASK-010]
areas: [gate, formats]
parent: null
---

## Summary

Compile the allowed Cedar expressions without rewriting what the owner signed.

## Scope

### In scope

- Restrict scopes, protections, locks, preconditions, verification and property checks to a boolean expression over `resource`, A.5 fields and typed facts. Allow comparisons, `&&`, `||`, `!`, `has`, `like`, `contains`, `containsAll`, `containsAny`, `ip()` and `isInRange()` only.
- Preserve the owner's expression and evaluation of guarded branches. Put the level test first in forbids. A presence test checks freshness without reading the value. Track missing, stale and evaluation failures separately.

### Out of scope

- A second condition dialect or model evaluation.

## Deliverables

- `src/gate/conditions.rs`, fact schema builder and a shared truth table for grants, locks, protections, preconditions, checks and verification.

## Acceptance Criteria

- [ ] Strict validation accepts guarded optional access. Reject other roots, extra statements, unsupported calls and nonboolean results. `resource has name` is false without error for missing or stale values.
- [ ] An attempted failed value read applies a lock or protection, excludes a grant, makes a precondition false and leaves a property check unverified. For action verification, report `verified: unverifiable` under A.9. Attribute grant, lock and protection errors using A.4.
- [ ] The level guard prevents a broken forbid from lowering below its ceiling. An invalid fact type is a schema refusal before rule evaluation.
- [ ] A named fact cannot collide with any A.5 field or another fact on that asset. Refuse nonconforming facts before any rule reads them. Test a stale duplicate and a reserved name even when that field is optional.

## Test Plan

- Cross fresh, stale, absent and wrongly typed facts with each use. Compare a guarded short-circuit with a direct failed read. Exercise IP ranges and all allowed operators.

## Context

- `.adf-spec/spec/core.md` §§5.2, 8.7, A.9, B.1, B.6.
- `experiments/cedar-probe/src/main.rs` and `docs/implementation/architecture.md` under Conditions pass through.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#unreadable-inputs).
- Requires [TASK-002](002-core-documents.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The test schema distinguishes absent optional values from wrong types.

## Notes

Attribute names such as `resource.type` must survive translation even where the probe used `kind`. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
