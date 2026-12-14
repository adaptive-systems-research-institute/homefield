---
id: TASK-004
title: "Bind typed catalog actions and producers to trusted checks"
milestone: "M1: Core documents and vector inputs"
priority: 2
estimate: 5
blockedBy: [TASK-002]
blocks: [TASK-008, TASK-010]
areas: [formats, gate]
parent: null
---

## Summary

Make the signed catalog the source of executable contracts for the five core action cases and their inverses.

## Scope

### In scope

- Declare every A.1 argument as required. Match names and types exactly. An asset is a prefixed identifier, an address uses `ip_address:`, a count is an integer ≥ 0 and a duration follows B.5. Validate `changes_state`, B.1 preconditions, `preparation` entries, `no_value_for`, `reach` and `reach_count`. Preserve function, technique, effect, loss, residue, lock, inverse, tested types and failure behavior.
- Require a B.1 verification condition or null with an `unverifiable` reason. Validate A.7 subject prefixes and producer entries with `id` and `deterministic`. Bind identities to authenticated producers and register model-free sensing checks separately.

### Out of scope

- Executing descriptive prose, inventing a policy language or enabling adapters.

## Deliverables

- `src/catalog/`, reviewable example catalogs for blocking, revocation, both host isolation cases and rebuild, and invalid catalog fixtures.

## Acceptance Criteria

- [ ] Check target prefixes, `reach_count` references, inverse and fallback contracts. Reject missing, extra or mistyped arguments. Zero is a valid count and never a substitute for an omitted argument. Require a limit for every write and no lease on declared restore none. Support a read with no limit or lease.
- [ ] Only the type owns lease, limit and fallback. Keep `destroys_value` boolean and the exception classes in `no_value_for`. Only confirmed facts improve restore.
- [ ] Reject producers outside the declared list at submission and reject supplied strength. A matching model-free producer still needs a successful recheck for mechanical strength.
- [ ] At each activation validate fallback relations in both directions. Require the same target type and a subset of the original argument names with identical types. A change to either type that breaks the relation cannot take effect.
- [ ] Every property references a class allowing `property` subjects. No action targets a property.

## Test Plan

- Exercise invalid catalog fields, arguments, verification alternatives and `confirmed_by` facts. Validate a decision-only vector that omits the named undo and a complete executable bundle that includes it.
- Change the primary and the fallback independently. Exercise wrong target, missing or differently typed argument, proper subset and empty subset. Test the published missing-argument and negative-count requests and a zero control.

## Context

- `.adf-spec/spec/core.md` §§6, 7.1-7.2, 8.8, A.1, A.7-A.8, B.1, B.3, B.5.
- `.adf-spec/spec/conformance/core/block-registered-partner-address.yaml` and `.adf-spec/spec/conformance/core/read-on-critical-host.yaml`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-002](002-core-documents.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The five action cases have known target types, preconditions and producer bindings to exercise.

## Notes

The published vector can describe a decision without including the inverse tool. Keep executable catalog checks distinct from vector input validation. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
