---
id: TASK-058
title: "Require leased exceptions and human-confirmed suppression"
milestone: "M19: L9 Dispositions"
priority: 3
estimate: 5
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [actuation, findings]
parent: null
---

## Summary

Declare three disposition action types with normal grading, broker, verification and evidence.

## Scope

### In scope

- Require a lease and `keeps_expiry: true` for suppression and allow-list entries. Only human-confirmed outcomes may suppress future findings. Enforce `closes` on a closing type and its own lock for protected classes.
- Verify expiration and compare Vigil, kodeblue and AiSOC disposition policies.

### Out of scope

- Model-trained suppression or making L12 a prerequisite for class protection.

## Deliverables

- `src/later/l9/`, disposition catalog entries, expiry and prior-confirmation tests.
- Add schema coverage and local candidate cases in `tests/vectors/later/l9/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] Each confirmation extends the existing end by exactly one declared lease length and retains an expiry. Missing lease or flag fails validation for either type. Expiry restores evaluation and records the result.
- [ ] Repeated agent verdicts never substitute for human confirmation. A protected class cannot be closed by an agent even with a conflicting grant.
- [ ] A type with `closes` cannot close any other class. Permitted closures have decisions, verification and evidence. Closing does not certify an unverified property as true.
- [ ] With only L9 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.

## Test Plan

- Advance a clock through both exception types, confirm twice and compare exact ends, exercise a class outside `closes`, submit agent-only history and recheck a locked class against a high grant.
- Run `cargo test --locked --no-default-features --features l9` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.

## Context

- `.adf-spec/spec/core.md` §§6-8, 9, 10. Read `.adf-spec/spec/later.md` L9 and its opening rules.
- `.adf-spec/docs/existing-systems.md` on dispositions and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L9 test plan covers enabled and disabled builds.
- [ ] The test history distinguishes human confirmations from automated verdicts.

## Notes

Use L9's own catalog and lock semantics for class protection. Preserve the original observation for audit. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
