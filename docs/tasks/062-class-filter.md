---
id: TASK-062
title: "Require every cited finding to match the grant's class list"
milestone: "M22: L12 Finding classes"
priority: 3
estimate: 3
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [gate, findings, translation]
parent: null
---

## Summary

Add optional `finding_classes` on grants and finish the detection-specific kodeblue mapping.

## Scope

### In scope

- Validate entries against the signed catalog. Require at least one citation and check every cited finding, including those outside the §6 counted subset. Apply all ordinary grant tests.
- Translate the kodeblue detection rule without moving its duration or cap onto the grant. Keep residual per-rule count differences explicit.

### Out of scope

- Any-match logic, new strength levels or a dependency on proposals.

## Deliverables

- `src/later/l12/`, grant extension and mixed-class vectors with a kodeblue translation fixture.
- Add schema coverage and local candidate cases in `tests/vectors/later/l12/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] No citations, an unreadable citation or one unlisted class defeats the grant regardless of order. Include a readable off-target finding of an unlisted class.
- [ ] A missing field leaves core behavior unchanged. Removing a registered class cannot leave an invalid permission active.
- [ ] The translated brute-force rule applies only to the indicated class. Test decisions where a matching default masks the lost grant by checking attribution.
- [ ] With only L12 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.

## Test Plan

- Permute mixed and repeated references, test unknown catalog IDs, absent and empty input, and compare one class-specific rule to the external policy in the qualified range.
- Run `cargo test --locked --no-default-features --features l12` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.

## Context

- `.adf-spec/spec/core.md` §§6, 8.1, B.3, B.6. Read `.adf-spec/spec/later.md` L12 and its opening rules.
- `.adf-spec/docs/existing-systems.md` under Three translations and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L12 test plan covers enabled and disabled builds.
- [ ] A complete grant and registered classes exist for both listed and unlisted findings.

## Notes

Test the L12 grant example with its timestamp, signer roles and cited detection. Use a real external test signature for activation. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
