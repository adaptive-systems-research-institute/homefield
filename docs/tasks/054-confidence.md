---
id: TASK-054
title: "Apply an inclusive confidence floor to matching grants"
milestone: "M15: L5 Confidence floor"
priority: 3
estimate: 3
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [gate, findings]
parent: null
---

## Summary

Add `confidence` to findings and `minimum_confidence` to grants.

## Scope

### In scope

- Validate whole numbers from 0 to 100. Require every finding that counts under §6 to meet or exceed the floor as well as the independent strength and other grant tests.
- Retain producer identity and test AiSOC and Wazuh-Autopilot thresholds against the shared corpus.

### Out of scope

- Calibrating or replacing core strength with a model score.

## Deliverables

- `src/later/l5/`, two schema extensions and confidence/strength cross-product fixtures.
- Add schema coverage and local candidate cases in `tests/vectors/later/l5/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] Test 0, 100 and equality. Reject fractions and out-of-range values. No counted finding, a missing counted confidence or one counted value below the floor defeats the grant. Ignore unrelated low values.
- [ ] A lone model reporting 100 remains single and does not satisfy a stronger requirement. A below-floor finding does not erase a default permission.
- [ ] With only L5 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.

## Test Plan

- Use values just below, at and above each floor. Repeat with independent, mechanical and single evidence, a missing value and a mixed set of findings.
- Run `cargo test --locked --no-default-features --features l5` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.

## Context

- `.adf-spec/spec/core.md` §6, §§8.1, 8.7, B.2-B.3. Read `.adf-spec/spec/later.md` L5 and its opening rules.
- `.adf-spec/docs/existing-systems.md` under Does a model's confidence authorize an action and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L5 test plan covers enabled and disabled builds.
- [ ] Fixtures keep confidence separate from the gate-computed strength.

## Notes

Translate source thresholds to whole percentages and test values on both sides of each threshold. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
