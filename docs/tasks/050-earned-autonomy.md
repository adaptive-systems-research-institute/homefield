---
id: TASK-050
title: "Record promotions and automatically reinstate the A1 lock"
milestone: "M11: L1 Earned autonomy"
priority: 3
estimate: 5
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [authority, agents, conformance]
parent: null
---

## Summary

Add a promotion record and scheduled evidence checks for action types whose owners require earned autonomy.

## Scope

### In scope

- Begin with the catalog lock at A1 and shadow decisions judged by people. Use the signed `promotion` with `replaces`, `action_type`, `threshold` and `measured` decision counts and agreement percentages, `undo_exercised_on` for the copy, model, harness version, settings digest and `checked_every`.
- Bind `supports.grants` to the supported grant IDs and `supports.unlocked_version` to the hash of the signed action type version with its lock removed, or null when none. After both thresholds and the undo exercise pass, a signer may remove the lock with a signed successor action type or activate a grant. Recheck on schedule and after relevant events. Revisit AiSOC and Vigil promotion cases.

### Out of scope

- Making earned autonomy a core requirement or assigning the model a vote.

## Deliverables

- `src/later/l1/`, promotion schema, local history inspector and demotion tests.
- Add schema coverage and local candidate cases in `tests/vectors/later/l1/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] Below threshold or without a rehearsed undo there is no promotion. At threshold only a signer can loosen. A grant alone never defeats the A1 lock.
- [ ] Scheduled agreement below threshold, one wrong action, failed undo, or changed model, harness version or settings each add A.11 restrictions to lock the type at A1 and pause exactly the supported grants. Only signed lifts remove them.
- [ ] Recheck survives restart. Recovery of agreement alone cannot promote the type again.
- [ ] With only L1 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.
- [ ] Verify support for a list of grants, an unlocked version and both together. Include the signed promotion in the policy digest while in force and retain its complete activation document.

## Test Plan

- Use two types and known agreement counts. Trigger each demotion independently, verify unaffected grants and require separate signed recovery. Compare the project-specific thresholds.
- Run `cargo test --locked --no-default-features --features l1` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.
- Compare two revisions of the same action type. Check that the recorded hash names the precise unlocked version. Exercise the published null variant.

## Context

- `.adf-spec/spec/core.md` §§7.1, 8.1, 8.6, 10.8, C. Read `.adf-spec/spec/later.md` L1 and its opening rules.
- `docs/implementation/implementation-brief.md` acceptance 12 and `.adf-spec/docs/existing-systems.md` on AiSOC and Vigil.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L1 test plan covers enabled and disabled builds.
- [ ] The owner threshold and agreement denominator are fixed before replay.

## Notes

Exercise retained lock and signed removal separately. The core ceiling still governs every grant. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
