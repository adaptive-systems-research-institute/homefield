---
id: TASK-051
title: "Expire a lock after a human reversal"
milestone: "M12: L2 Hold after a person's reversal"
priority: 3
estimate: 3
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [authority, actuation]
parent: null
---

## Summary

Add `after_human_reversal` to defaults and `expires` to locks.

## Scope

### In scope

- Enable only when signed defaults contain `after_human_reversal`. There is no shipped setting. On human rejection or undo, create an A.11 restriction containing an identified lock for that target and type with `hold_at` and duration `for` from the setting. Persist its origin, expiry and relation to the original decision.
- Apply it alongside existing ceilings during review and dispatch. Revisit Vigil's hold.

### Out of scope

- Permanent demotion, automatic re-execution or removing an independent lock.

## Deliverables

- `src/later/l2/`, defaults and lock schema extensions and a timed event history.
- Add schema coverage and local candidate cases in `tests/vectors/later/l2/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] With A1 for seven days the same type and target cannot exceed A1 until expiry. Other targets and types keep their decisions.
- [ ] Automatic lease expiry is not a human reversal. Restart retains the hold. At expiry remove the restriction from the policy digest and leave a stricter independent lock in place. Verify the digest just before and at expiry.
- [ ] With only L2 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.

## Test Plan

- Test absent configuration, reject and undo separately at start, just before expiry and at expiry. Expire automatically without a signer and require a signed lift for early removal. Race a queued execution with a reversal and inspect the ledger.
- Run `cargo test --locked --no-default-features --features l2` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.

## Context

- `.adf-spec/spec/core.md` §§8.4-8.6, A.3. Read `.adf-spec/spec/later.md` L2 and its opening rules.
- `.adf-spec/docs/existing-systems.md` on Vigil and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L2 test plan covers enabled and disabled builds.
- [ ] The defaults fixture specifies both the duration and the reversal ceiling.

## Notes

Expiry follows the signed schedule. Manual early removal is a loosening. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
