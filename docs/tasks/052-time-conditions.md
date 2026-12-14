---
id: TASK-052
title: "Match working hours, on-call coverage and change freezes"
milestone: "M13: L3 Conditions of time"
priority: 3
estimate: 3
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [gate, authority]
parent: null
---

## Summary

Add the optional `conditions` list to a grant without changing its other tests.

## Scope

### In scope

- Read `working_hours` from signed defaults with IANA `zone`, `days`, inclusive `from` and exclusive `to`. Obtain on-call and freeze facts with freshness limits from registered sources outside pure evaluation. Match `working_hours`, `someone_on_call` and `no_change_freeze` conjunctively.
- Re-read state before execution. Compare the relevant AiSOC and Wazuh-Autopilot schedule cases.

### Out of scope

- An external calendar requirement in core or a second lease on the grant.

## Deliverables

- `src/later/l3/`, grant and defaults schema extensions and clock-controlled schedule fixtures.
- Add schema coverage and local candidate cases in `tests/vectors/later/l3/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] Every listed condition must hold. A missing or unreadable required source removes that grant's raise while other grants and defaults remain available.
- [ ] A freeze starting or coverage ending between decision and execution prevents use of a stale raise. An unconditioned grant needs no rota.
- [ ] With only L3 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.

## Test Plan

- Enumerate all boolean combinations with a fixed clock. Check Madrid at 09:00 inclusive, 18:00 exclusive, an excluded day and either side of a UTC offset change. Age or fail each fact and retest execution. Reject unknown condition names.
- Run `cargo test --locked --no-default-features --features l3` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.

## Context

- `.adf-spec/spec/core.md` §§8.1, 8.7, B.3, B.6. Read `.adf-spec/spec/later.md` L3 and its opening rules.
- `.adf-spec/docs/existing-systems.md` schedule crosswalk and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L3 test plan covers enabled and disabled builds.
- [ ] The schedule fixtures specify time zone, interval edges and source availability.

## Notes

Evaluate the local schedule against an injected UTC instant. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
