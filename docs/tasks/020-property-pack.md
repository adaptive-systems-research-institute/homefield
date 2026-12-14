---
id: TASK-020
title: "Provide ten testable properties for the first estate"
milestone: "M4: Map and continuous verification"
priority: 3
estimate: 3
blockedBy: [TASK-018, TASK-019]
blocks: [TASK-021, TASK-022]
areas: [properties, sensing]
parent: null
---

## Summary

Give the installer editable suggestions that cover ordinary assets and the organization's own agents.

## Scope

### In scope

- Include management exposure, nonhuman owner and expiry, patch interval, workstation-to-admin distance, shared agent credentials, agent identity, privilege bounds, network reach, shared-store monitoring and dependency freshness.
- Supply per-asset derived facts for checks that need graph traversal. Map each property to a registered deterministic producer, owner, severity and schedule. Its finding class must support both the applicable asset subjects and `property`.

### Out of scope

- Automatic activation of suggestions, scanning outside the owner inventory or acting on findings.

## Deliverables

- `examples/properties/`, safe passing and failing fixtures, and a coverage table keyed by property ID.

## Acceptance Criteria

- [ ] At least ten distinct signed properties run with one local owner. Each controlled violation emits a finding from a registered deterministic check. Verify mechanical strength on a matching request with a successful recheck.
- [ ] With no false result, a required value that cannot be read gives unverified. A repaired fixture passes the original finish test. Check the selected count on an empty readable scope.
- [ ] The shared credential violation names the affected store and workloads without disclosing credential material.

## Test Plan

- Run the full pack on clean, independently broken and stale snapshots. Verify finding counts by property and expected asset, then repeat with reversed ingestion order.
- Withhold inventory enumeration. Assert one property-subject finding per unverified property, with no assets. Verify no such finding upgrades request strength.

## Context

- `.adf-spec/spec/core.md` §§5-6, 11-12, A.6.
- `.adf-spec/docs/threat-model.md` items 1-5 and `docs/implementation/implementation-brief.md` acceptance 4.
- See [coverage](coverage.md#specification-and-brief).
- Requires [TASK-018](018-sensors.md), [TASK-019](019-property-engine.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The ten checks have known clean, violated and stale observations.

## Notes

Keep examples small enough for one website and its dependencies. Avoid requiring a directory service or team rota. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
