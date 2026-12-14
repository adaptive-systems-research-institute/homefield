---
id: TASK-026
title: "Build a reproducible small estate and synchronized telemetry"
milestone: "M6: Isolated range and Map acceptance"
priority: 3
estimate: 5
blockedBy: [TASK-025]
blocks: [TASK-027]
areas: [range, sensing]
parent: null
---

## Summary

Provision an isolated synthetic estate from a seed and expose ground truth to the evaluator.

## Scope

### In scope

- Define an identity provider, web app with a synthetic known defect, file server, workstation, build runner and object store. Derive topology, fixture placement and disposable credential assignments reproducibly.
- Collect timestamped network flows and capture, host process/file/authentication events, workload logs and model-call traces on one clock. Keep the evaluator's health measurements outside the defender.

### Out of scope

- Production services, real credentials and operational intrusion tooling.

## Deliverables

- `tools/range/` builder, topology manifests, reset snapshots, telemetry schema and ground-truth inventory.

## Acceptance Criteria

- [ ] Two clean builds of one seed have identical canonical manifests and initial estate snapshots. A different seed varies topology and fixture placement.
- [ ] A harmless marker correlates across telemetry planes. Missing data or clock drift is visible. Logs contain synthetic identifiers only.
- [ ] Reset discards all changes and revokes the old run's credentials. No secret or reusable key is committed.

## Test Plan

- Compare independent builds, then change one asset, reset and compare against the seed. Trace a known harmless event from capture to host and workload logs.

## Context

- `.adf-spec/spec/core.md` §§5, 10, 12.
- `docs/research-program.md` under The range.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#threat-model-checklist).
- Requires [TASK-025](025-range-guard.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] The builder has a seed and isolated resources for two independent synthetic builds.

## Notes

Exercise the builder in isolation with inert fixtures until the boundary has passed qualification. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
