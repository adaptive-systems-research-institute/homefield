---
id: TASK-018
title: "Collect inventory and watch shared stores read-only"
milestone: "M4: Map and continuous verification"
priority: 3
estimate: 5
blockedBy: [TASK-017]
blocks: [TASK-020]
areas: [estate, sensing]
parent: null
---

## Summary

Feed the map and finding pipeline through replaceable read-only connectors.

## Scope

### In scope

- Provide inventory and telemetry adapters for the range topology plus deterministic replay. Include hosts, identities, services, network access, code, storage, dependencies and automated workloads.
- Monitor multi-writer stores for observable agent-to-agent artifacts. Declare deterministic producers in signed finding classes. Capture source lineage, event times and evidence hashes. Answer each gate recheck on its subject with `holds`, `fails` or `no_answer`.

### Out of scope

- Live targets, raw text in planner data or a fixed vendor dependency.

## Deliverables

- `src/sensing/`, connector contract tests, synthetic event streams and a permissions inventory.

## Acceptance Criteria

- [ ] Two connector implementations feed the same typed snapshot. No connector operation changes a source. Failed reads age out visibly.
- [ ] Known shared-store activity raises a registered finding. Rechecking it gives mechanical request strength only when the check still holds and its subject counts. A legitimate twin and a repeated input exercise false positives and deduplication.
- [ ] Direct and indirect telemetry inputs retain their common upstream source. Nothing depends on a hostile-intent label.

## Test Plan

- Replay synthetic network, file, identity and host records. Disconnect a source, deny every write in a test double and compare its snapshot and access log before and after.

## Context

- `.adf-spec/spec/core.md` §§4-6, 10.10, 11.
- `.adf-spec/docs/threat-model.md` items 1-3 and 5, `docs/research-program.md` under The range.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-017](017-estate-store.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] Connector fixtures include a permitted read set and a way to count attempted writes.

## Notes

Scope every connector to the read permissions the installer can provide. Record blind spots as unknowns. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
