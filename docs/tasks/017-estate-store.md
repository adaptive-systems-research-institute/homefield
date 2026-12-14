---
id: TASK-017
title: "Maintain the dated asset and provenance graph"
milestone: "M4: Map and continuous verification"
priority: 3
estimate: 5
blockedBy: [TASK-015, TASK-016]
blocks: [TASK-018, TASK-019]
areas: [estate]
parent: null
---

## Summary

Persist versioned estate observations and expose the same snapshot types used by the gate.

## Scope

### In scope

- Index owner, type, tags, criticality, addresses including partner and VPN endpoints, dependencies in both directions, reachability, identities, internal agents and privileges.
- Keep record-level `source`, `confirmed` and `fresh_for` separate from each fact's own metadata. Store telemetry as assets of type `source` with inputs in `depends_on`. Either endpoint can declare a dependency. The record's `source` field never creates one. Derive dependent counts, writable stores, writer sets and `agent_writers_sharing_a_credential` from opaque credential IDs.

### Out of scope

- Model inference of criticality or direct writes to the observed estate.

## Deliverables

- `src/estate/store.rs`, read-only snapshot API and a small versioned estate fixture.

## Acceptance Criteria

- [ ] Changing an edge or aging out a fact recomputes affected derived values and invalidates stale lineage. Old snapshots remain reproducible.
- [ ] Shared writers on repository, object store, dataset and package proxy are discoverable. A credential identifier never exposes a secret.
- [ ] Reproduce unknown reach for a stale record with a separately fresh isolation fact, and the partner dependent from either direction. Preserve null criticality as a typed unknown.
- [ ] Preserve the nonconforming status of a record with duplicate fact names or an A.5 field used as a fact name. Requests depending on it fail at B.3 step 3 with `facts`. Neither a last-writer policy nor a missing-record substitution is valid.

## Test Plan

- Import two observations out of order, advance the clock past freshness, remove an edge and replay the old snapshot. Compare derived counts to a hand-counted graph.
- Expire an ancestor behind two fresh sources. Refresh it and check whether independently supported findings can corroborate again. Submit collisions with `criticality` and a duplicate optional fact.

## Context

- `.adf-spec/spec/core.md` §§5.1, 7.3, A.5, B.1-B.2.
- `.adf-spec/docs/threat-model.md` items 2, 3 and 5.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-015](015-verify-ledger.md), [TASK-016](016-policy-lifecycle.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] Asset sources and confirmation times are known for the initial snapshot.

## Notes

Age derived facts with their inputs. Missing or stale telemetry at any depth prevents a finding that relies on it from corroborating another. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
