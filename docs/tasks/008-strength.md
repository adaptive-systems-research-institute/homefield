---
id: TASK-008
title: "Derive request strength from counted findings and sensing rechecks"
milestone: "M2: Deterministic gate and conformance"
priority: 2
estimate: 5
blockedBy: [TASK-004, TASK-007]
blocks: [TASK-009]
areas: [gate, findings]
parent: null
---

## Summary

Return the strongest applicable request strength and the exact set of findings that count for the target.

## Scope

### In scope

- Count a readable citation only if its subject is the target or resolved asset, its class admits that subject prefix and its producer is listed. Use typed `subject`, `produced_by`, affected asset IDs including identities, nullable event property, sources and `evidence_ref`. Ignore unreadable and off-target citations without errors.
- Request fresh deterministic rechecks from sensing. Supply answers as immutable inputs. For any pair that counts, compare disjoint direct sources and their upstream closure, including direct or transitive feeding in either direction and shared ancestors.

### Out of scope

- Agent-declared strength or confidence thresholds.

## Deliverables

- `src/gate/strength.rs`, provenance fixtures and deterministic rule replay interface.

## Acceptance Criteria

- [ ] A deterministic listed producer plus `holds` gives mechanical. `fails` and `no_answer` give no mechanical credit. Only counted findings affect strength and value exceptions. An unanswered recheck adds no decision error.
- [ ] Two independent counted findings give corroborated unless mechanical applies. A missing or stale source at any depth shares upstream with every other source. A finding depending on one cannot corroborate any other, even when its immediate sources are fresh. Provenance metadata alone is never a dependency.
- [ ] Everything else is single, including no counted finding. A different subject or unreadable citation contributes nothing. A `property:<id>` subject never enters asset resolution, contributes no strength or value exception and adds no error. A model cannot supply strength.

## Test Plan

- Replay the published recheck, unrelated-subject, shared-upstream, stale-upstream and property-subject cases. Age a source several edges upstream. Compare with a separate clean independent pair. Vary the check answer, source graph, target alias, producer and order independently. Test a qualifying pair alongside a third irrelevant finding.

## Context

- `.adf-spec/spec/core.md` §§5.1, 6, 7.4, A.5, A.7, B.6.
- `.adf-spec/docs/threat-model.md` items 1-2 and `.adf-spec/spec/conformance/README.md`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#unreadable-inputs).
- Requires [TASK-004](004-catalog.md), [TASK-007](007-reach.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The fixture describes the source graph and registered rule independently of the expected strength.

## Notes

The runner supplies the pin's recheck answers. In use the sensing plane runs the check again on the finding's subject. Keep the decision function offline.
