---
id: TASK-030
title: "Translate and compare AiSOC policy at 2400daa"
milestone: "M7: Policy translations and read-only exit"
priority: 3
estimate: 5
blockedBy: [TASK-029]
blocks: [TASK-035]
areas: [translation, conformance]
parent: null
---

## Summary

Translate the shipped AiSOC policy at `2400daa` into core formats. Compare Homefield decisions with documented expectations on the shared offline corpus.

## Scope

### In scope

- Inventory the 76 verb contracts, tenant tiers, overrides and allow-list effects. Convert impact floors to locks, verification probes to target conditions such as `resource.isolated`, and verification gaps to null verification with an `unverifiable` reason. Map reversal classes explicitly.
- Cover criticality escalation and mailbox counts. Reserve earned grants, schedules, confidence and human-confirmed suppression for L1, L3, L5 and L9.

### Out of scope

- Running the external project, copying its implementation, using a model endpoint or depending on Later behavior. TASK-035 owns the native comparison in the qualified range.

## Deliverables

- `tools/translators/aisoc/`, original synthetic policy fixtures, core candidate vectors and an offline report keyed by project revision, corpus digest and request ID.

## Acceptance Criteria

- [ ] Severe remains human-controlled and undeclared actions cannot execute. Include a critical target and a mail action on both sides of a count boundary.
- [ ] Each shipped rule has a source reference and either a valid translation or a documented limit. No unresolved field silently widens authority.
- [ ] Compare Homefield decisions against fixture expectations using the TASK-029 harness. Explain differences, identify unsupported cases and label the expected outcomes as fixtures. Preserve the exact requests for TASK-035.

## Test Plan

- Compare preview, mandatory approval and automatic tiers, then change an override and assert the contract floor survives.
- Run the AiSOC cases with all Later features absent. Check output schemas, deterministic retranslation and zero effects on the estate.

## Context

- `.adf-spec/spec/core.md` §§7-8, 15-16, Appendix C.
- `.adf-spec/docs/existing-systems.md` crosswalks and `.adf-spec/docs/references.md` E1 at `2400daa`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-029](029-translation-harness.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-029 harness and synthetic corpus are available offline. No model, VM or campaign receipt is needed for these tests.
- [ ] The AiSOC revision, contract inventory and AGPL separation are recorded.

## Notes

Treat AGPL material as an external observation. Keep all implementation and fixtures original. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
