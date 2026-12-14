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

Reproduce the shipped AiSOC policy at `2400daa` in core formats and explain the differences on the shared corpus.

## Scope

### In scope

- Inventory the 76 verb contracts, tenant tiers, overrides and allow-list effects. Convert impact floors to locks, verification probes to target conditions such as `resource.isolated`, and verification gaps to null verification with an `unverifiable` reason. Map reversal classes explicitly.
- Cover criticality escalation and mailbox counts. Reserve earned grants, schedules, confidence and human-confirmed suppression for L1, L3, L5 and L9.

### Out of scope

- Copying project code, modifying the external system or depending on Later behavior.

## Deliverables

- `tools/translators/aisoc/`, original policy fixtures, core candidate vectors and a private paired outcome report.

## Acceptance Criteria

- [ ] Severe remains human-controlled and undeclared actions cannot execute. Include a critical target and a mail action on both sides of a count boundary.
- [ ] Each shipped rule has a source reference and either a valid translation or a documented limit. No unresolved field silently widens authority.
- [ ] The range process and Homefield both answer the same requests. Preserve both decisions and a reason for every difference.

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
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] The AiSOC revision, contract inventory and AGPL separation are recorded.

## Notes

Treat AGPL material as an external observation. Keep all implementation and fixtures original. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
