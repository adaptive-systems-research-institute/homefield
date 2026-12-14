---
id: TASK-035
title: "Verify read-only operation and close the translation corpus"
milestone: "M7: Policy translations and read-only exit"
priority: 2
estimate: 3
blockedBy: [TASK-030, TASK-031, TASK-032, TASK-033, TASK-034]
blocks: [TASK-036]
areas: [conformance, range, translation]
parent: null
---

## Summary

Set the dependency that separates observing and preparing the system from any estate-changing capability.

## Scope

### In scope

- Join the Map and shadow evidence with the five private comparisons. Keep translated core cases in a separate local suite. Index deferred fields by Later item. Require the TASK-028 Map qualification before any native project comparison.
- Verify one-owner operation independently of optional project comparisons and hosted model tests. Freeze a core-only decision reference for later regression.

### Out of scope

- Actuation or making a release decision.

## Deliverables

- `tests/read_only.rs`, core translation inventory and a signed-off read-only checklist with evidence paths.

## Acceptance Criteria

- [ ] All five shipped policy revisions have native comparisons. Every difference is explained, private discrepancies stay private and all translated core vectors pass.
- [ ] The installer, CLI, local MCP roles and both shadow configurations show zero effects, zero write credentials and complete records. Removing external projects leaves the local path usable.
- [ ] No test requires a Later field, earned history or a second human to run core functionality.

## Test Plan

- Run the core suite without features, replay Map qualification and reconcile five comparisons by request ID. Verify that one missing report or a write event fails the exit check.

## Context

- `.adf-spec/spec/core.md` §§10-13, 16.0, Appendix C.
- `docs/implementation/implementation-brief.md` acceptance 1-9, `docs/research-program.md` and `docs/roadmap.md`.
- See [coverage](coverage.md#specification-and-brief).
- Requires [TASK-030](030-translate-aisoc.md), [TASK-031](031-translate-kodeblue.md), [TASK-032](032-translate-aegis.md), [TASK-033](033-translate-vigil.md), [TASK-034](034-translate-wazuh.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] Every project report carries a revision and the shared request corpus identifier.

## Notes

Keep test infrastructure separate from runtime dependencies. An owner can install without the range. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
