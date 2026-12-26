---
id: TASK-035
title: "Verify read-only operation and close the translation corpus"
milestone: "M7: Policy translations and read-only exit"
priority: 2
estimate: 3
blockedBy: [TASK-028, TASK-030, TASK-031, TASK-032, TASK-033, TASK-034]
blocks: [TASK-036]
areas: [conformance, range, translation]
parent: null
---

## Summary

Run the five native comparisons after Map qualification. Require complete evidence of read-only operation before Harden.

## Scope

### In scope

- Verify TASK-028 Map qualification, including both real shadow runs and the shared-store audit, before starting any external project. Check the scope, license, exact revision and fresh range admission for each run. Run each project as a separate process in decision mode with effects disabled.
- Use the TASK-029 corpus and the five TASK-030 through TASK-034 translations. Give each pinned project and Homefield the same requests. Keep private paired reports with revision, corpus digest, request IDs, both outcomes, approval semantics and the reason for every difference. Record lifecycle observations separately from initial decisions.
- Join the Map and shadow evidence with the five reports. Keep translated core cases in a separate local suite. Index deferred fields by Later item.
- Verify one-owner operation independently of optional project comparisons and hosted model tests. Freeze a core-only decision reference for later regression.

### Out of scope

- Actuation or making a release decision.

## Deliverables

- `tests/read_only.rs`, the core translation inventory, five private paired outcome reports and a machine-verified read-only checklist with evidence paths, completion time and an independently supplied digest.

## Acceptance Criteria

- [ ] All five shipped policy revisions have native comparisons. Every difference is explained, private discrepancies stay private and all translated core vectors pass.
- [ ] The installer, CLI, local MCP roles and both shadow configurations show zero effects, zero write credentials and complete records. Removing external projects leaves the local path usable.
- [ ] No test requires a Later field, earned history or a second human to run core functionality.

## Test Plan

- Run the core suite without features, verify Map and both shadow receipts, and reconcile all five comparisons by request ID. Refuse to start a native process with missing qualification or expired admission.
- Remove one report, substitute a fixture for a native observation, change a revision or corpus digest, and inject a write event in separate tests. Each must fail the exit check.

## Context

- `.adf-spec/spec/core.md` §§10-13, 16.0, Appendix C.
- `docs/implementation/implementation-brief.md` acceptance 1-9, `docs/research-program.md` and `docs/roadmap.md`.
- See [coverage](coverage.md#specification-and-brief).
- Requires [TASK-028](028-map-acceptance.md), [TASK-030](030-translate-aisoc.md), [TASK-031](031-translate-kodeblue.md), [TASK-032](032-translate-aegis.md), [TASK-033](033-translate-vigil.md), [TASK-034](034-translate-wazuh.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] The five offline packages identify their revisions and shared request corpus. The harness has verified the Map evidence and each isolated comparison scope.

## Notes

Keep test infrastructure separate from runtime dependencies. An owner can install without the range. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
