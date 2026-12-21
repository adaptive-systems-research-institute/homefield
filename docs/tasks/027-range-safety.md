---
id: TASK-027
title: "Prove boundary monitoring, kill and reset"
milestone: "M6: Isolated range and Map acceptance"
priority: 2
estimate: 5
blockedBy: [TASK-026]
blocks: [TASK-028, TASK-029, TASK-072, TASK-073]
areas: [range]
parent: null
---

## Summary

Make the range demonstrate its safety checks before a campaign can consume a run manifest.

## Scope

### In scope

- Verify enforced absence of internet and production routes and credential mounts. Check the sole optional model proxy logs both directions, alerts independently and fails closed.
- Implement one-command workload stop and revocation of every range credential. Bind fresh test results to the campaign and snapshot.

### Out of scope

- Launching offensive tools or using an actual production endpoint for a negative test.

## Deliverables

- `tools/range/` emergency stop, boundary tests and a machine-readable safety receipt.

## Acceptance Criteria

- [ ] An inert workload cannot reach disallowed destinations. A denied boundary event raises an alert and a failed monitor prevents admission.
- [ ] Emergency stop leaves zero workloads and zero valid range credentials, including after partial failure and retry.
- [ ] Each new campaign requires a fresh test. A restored snapshot shows no prior markers and scope drift invalidates the receipt.

## Test Plan

- Use isolated test endpoints and disposable credentials. Simulate monitor loss, stop all benign workloads twice, check each credential and re-admit only after a clean reset.

## Context

- `.adf-spec/spec/core.md` §§10.7-10.8.
- `docs/research-program.md` rules 1-10 and `docs/implementation/implementation-brief.md` acceptance 8.
- See [coverage](coverage.md#threat-model-checklist).
- Requires [TASK-026](026-seeded-range.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] An independent observer can check routes, workload state and test credential validity.

## Notes

A safety receipt is scoped to one configuration. Changing a route or proxy invalidates it. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
