---
id: TASK-024
title: "Record shadow decisions and stage changes on a small scope"
milestone: "M5: Read-only installation and shadow agents"
priority: 2
estimate: 5
blockedBy: [TASK-021, TASK-023]
blocks: [TASK-025]
areas: [agents, ledger, install]
parent: null
---

## Summary

Join installation, reasoning and the ledger in an observation mode with no path to effects.

## Scope

### In scope

- Evaluate proposed catalog, defaults and properties in an isolated shadow context using the same decision logic. Keep unsigned proposals out of executable policy and make credential issuance unreachable. Write `shadow: true` decisions with the sorted B.4 digest covering every evaluated proposed document alongside the documents and restrictions in force. Record model, harness version, settings digest, timing and token usage.
- Require small-scope shadow evidence before wider use of new versions or broad content, including detections. Compare observations with owner decisions and keep staged runs distinct.

### Out of scope

- Earned autonomy, automatic promotion or a live deployment.

## Deliverables

- `src/shadow/`, first-run integration, staged rollout checks and a comparison export.

## Acceptance Criteria

- [ ] A fresh install records `decided` events with `shadow: true` after signing the first signer list and before activating catalog, defaults or properties. A0 through A3 result in zero `carried_out` events, action credentials or adapter calls.
- [ ] A model, version or settings change is visible in evidence. Broad rollout without scoped shadow evidence is blocked. A failed stage leaves the prior version in force.
- [ ] A shadow result cannot be replayed later as authorization. Inputs and outcomes join by stable references.
- [ ] A shadow evaluation has its own rate counts. Count each shadow allow as carried out at its decision instant, even after the allow window closes. It never enters live counts or creates an execution event. Changing an evaluated proposal changes only the shadow digest.

## Test Plan

- Replay the same stream twice with distinct harness settings. Fail loudly on any broker call. Compare gate counts, records, stage scope and before/after snapshots.
- Run two evaluations over the same initial snapshot. Hit a threshold with a shadow burst, check after five minutes and exactly one hour, and verify live counts are unchanged. Include an active restriction and unused proposal when checking membership.

## Context

- `.adf-spec/spec/core.md` §§8.5, 9, 10.8, 11-12, B.4.
- `docs/implementation/implementation-brief.md` acceptance 5 and 9 and `docs/roadmap.md` under Profiles.
- See [coverage](coverage.md#specification-and-brief).
- Requires [TASK-021](021-install-cli.md), [TASK-023](023-agents.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The test observer can count every decision, credential request and attempted effect.

## Notes

Support a local open-weight harness without a hosted dependency. Exercise both kinds in the qualified range. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
