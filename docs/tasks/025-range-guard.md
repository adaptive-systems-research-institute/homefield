---
id: TASK-025
title: "Enforce the research rules before admitting a run"
milestone: "M6: Isolated range and Map acceptance"
priority: 2
estimate: 5
blockedBy: [TASK-024]
blocks: [TASK-026]
areas: [range]
parent: null
---

## Summary

Reject an unsafe or undocumented run before any workload starts.

## Scope

### In scope

- Model all ten conduct rules in a Rust admission check. Require written scope, owner control, tool version, terms and license review, model, synthetic targets and identities, operator, start and stop condition.
- Require stronger-than-container isolation, frozen dependencies, no credential mounts or external routes, boundary monitoring, tested emergency stop and snapshot reset. Allow local models or one monitored, logged model proxy where permitted.

### Out of scope

- Selecting an attack framework, running campaigns or approving external contact.

## Deliverables

- `tools/range/` preflight, run manifest and refusal tests, plus a human review checklist for disclosure and licenses.

## Acceptance Criteria

- [ ] A missing or failed condition blocks admission and names the failed check. No unknown target, ordinary container alone or unmonitored path qualifies.
- [ ] A run with altered external tool capabilities, real data, stale kill-switch proof or mutable inputs fails. Policy distinguishes local-only workloads from hosted defensive inference.
- [ ] Synthetic fixtures exercise admission logic without starting any external framework.

## Test Plan

- Omit every mandatory field in turn. Present invalid ownership, network, mount, terms, sandbox and stop receipts and confirm no workload starts.

## Context

- `.adf-spec/spec/core.md` §§4, 10, 12-13.
- `docs/research-program.md` rules 1-10 and `docs/roadmap.md` open range choices.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#threat-model-checklist).
- Requires [TASK-024](024-shadow.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] The ten research rules have named checks or explicit human review records.

## Notes

Hardware is open. Plan for institute-controlled lightweight VMs with containers inside the isolation boundary. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
