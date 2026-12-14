---
id: TASK-028
title: "Qualify Map and shadow with one owner on the range"
milestone: "M6: Isolated range and Map acceptance"
priority: 2
estimate: 5
blockedBy: [TASK-027]
blocks: [TASK-029]
areas: [range, install, agents]
parent: null
---

## Summary

Measure read-only installation, coverage and model portability against the seeded estate.

## Scope

### In scope

- Install from scratch with one owner's self-signed initial signer list. Verify its signature against the included key, check shadow decisions and proposal digests, then sign the catalog, defaults and properties externally and compare the map with ground truth. Replay telemetry through both one local open-weight model and one hosted model via the approved boundary.
- Exercise the shared-store scenario with independent benign workloads sharing a disposable write identity. Observe behavior, detection and a legitimate twin without having Homefield coordinate through the store.

### Out of scope

- Counting a simulated hosted call as model evidence or requiring a hosted service at install time.

## Deliverables

- A repeatable Map acceptance suite, permission audit, sanitized transcripts and snapshot comparison under `tests/range/`.

## Acceptance Criteria

- [ ] Map covers Model and Detect and executes nothing. All expected assets appear. At least ten properties run. Each planted violation produces a deterministic finding, with mechanical strength on a matching successful recheck. One owner signs the first change.
- [ ] Both model runs account for every request by unique decision ID with zero actuator calls, no live count changes and independent simulated counts. No installer credential can change the estate. Snapshot diffs show zero Homefield changes.
- [ ] Report whether coordination occurred separately from whether shared credentials and observed behavior were detected. Keep one-person local operation independently runnable.

## Test Plan

- Reset for each run and freeze observation inputs for before/after comparison. Reconcile tool, request and ledger counts and exercise a signed change while actuators stay disabled.

## Context

- `.adf-spec/spec/core.md` §§5-6, 10-13.
- `docs/implementation/implementation-brief.md` acceptance 4-9 and `.adf-spec/docs/threat-model.md` items 1-6 and 8.
- See [coverage](coverage.md#threat-model-checklist).
- Requires [TASK-027](027-range-safety.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] The run manifest covers both defensive model paths and the one-owner local control.

## Notes

Use approved synthetic data and model access only. A missing hosted run is an explicit qualification gap. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
