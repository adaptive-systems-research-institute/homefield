---
id: TASK-045
title: "Isolate and release workstations and critical hosts"
milestone: "M9: Hold and isolation"
priority: 3
estimate: 5
blockedBy: [TASK-070]
blocks: [TASK-044]
areas: [actuation, authority, range]
parent: null
---

## Summary

Exercise the Isolate function at the gate's computed levels against a host adapter that preserves a management path.

## Scope

### In scope

- Implement signed catalog entries for isolation and release, capability preconditions, reach computation and independent effect checks. Keep automatic default decisions distinct from a site's narrower deployment policy.
- Test strong and single findings, protected targets, a high-band grant and a lock over the same target. Grade reconnection independently.

### Out of scope

- Changing the shipped moderate defaults to implement a profile label.

## Deliverables

- Host adapters, range fixtures and a decision-to-effect report under `tests/range/hold/`.

## Acceptance Criteria

- [ ] Using the published unlocked workstation type, mechanical receives low A3, corroborated moderate A2 and single moderate A1. The one-hour lease applies to all executions. The A.1 example with its own lock caps A3 at A2. A critical host with corroboration waits at A1.
- [ ] A high-band automatic call requires an explicit covering `highest_band: high` grant under shipped defaults. Omitting it cannot raise high. A lock or protection still wins.
- [ ] The isolation check confirms the intended scope, management remains available and expiry checks only the attributes isolation changed. Verify a release with the release type's condition.

## Test Plan

- Vary criticality, finding source, dependent edges and grant band independently. Compare policy-only results with authorized range effects and exercise a separately requested inverse under a lock, then test automatic expiry under pause.

## Context

- `.adf-spec/spec/core.md` §§7-8, 11, 13.
- `.adf-spec/docs/authority-model.md` and `.adf-spec/spec/conformance/README.md` workstation and critical-host cases.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#homefield-tests).
- Requires [TASK-070](070-harden-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The fixture includes a management path and an independent test of isolation.

## Notes

Use a separate signed catalog fixture without an A2 type ceiling when demonstrating an A3 grant. Use a single owner key and no Later features for the acceptance path. Exercise effects only in the qualified disposable range.
