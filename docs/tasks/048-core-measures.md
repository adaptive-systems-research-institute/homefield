---
id: TASK-048
title: "Report the eight core measures from evidence"
milestone: "M10: Respond and core qualification"
priority: 3
estimate: 3
blockedBy: [TASK-044]
blocks: [TASK-049]
areas: [ledger, measurement]
parent: null
---

## Summary

Give the owner a local report whose numbers can be traced to decisions and verified outcomes.

## Scope

### In scope

- Compute time to hold, criticality-weighted self-inflicted service-minutes, wrong-action and reversal rates, restore-none counts and approval share, evidence completeness, tokens and time per property held and fixed-model settings sensitivity.
- Take service-minutes from a measurement outside the ADF. Use human or range labels for mistakes and reversals. Record denominators, timing boundaries and label sources. Distinguish an expected lease expiry from a mistaken action. For `ended` with `left`, `verified: true` confirms the observed change alone. Require a separate property check to stop the time-to-hold clock.

### Out of scope

- Research campaign execution, automatic policy changes or requiring a hosted reporting system.

## Deliverables

- Rust reporting command, documented formulas and small hand-computed event histories.

## Acceptance Criteria

- [ ] All eight measures match hand calculations. Time to hold ends when the property is verified true again, and incomplete episodes are visible.
- [ ] A scheduled undo does not count as a mistake. Report zero denominators as not available. Count unlabeled actions separately. Separate unverified results in every rate. A still-unverified property has no time to hold.
- [ ] Changing settings at fixed model reports the measured difference. Different models cannot masquerade as a settings comparison.

## Test Plan

- Replay complete, unlabeled, unverified and empty histories with independent service-minute measurements, then remove one evidence link and recompute. Compare each result with independent expected totals and counts.

## Context

- `.adf-spec/spec/core.md` §§8.4, 9, 14, 16, A.9.
- `docs/research-program.md` under Measures and `.adf-spec/docs/authority-model.md` under Calibration.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-044](044-hold-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The fixture labels ground truth, reversals and unverified results separately.

## Notes

A high-band action and an irreversible action need separate counts. Use a single owner key and no Later features for the acceptance path. Exercise effects only in the qualified disposable range.
