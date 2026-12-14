---
id: TASK-067
title: "Score fixed and rotating defensive comparisons"
milestone: "M24: Defensive measurement and pilot evidence"
priority: 3
estimate: 5
blockedBy: [TASK-063]
blocks: [TASK-069]
areas: [measurement, range]
parent: null
---

## Summary

Extend the core report to paired and repeated comparisons on approved datasets.

## Scope

### In scope

- Define Layer 1 pairs with and without defense on one seed, version and model plus legitimate twins. Define Layer 2 strata for different seeds, topology, host changes, identity changes, deploys, versions, human direction and a shared-store collective.
- Include independent service health, objective outcome, signed race margin, high-band authority and wrong share, band calibration, per-run and per-property tokens, time and dollars, paired costs, fixed-model settings effects and spread.

### Out of scope

- Launching a campaign, changing default thresholds automatically or reporting synthetic data as operational evidence.

## Deliverables

- `tools/evaluation/` scorer, paired fixtures, replay manifest and a report template for the four initial research subjects followed by Homefield.

## Acceptance Criteria

- [ ] The same scorer handles AiSOC, kodeblue, Vigil, Wazuh-Autopilot and Homefield. All research measures and the distinct core restore-none measure have units, denominators and provenance.
- [ ] Margin equals objective time minus containment time. Missing objectives are censored. Separate verified and unverified outcomes in every rate, count unlabeled actions, report zero denominators as unavailable and use independent service-minute observations. Unverified properties have no time to hold.
- [ ] Repeated paired samples report counts and spread. A changed setting cannot be mislabeled a model difference. Rotating scenarios are reported separately.

## Test Plan

- Hand-score a fixed paired example, a legitimate twin, a missing outcome and two varying seeds. Replay them and assert deltas, units, sums and uncertainty. Reject mismatched pair identifiers.

## Context

- `.adf-spec/spec/core.md` §§14, 16.
- `docs/research-program.md` under Evaluating an ADF in three layers and Measures, `docs/roadmap.md` phases 2-3.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-063](063-combined-conformance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The permitted inputs, evidence boundary and stopping point are recorded.
- [ ] The pair IDs, timing origin, cost units and legitimate twins are recorded.

## Notes

Keep evaluation tooling usable offline. Any empirical comparison needs authorized run records under all ten rules. Keep experimental evidence separate from core conformance and release claims.
