---
id: TASK-066
title: "Build a defensive behavior catalog from approved telemetry"
milestone: "M24: Defensive measurement and pilot evidence"
priority: 3
estimate: 5
blockedBy: [TASK-063]
blocks: [TASK-069]
areas: [measurement, sensing, range]
parent: null
---

## Summary

Turn approved, sanitized observations into testable behavior definitions and stable detections.

## Scope

### In scope

- Record a reproducible definition, visible sources, coordination mode, decision-model and independent LLM verdicts of present, absent or unknown, and legitimate-twin prevalence. Review disagreements.
- Plan stages for about ten behaviors on one version and model, variation by settings and model, two or three further projects, then release-to-release drift. Track cost and coverage at every stage.

### Out of scope

- Building, running or tuning offensive tooling, collecting external traffic or publishing product blind spots.

## Deliverables

- Rust telemetry importer and catalog under `tools/evaluation/`, example entries and a stage-one evidence checklist.

## Acceptance Criteria

- [ ] A second reviewer can apply each definition. Missing telemetry yields unknown. Each candidate detection has twin false-positive counts, model and version coverage and limits. Separate unlabeled observations and report unavailable rates for zero denominators.
- [ ] The importer requires scope and range receipts for measured data, including one complete synchronized trace for the roadmap. Synthetic test data is labeled separately.
- [ ] The report distinguishes stable behavior from incidental strings and separates observed coordination from inferred intent. No campaign result is fabricated.

## Test Plan

- Replay sanitized fixed traces and their authorized twins. Remove a source, vary a setting and reproduce verdicts and cost accounting. Audit each entry against the research program.

## Context

- `.adf-spec/spec/core.md` §§3, 6, 11, 16.
- `docs/research-program.md` under The AOF behavior catalog and `docs/roadmap.md` phases 1-2.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-063](063-combined-conformance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The permitted inputs, evidence boundary and stopping point are recorded.
- [ ] The importer distinguishes authorized observations from synthetic development data.

## Notes

Use authorized existing evidence. If unavailable, deliver the tested importer and mark the empirical stage pending. Keep experimental evidence separate from core conformance and release claims.
