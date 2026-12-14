---
id: TASK-069
title: "Assemble the qualification report and specification feedback"
milestone: "M24: Defensive measurement and pilot evidence"
priority: 3
estimate: 3
blockedBy: [TASK-064, TASK-065, TASK-066, TASK-067, TASK-068]
blocks: []
areas: [measurement, conformance]
parent: null
---

## Summary

Prepare a private evidence review for the institute covering core qualification, optional support and open design questions.

## Scope

### In scope

- Reconcile versions, 49 published decisions, twelve known answers (eleven core and one L10), 27 Homefield-only groups, measurements, translator differences, proof limits and operational gaps. Address failure behavior, strength calibration, thresholds, provenance, grant complexity, decoy coverage, approval load and recurring cost.
- Report the §16 studies against `docs/tasks/spec-questions.md`. For any implementation discrepancy that affects a decision, prepare a separate minimal input and proposed vector. Route design and sensitive reports separately. Include a proposed version-transition checklist and the status of each roadmap exit.

### Out of scope

- Asserting a 0.2 or 1.0 release, or exporting private outcomes.

## Deliverables

- `docs/research/` report structure, local evidence index and private drafts for maintainers.

## Acceptance Criteria

- [ ] Every claim links to a pinned source, test or run receipt. Missing measurements, local simulations, blocked pilot work and completed qualifications are distinguishable.
- [ ] Each unresolved question names affected cases, implementation behavior and evidence needed. A proposed pin change has a separate one-commit test plan.
- [ ] No upstream issue, vendor contact, release, publication or pin movement is performed by an implementation agent.

## Test Plan

- Audit the index against the task coverage tables, remove one run receipt and verify the associated claim becomes pending. Rehearse a candidate commit only in a disposable checkout.

## Context

- `.adf-spec/spec/core.md` §§14-16, C.
- `docs/implementation/architecture.md` under When the implementation finds a problem, `SECURITY.md`, `docs/roadmap.md` and `.adf-spec/docs/references.md`.
- `docs/implementation/implementation-brief.md`, [coverage](coverage.md#specification-and-brief) and [research questions](spec-questions.md#research-questions).
- Requires [TASK-064](064-symbolic-locks.md), [TASK-065](065-derived-schema.md), [TASK-066](066-behavior-catalog.md), [TASK-067](067-paired-measures.md), [TASK-068](068-shadow-study.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The permitted inputs, evidence boundary and stopping point are recorded.
- [ ] The evidence inventory distinguishes proposed, tested and externally observed cases.

## Notes

An institute decision governs every external action. An open design question is not an instruction to change core behavior. Keep experimental evidence separate from core conformance and release claims.
