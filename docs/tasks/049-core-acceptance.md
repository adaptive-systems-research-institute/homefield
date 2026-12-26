---
id: TASK-049
title: "Qualify the entire core with every Later item absent"
milestone: "M10: Respond and core qualification"
priority: 2
estimate: 5
blockedBy: [TASK-046, TASK-047, TASK-048]
blocks: [TASK-050, TASK-051, TASK-052, TASK-053, TASK-054, TASK-055, TASK-056, TASK-057, TASK-058, TASK-059, TASK-060, TASK-061, TASK-062, TASK-064, TASK-065]
areas: [conformance, range]
parent: null
---

## Summary

Establish the mandatory reference build for all twelve additions and rehearse one-owner operation from installation through restoration.

## Scope

### In scope

- Build with all twelve Later items absent. Run the 49 published vectors and eleven core B.4 known answers directly from the pin. Run all 27 Homefield cases from the README's final table separately, then additional B.6, translation, lock, property and profile suites. Freeze a deterministic core reference with controlled clocks and a reproducible stream of distinct test IDs. Test production uniqueness separately.
- Check all brief acceptance items 1-11, threat requirements 1-8 and the four cumulative profiles. Record supported functions. Include a reproducible example for any discrepancy with the pin.

### Out of scope

- Requiring Later acceptance, publication or real-world research before declaring the core test result.

## Deliverables

- `tests/core_acceptance.rs`, CI core-only job, reproducible decision reference, operator guide and private qualification report.

## Acceptance Criteria

- [ ] A fresh build reports 49/49 published decisions including the two unreadable-defaults cases and five approval passes, 11/11 core byte and hash matches and 27/27 local case groups with no skips. Reconcile each case with its owner and record all separate controls. Unsupported fields have their B.6 outcomes. No proof tool, model provider or Later package is needed to decide.
- [ ] One person with one external key completes install, first change, activation, self-approval, stop/lift, Map, Harden, Hold, Respond, undo and audit. No second person, system, evidence destination or rota is required.
- [ ] Range evidence covers all five core action cases, rollback and return checks. Map executes nothing for Model and Detect. Harden includes TASK-070's A1 change signed by the disposable owner fixture. Hold adds Isolate including A2 and A3. Respond adds Evict and Restore at gate levels. Report Deceive separately only with L11.
- [ ] An L10-free build qualifies without the tool definition case. TASK-059 and TASK-063 check the additional `tool-definition` answer wherever L10 is enabled. No optional implementation is linked into the core-only test path.

## Test Plan

- Run `cargo test --workspace --locked --no-default-features` from a clean checkout. Repeat on a single local estate with optional infrastructure disabled. Reconcile the report with `docs/tasks/coverage.md`, check the five projects and 19 B.6 rows separately and inject a missing case to verify failure.

## Context

- `.adf-spec/spec/core.md` §§1-16, Appendices A-C.
- `docs/implementation/implementation-brief.md` acceptance 1-11, `.adf-spec/docs/threat-model.md` and `docs/tasks/coverage.md`.
- See [coverage](coverage.md#specification-and-brief).
- Requires [TASK-046](046-eviction.md), [TASK-047](047-restoration.md), [TASK-048](048-core-measures.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The acceptance inventory lists all four profiles and each brief and threat-model case.

## Notes

Record pin, binary revision, settings and source counts. Do not count a blocked or simulated qualification as a pass. Use a single owner key and no Later features for the acceptance path. Exercise effects only in the qualified disposable range.
