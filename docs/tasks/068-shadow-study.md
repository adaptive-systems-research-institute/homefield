---
id: TASK-068
title: "Prepare the month-long owner review and external pilot protocol"
milestone: "M24: Defensive measurement and pilot evidence"
priority: 3
estimate: 3
blockedBy: [TASK-063]
blocks: [TASK-069]
areas: [measurement, agents]
parent: null
---

## Summary

Prepare Layer 3 and a separate pilot handoff with read-only safeguards, review criteria and stop conditions.

## Scope

### In scope

- Define institute-first shadow review for one month, sampling, privacy, retention, missed events and comparison to actual owner choices. Define a separately authorized external estate pilot and handback.
- Use an explicit scope, responsible owner, approvals, cost and time limits, stop and access revocation. Keep the range isolated from both estates. Provide a rehearsal on synthetic records.

### Out of scope

- Starting monitoring, contacting a partner or deploying under this planning wave's authority.

## Deliverables

- `docs/research/shadow-protocol.md`, operator checklist and Rust replay report with proposal and missed-event denominators.

## Acceptance Criteria

- [ ] A rehearsal matches observed actions and proposals by event and target, preserving false, missed and unreviewed cases. Report missing labels separately and empty denominators as unavailable. A proposal does not count as an executed action. A stop leaves zero write paths or outstanding capabilities.
- [ ] A test run, partial month and completed reviewed month have distinct status. External pilot completion requires separate owner evidence.
- [ ] No task authorizes a live installation, transfer of sensitive logs, paid run or external invitation.

## Test Plan

- Replay a synthetic month with missing days, early stop, disagreement and an unmatched event. Check the incomplete report and compare with a complete synthetic control.

## Context

- `.adf-spec/spec/core.md` §§9-10, 12-14, 16.
- `docs/research-program.md` Layer 3 and `docs/roadmap.md` phases 2-3.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-063](063-combined-conformance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The permitted inputs, evidence boundary and stopping point are recorded.
- [ ] The protocol distinguishes rehearsal from a separately authorized observation.

## Notes

The protocol, checklist and replay from this task were removed when the roadmap dropped the month of shadow mode.

The engineering pilot uses OpenSymphony. The research pilot concerns a consenting estate owner and requires its own decision. Keep experimental evidence separate from core conformance and release claims.
