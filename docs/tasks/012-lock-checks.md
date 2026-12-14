---
id: TASK-012
title: "Check candidate policies against every signed ceiling"
milestone: "M2: Deterministic gate and conformance"
priority: 2
estimate: 5
blockedBy: [TASK-011]
blocks: [TASK-013]
areas: [gate, authority, conformance]
parent: null
---

## Summary

Make a verifiable policy candidate the only input eligible for activation.

## Scope

### In scope

- Independently inventory all locks including type locks, protections and rate limits in both signed documents and active restrictions. Compare them to compiled rules and strictly validate the schema.
- Build matching requests for every lock and protection, exercise the strongest conflicting grants and test count boundaries. Report unmatched coverage explicitly.

### Out of scope

- Symbolic proof or committing state to disk.

## Deliverables

- `src/authority/candidate.rs`, per-rule witnesses and a rejection report bound to candidate and current policy digests.

## Acceptance Criteria

- [ ] All three Appendix C checks run before any signed document takes effect, including a lift against the resulting restrictions. A missing ceiling, invalid schema or over-limit witness rejects the candidate.
- [ ] No matching witness is a failed check, never a vacuous pass. Keep the current policy, reject the change and leave a failing grant proposed.
- [ ] A candidate for a different active revision cannot reuse a prior check result.
- [ ] Include fallback compatibility checks from TASK-004 when preparing the resulting catalog. A change at either endpoint cannot invalidate a referring type. Exercise a valid subset and reject an argument type change even with valid signatures.

## Test Plan

- Remove a restriction-derived ceiling, weaken a signed rule, make a protected scope unwitnessable, inject a type error and race two candidate revisions. Assert no installable result for each failure and a receipt on success.

## Context

- `.adf-spec/spec/core.md` §8.1, B.4, C lock checks.
- `docs/implementation/architecture.md` under The gate’s policy engine.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#homefield-tests).
- Requires [TASK-011](011-decide.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] There is a signed policy fixture with one example of each ceiling and a request inside its scope.

## Notes

Keep generated witnesses reproducible from their recorded seed. Include the exact source rule in a failure report. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
