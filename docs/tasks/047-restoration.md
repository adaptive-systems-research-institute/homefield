---
id: TASK-047
title: "Rebuild a disposable host and verify restoration"
milestone: "M10: Respond and core qualification"
priority: 3
estimate: 5
blockedBy: [TASK-044]
blocks: [TASK-049]
areas: [actuation, range, properties]
parent: null
---

## Summary

Exercise Restore from a known-good image through the authorized execution service.

## Scope

### In scope

- Confirm preparation from the estate, record loss of volatile state, grade restore and preserve the undo window. Verify service health and original properties after restoration.
- Exercise corroborated evidence with and without an explicit high grant, default single evidence and a superseding ceiling.

### Out of scope

- Rebuilding an external production host or assuming every rebuild is reversible.

## Deliverables

- Restore adapter, recovery rehearsal and a Respond profile report that includes prior profiles plus Evict and Restore.

## Acceptance Criteria

- [ ] A destructive high rebuild with single evidence gives A0 by default. Strong evidence alone gives A1. A matching A3 high grant can allow, while a missing high field or applicable A1 lock cannot.
- [ ] One owner can execute the A1 route once. Expired decisions and changed images yield zero writes. Verify image identity, intended state and service recovery independently.
- [ ] A failed health check prevents wider rollout. Report any residual loss even if the service recovers.

## Test Plan

- Use disposable copies with and without verified preparation. Simulate an unavailable image, a bad health result and a staged repair change. Verify follow-up by the original property check.

## Context

- `.adf-spec/spec/core.md` §§7.2-7.4, 8, 10.8, 11-13.
- `.adf-spec/spec/conformance/README.md` rebuild cases and `docs/implementation/implementation-brief.md` acceptance 11.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-044](044-hold-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-035 read-only evidence and a disposable one-owner test setup are available.
- [ ] The host snapshot and restoration image have independently verifiable identities.

## Notes

Hold high-band inputs fixed for the grant comparison. Verified preparation can otherwise change the computed band. Use a single owner key and no Later features for the acceptance path. Exercise effects only in the qualified disposable range.
