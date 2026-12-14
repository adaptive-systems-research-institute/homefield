---
id: TASK-005
title: "Load 49 published vectors and compare release decisions"
milestone: "M1: Core documents and vector inputs"
priority: 2
estimate: 3
blockedBy: [TASK-003]
blocks: [TASK-071, TASK-013]
areas: [conformance, formats]
parent: null
---

## Summary

Build a Rust harness that loads published cases from the pin and reports field-level differences on a supplied decision.

## Scope

### In scope

- Load each file in `.adf-spec/spec/conformance/core/` directly. Pass through catalog, finding classes, defaults, recorded grant states, estate, findings and request. Read `state.now`, `pause`, `rate_limit_counts` and `rechecks` including unreadable inputs, `holds`, `fails` and `no_answer`.
- Treat `defaults: unreadable` as a failed policy read in the gate input. Keep the request available even when it would fail step 1. A vector has no signer list or ledger. Only in the vector harness, treat the list as readable and the ledger as writable. Treat all parts as readable unless marked `unreadable`.
- When `state.asking_decision` and `state.approvals` are present, enter the second pass with the supplied hash and A.8 answers. The asking document is absent. Only here assume signature validity, approval-key authority and timeliness. Preserve nonmatching answers for gate filtering. Vector policy documents count as signed only in conformance.
- Compare every expected field, treating an omitted decision field as null. Ignore `id`, `request_hash`, both digests, `decided` and `reasons`. Compare `raised_by`, `lowered_by`, `errors` and `approvals` as sets. For refusal compare only `outcome`, `autonomy` and `refusal`.

### Out of scope

- Claiming gate conformance from a stub or copying the pinned suite.

## Deliverables

- `tests/support/vectors/` and a Rust integration test with a structural comparator and separate source counts.

## Acceptance Criteria

- [ ] Discover exactly 49 unique files and IDs, including five second passes. Read the published inputs unchanged. Allow a missing inverse in a decision-only catalog. An absent asset stays absent. Use the supplied time for expiry.
- [ ] Only `defaults-unreadable-while-paused` and `invalid-request-while-defaults-unreadable` supply unreadable defaults. Pass both inputs through to TASK-013 with their original pause and request values. Reject a runner that stops at parsing, substitutes shipped defaults or synthesizes the refusal.
- [ ] An omitted null field compares equal to null. An omitted empty list fails where compared. Reordering any of the four sets passes. A missing or extra counted approval hash fails with file ID and field path. Assert lease, `valid_until` and approval expiry where specified.
- [ ] No test assumption reaches production or Homefield's local signature tests. Report published decisions, hash answers, local cases and translated cases separately.

## Test Plan

- Parse all 49 inputs. Mutate an excluded field, a set member, an approval hash and a refusal field separately in memory. Exercise omitted versus null and omitted versus empty. Check the supplied request hash on every A.8 answer against B.4, including an answer naming another decision.

## Context

- `.adf-spec/spec/core.md` Appendix C, A.4, A.8, B.3-B.4, B.6.
- `.adf-spec/spec/conformance/README.md` and its `core/` folder.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#first-cases).
- Requires [TASK-003](003-canonical-signatures.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The runner can locate the partner file without reading a hard-coded expected answer.

## Notes

The comparator consumes expected fields only after evaluation. Validate the full output schema separately. Do not synthesize an asking decision or use expected values as input.
