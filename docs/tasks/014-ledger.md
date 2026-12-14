---
id: TASK-014
title: "Append signed A.9 event records for each decision and transition"
milestone: "M3: Evidence and policy history"
priority: 2
estimate: 5
blockedBy: [TASK-013]
blocks: [TASK-015, TASK-016]
areas: [ledger, gate]
parent: null
---

## Summary

Wrap the pure gate in a durable append-before-effect service shared by CLI, MCP and eventual adapters.

## Scope

### In scope

- Emit exactly the eight common A.9 fields (`kind`, `spec`, `sequence`, `previous`, `event`, `decision`, `recorded`, `signature`) and the fields for that event. Set `previous` null only on the first record. Chain canonical hashes and sign with the dedicated ledger-only key. Restrict any OCSF export to a separate projection.
- For `decided`, store the complete A.4 in `document`, its hash in `decision`, plus `agent` and `cost`. Put the whole A.8 in `document` for `approved` and `rejected`, referencing the asking decision. `expired` references the asking decision with no extras.
- The decision in `decided.document` holds the request. Preserve `action_type`, `target`, `arguments`, `findings` and `requested_by`, with nulls where a malformed request omitted values. `request_hash` binds the first four. Store findings by ID and follow each ID to its property. The ledger needs no separate request or lookup. Record only gate times, never `requested`.
- Record `restricted`, `lifted` and `activated` with null `decision` and the complete respective `document` including nested signatures. Only `activated` adds `statement`, the high-band grant rationale or null.

### Out of scope

- Mutating a prior entry, storing raw credentials or using the operator's private key.

## Deliverables

- `src/ledger/`, an A.9 export and OCSF 7001 mapping, and crash-boundary tests.

## Acceptance Criteria

- [ ] Every decision precedes any effect. Unreadable mandatory policy produces `policy_unreadable` and leaves both digest fields null with an explanation. Shadow has no execution event. An unwritable ledger refuses state changes. Concurrent decisions receive unique IDs and ordered records even within one second.
- [ ] The five action events name the authorizing decision. `carried_out` adds exactly `state_before`, `result`, `verified`, `undo`, `lease_until`, `agent` and `cost`. In `state_before` list the prior values of exactly the attributes changed. Read approval hashes from the allow. `confirmed` and `extended` add `by` and `lease_until`.
- [ ] `ended` adds only `result` and `verified`. Record `left` and `true` for a detected difference in an attribute the action set, `failed` and `unverifiable` when the target cannot be read at expiry. `undone` adds `by`, `undo_decision`, `result` and `verified`. Verify the human versus requested undo links and the precise A.9 shapes.
- [ ] Recompute `evidence-approved` and `evidence-ended-left` from the pin. Altering the nested signature breaks the chain. Neither the owner key nor a key authorized by the signer list may serve as the ledger key.

## Test Plan

- Round-trip all twelve event variants. Delete each required field, add an unexpected field and try putting `approvals` on `carried_out`. Verify that only valid shapes pass. Check each decision hash and its document.
- Vary `requested` and `requested_by` independently. Check that `request_hash` stays the same, the decision names the caller and the requester time is absent. Reject a second copy of the request, a finding document in place of its ID and any extra field on `ended`.
- Inject write and sync failures, restart between decision and result, and distinguish unresolved actions from completed ones without blind retry. Verify a high-band activation with a statement and a normal one with null.

## Context

- `.adf-spec/spec/core.md` §§8.4, 8.7, 9, 10.6, A.4, A.8-A.9, B.4, B.6.
- `docs/implementation/implementation-brief.md` under Records.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-013](013-core-vectors.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The decision contract and the trust boundary for the nonhuman evidence identity are explicit.

## Notes

Keep the private ledger key separate from the owner's external key. The decision's `lease` is a duration. The execution record carries the resulting end time.
