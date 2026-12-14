---
id: TASK-015
title: "Verify the chain, its last record and optional copies"
milestone: "M3: Evidence and policy history"
priority: 2
estimate: 5
blockedBy: [TASK-014]
blocks: [TASK-017]
areas: [ledger]
parent: null
---

## Summary

Verify record signatures, chain integrity and any independently retained latest hash.

## Scope

### In scope

- Check event payloads, key separation, sequence, hashes and links offline. Exclude evidence storage from every catalog action. Distinguish internal damage from suffix truncation.
- Implement the optional signed `record_copy` destination beyond catalog reach. Send every event as written with observable delivery and retry. Compare the local head against the latest hash retained elsewhere.

### Out of scope

- Requiring a second machine, or claiming tamper detection if both checkpoint and ledger are replaced together.

## Deliverables

- `src/ledger/verify.rs`, optional copy sink, comparison tests and instructions for independent verification.

## Acceptance Criteria

- [ ] Editing, reordering or removing an interior record fails verification. Dropping the last or only record is detected against an independently saved latest hash.
- [ ] With one owner and no copy, verify the surviving chain and state that suffix completeness cannot be established.
- [ ] A configured destination receives all event types in order. An outage exposes pending copies and prevents a false completeness claim.
- [ ] Check that an approval-based allow names the hashes of the counted approval documents. Verify nested signatures remain in the outer hash, every `decided` record matches its A.4 hash, and the initial `previous` is null.
- [ ] Verify a complete request from the embedded decision alone. Recompute `request_hash` over the action type, target, arguments and finding IDs. Check `requested_by` under the decision hash. Require no requester time or external request link.

## Test Plan

- Corrupt each record in turn. Compare truncation with and without an independent head, retry a failed delivery and restart while copying. Compare recovered records to the known original.
- Mutate a nested signature, swap links between decisions issued in one second and insert an illegal event field. Each mutation must be detected.
- Use `evidence-ended-left` to check the exact `ended` payload. Reject `left` with `verified: false` or `unverifiable` even when the record is correctly signed. A verified difference does not establish that the original effect disappeared.

## Context

- `.adf-spec/spec/core.md` §§8.4, 9-10, A.3-A.4, A.8-A.9, B.4.
- `docs/implementation/architecture.md` under Knowledge and `SECURITY.md`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-014](014-ledger.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] An independently saved head is available for the truncation control only.

## Notes

A separate copy is optional. The local chain alone cannot distinguish a shorter valid history.
