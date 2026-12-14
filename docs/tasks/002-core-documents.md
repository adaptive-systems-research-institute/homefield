---
id: TASK-002
title: "Validate the fourteen Appendix A document kinds"
milestone: "M1: Core documents and vector inputs"
priority: 2
estimate: 5
blockedBy: [TASK-001]
blocks: [TASK-003, TASK-004, TASK-006, TASK-007]
areas: [formats]
parent: null
---

## Summary

Give tools and the binary one lossless YAML intake path with errors that identify the kind and field.

## Scope

### In scope

- Validate `action_type`, `grant`, `defaults`, `decision`, `asset`, `property`, `finding_class`, `finding`, `action_request`, `approval`, `evidence`, `signers`, `restriction` and `lift` across A.1-A.11. Require `kind` and `spec: adf/0.1`. Validate version links, signature entry shapes, all A.4 fields including unique `id` and required `approvals`, and exact event-specific A.9 payloads. Reject facts named after A.5 fields or repeated on an asset.
- Use YAML 1.2 core schema. Allow maps, lists, strings, integers, booleans and null. Reject floats, tags, anchors, repeated keys and unsupported fields. Preserve typed identifiers, UTC strings to the second and whole durations in s, m, h or d.

### Out of scope

- Signature trust and deciding requests.

## Deliverables

- `src/formats/`, machine-readable schemas under `schemas/core/` and an example extraction test.

## Acceptance Criteria

- [ ] All 17 Appendix A blocks validate as illustrations. Abbreviated keys, signatures and hashes stand for full values only in examples. Both A.3 documents are complete replacements. Missing required fields fail without merging.
- [ ] Read all twelve known answers from `.adf-spec/spec/conformance/hashes.yaml`. The fixture reader resolves the shared approval alias inside `evidence-approved`. Keep the production document ban on anchors and aliases. For `evidence-ended-left`, require the eight common fields plus only `result: left` and `verified: true`. Preserve nulls, Unicode, escapes and list order for TASK-003.
- [ ] Date-only expiry fails. Exercise IPv4, RFC 5952 IPv6 after `ip_address:`, prefix mismatches and malformed `sha256:` values. Report kind and field. Apply B.6 by containing kind when an unsupported addition appears.
- [ ] Reject an extra or missing event field in each of the twelve A.9 variants. `document` carries the complete nested document, including its signatures. Validate the `activated` event and reject `approvals` on `carried_out`.
- [ ] Require a valid B.5 time in A.8 `requested`. A.4 permits null for each request value missing from malformed input. Reject a separate request document or `requested` in the decision or record. Return parse errors to the gate for B.3 ordering.

## Test Plan

- Extract every A.1-A.11 block from the fetched core and round-trip it. Check eleven B.4 inputs and the L10 tool input as test data. Require every A.4 field, including explicit nulls and empty lists, independently of the vector comparator.
- Mutate one field per kind and test forbidden YAML constructs, fractional times, invalid argument types and abbreviated operational signatures.

## Context

- `.adf-spec/spec/core.md` Appendix A opening, A.1-A.11, B.4-B.6.
- `.adf-spec/spec/conformance/hashes.yaml` and `.adf-spec/spec/schemas/README.md`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#known-answers).
- Requires [TASK-001](001-workspace.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The 17 examples and twelve answer inputs are available from the pin.

## Notes

Appendix A defines the complete set of kinds. The schema directory has no published schemas. Keep the hash-answer wrapper separate from production documents.
