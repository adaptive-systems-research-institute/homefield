---
id: TASK-003
title: "Hash canonical bytes and verify armored OpenSSH signatures"
milestone: "M1: Core documents and vector inputs"
priority: 2
estimate: 5
blockedBy: [TASK-002]
blocks: [TASK-005, TASK-010]
areas: [formats, authority]
parent: null
---

## Summary

Bind a policy change to its content and to the people authorized immediately before the change.

## Scope

### In scope

- Serialize RFC 8785 JSON after omitting `state`, `signatures` and `signature` at the document root only. Keep every nested occurrence, including signatures in `document`. A decision hash includes its unique `id`. Hash UTF-8 bytes with SHA-256 as `sha256:` plus 64 lowercase hex digits. Hash a request over exactly `action_type`, `target`, `arguments` and `findings` as supplied. Neither `requested_by` nor `requested` enters that hash. For policy digests, select the B.4 members at decision time, sort their hash strings and hash the canonical JSON list.
- Verify armored OpenSSH signatures over the canonical bytes themselves in namespace `adf`. Check `{signer, signature}` entries against A.10 public keys for distinct people authorized for `rules` and the pre-change `signatures_needed` threshold. For a grant, count only people named in its signed `signers` list. Verify a named approver with `approvals` authority and a separate ledger-only key for evidence.

### Out of scope

- Storing signer secrets or accepting test bypasses in the binary.

## Deliverables

- `src/authority/signatures.rs`, Rust known-answer tests and operator instructions for external signing.

## Acceptance Criteria

- [ ] Hash each Appendix A example twice and check for identical results. Match both canonical UTF-8 and SHA-256 for all eleven B.4 cases in `.adf-spec/spec/conformance/hashes.yaml`. Use the [known-answer inventory](coverage.md#known-answers). TASK-059 owns `tool-definition` under L10.
- [ ] Reproduce `evidence-ended-left` with both event fields in the canonical form. Changing `verified` changes the hash. Changing only the record signature leaves it intact.
- [ ] The two decision fixtures differ only by ID and have distinct hashes. Changing the outer signature leaves the evidence hash unchanged. Changing the embedded approval signature or a nested `state` changes it. Changing any of the four request fields changes the request hash. Metadata does not.
- [ ] For `policy-digest-membership`, verify all 15 row classifications and the sorted six included hashes. Exercise the same membership from actual policy states in TASK-010 and TASK-016.
- [ ] Verify the first signer list against the installing person's own listed key. One valid signature suffices before defaults take effect. Check successors against prior keys and thresholds. Reject wrong namespace, signing the digest in place of the canonical bytes, duplicate signers, wrong roles and self-authorized successor keys.
- [ ] With a threshold of two, count a named rules signer once. Neither a rules signer outside the grant’s list nor a listed person with only approval authority counts. A second distinct named rules signer meets the threshold. Adding a name changes the grant hash and requires a new ID.

## Test Plan

- Read the published fixture without changing it. Compare strings before hashes, reorder map keys and input hash lists, and preserve document array order. Keep the nested abbreviated signature exactly as supplied. Test a nested key named `signatures` independently.
- Use disposable external OpenSSH signers for valid and tampered cases, first-list verification, rotation, role separation and multi-signature thresholds. Check that no human private key enters the binary.

## Context

- `.adf-spec/spec/core.md` §§8.1, 8.6-8.7, 9, A.2, A.4, A.8-A.11, B.4.
- `.adf-spec/spec/conformance/hashes.yaml` and `.adf-spec/spec/conformance/README.md` under Known-answer hashes.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#known-answers).
- Requires [TASK-002](002-core-documents.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] An external disposable signer and an independent digest comparison are available.

## Notes

The six hashes included by the membership example are inputs to one digest. They do not represent separate test cases. No signature test key is published. Keep L10 out of core qualification.
