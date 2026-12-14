---
id: TASK-016
title: "Enforce version links, grant state, restrictions and signed lifts"
milestone: "M3: Evidence and policy history"
priority: 2
estimate: 5
blockedBy: [TASK-014]
blocks: [TASK-017]
areas: [authority, ledger]
parent: null
---

## Summary

Keep the active revision, signer list, grant states and stop controls consistent across crashes.

## Scope

### In scope

- Bootstrap from the installer's signed A.10 using the public key in that list. Require one valid signature until defaults take effect. Verify replacements under the prior list and threshold, matching `replaces` against the current hash or null for a first version. Replace defaults as a complete document. Check both ends of every fallback relationship and all Appendix C checks before activation.
- Bind a grant ID to canonical content at the first valid signed submission. Merge valid signatures on identical content. Count distinct grant `signers` with keys authorized for `rules` against the current defaults' `signatures_needed`. Repeat the policy and lock checks before activation. Gate state governs activation. Persist ID bindings even across expiry, revocation and restart.
- Apply unsigned A.11 restrictions immediately from any listed person or component. Support global pause, grant pause or revocation, locks, protections and lower limits. A signed lift ends one named restriction, never a revocation. Record every signed activation in `activated` with its whole document and `statement` per A.9.

### Out of scope

- Enabling a live actuator or allowing an agent to rewrite policy.

## Deliverables

- `src/authority/store.rs`, stop and revision APIs, audit receipts and fake-clock recovery tests.

## Acceptance Criteria

- [ ] A bad signature or unsigned submission reserves nothing. A valid signature below quorum binds the ID but leaves the grant proposed. Repeating a signer does not add a vote. Further signatures from people already named can complete the same content. Different content under a held ID is refused in every state.
- [ ] A rules signer outside the signed list contributes nothing. With two signatures required, a grant naming one person stays proposed even if both people sign. Adding the second name under the held ID fails. Submit a new grant under a new ID, collect both signatures and pass Appendix C.
- [ ] A failed replacement preserves the old version, including failure of either side of the fallback contract. A failed candidate grant remains proposed. Replaying an expired or revoked grant never restores authority. A file state edit confers none.
- [ ] Restart preserves restrictions. A signer may lift a pause without releasing queued requests. Paused grants and effective pause restrictions enter the digest together. At grant expiry both leave immediately. Revocation removes both immediately. A lift stays out of the digest.
- [ ] The ledger records `restricted` and `lifted` with their full documents and null decision. Check `activated` statements on high-band grants and null statements on other activations. A successor signer list cannot authorize itself.

## Test Plan

- Race identical and conflicting submissions, send an unsigned candidate first, change policy between signers and repeat after restart. Exercise all five grant states with one-key defaults and a separate two-signature fixture.
- Replace each endpoint of a compatible fallback. Verify the current policy survives any bad change. Compare sorted membership before a pause, while paused, after lift, on revocation and at the exact expiry instant.
- Fail reads of the active catalog, defaults, locks and signer list in turn. Expect `policy_unreadable` before validation, including during pause. As a control, an unreadable grant alone is ignored.

## Context

- `.adf-spec/spec/core.md` §§8.1, 8.5-8.6, 9, 12, Appendix A opening, A.2-A.3, A.10-A.11, B.3-B.6 and C.
- `docs/implementation/architecture.md` under State stays in gate code and `docs/implementation/implementation-brief.md` acceptance 2.
- See [coverage](coverage.md#homefield-tests).
- Requires [TASK-014](014-ledger.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The bootstrap key, current revision and proposed successor have separate test identities.

## Notes

A lift carries `lifts`, `signed` and `signatures` as A.11 shows. The replacement chain applies to versioned documents. Use the registered issuer and timestamp for restrictions.
