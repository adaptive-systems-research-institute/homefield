---
id: TASK-057
title: "Accept inert, evidence-backed grant proposals over MCP"
milestone: "M18: L8 Grants proposed by agents"
priority: 3
estimate: 3
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [authority, mcp]
parent: null
---

## Summary

Accept L8's `grant_proposal` with `proposed_by`, earlier `findings` and an embedded proposed `grant`. Treat the unsigned nested example as proposed.

## Scope

### In scope

- Give authenticated planners a proposal tool. Verify cited findings exist and predate the proposal. Preserve reader-only restrictions.
- Keep proposals outside active policy, including its digests. Validate the published L8 example separately from standalone A.2 issuance. A signer can review and independently activate through the normal signature and lock checks. Compare kodeblue proposal requirements.

### Out of scope

- Grant signing, automatic promotion or adapting the core minimum evidence rule to one vendor.

## Deliverables

- `src/later/l8/`, proposal schema, role tests and an owner review command.
- Add schema coverage and local candidate cases in `tests/vectors/later/l8/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] Missing, future or invented evidence and agent impersonation fail validation. A file state cannot activate the nested grant. Readers cannot propose.
- [ ] Two proposals can use one embedded grant ID, even with different content. Neither reserves it or enters the active policy. Compare gate outcomes and active digests with controlled IDs. A failed activation remains proposed. Only an authorized signed activation can change the result.
- [ ] With only L8 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.
- [ ] The first grant submitted with a valid signature binds that ID to its canonical content even before quorum. A different submission under the held ID fails. Only distinct rules signers named in the grant count toward the defaults threshold. Collect further signatures on identical content and run Appendix C. Expanding the signed list takes a new grant ID.

## Test Plan

- Compare a frozen corpus before and after submission, attempt direct activation as an agent and then repeat as owner with a broken and a passing candidate.
- Run `cargo test --locked --no-default-features --features l8` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.
- Submit two conflicting unsigned proposals. Sign the second first and then attempt the first. Reverse the order in a fresh fixture. Check that neither the proposal ID nor submission order allocates the grant ID.

## Context

- `.adf-spec/spec/core.md` §§4, 8.1, 10.5, C. Read `.adf-spec/spec/later.md` L8 and its opening rules.
- `.adf-spec/docs/existing-systems.md` on kodeblue containment rules and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L8 test plan covers enabled and disabled builds.
- [ ] The proposing agent and earlier finding IDs resolve in the knowledge plane.

## Notes

A citation establishes provenance only. It cannot serve as a signature. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
