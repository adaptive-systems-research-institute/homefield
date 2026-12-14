---
id: TASK-056
title: "Apply signed layers without loosening inherited policy"
milestone: "M17: L7 Policy layers"
priority: 3
estimate: 5
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [authority, gate]
parent: null
---

## Summary

Add a signed layer document with scope, its own signers, locks and protected rules.

## Scope

### In scope

- Require `parent` as an explicit layer ID or null. A null parent requires the organization's signers. For a child, require the named parent's signers even where several scopes enclose it. Check `replaces` on revision. Require membership in the layer's own scope and every ancestor scope for its delegated grants and retain all inherited and overlapping ceilings.
- Run candidate checks on layer revisions and layer-signed grants. Count only authorized layer signers also named in the grant toward the defaults threshold. Compare a fleet tightening with kodeblue.

### Out of scope

- A second grant precedence order or unrestricted delegation.

## Deliverables

- `src/later/l7/`, layer schema, signer provenance and combined lock witnesses.
- Add schema coverage and local candidate cases in `tests/vectors/later/l7/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] The layer's signer can cover an inside asset only. An outside or uncertain target cannot get a layer grant. A self-appointed signer gains nothing.
- [ ] A layer cannot remove inherited locks or protections, replace root defaults or widen delegated scope. Multiple applicable layers retain the strictest ceiling.
- [ ] A failing witness leaves the prior revision in force. The root one-owner path remains usable without delegation.
- [ ] With only L7 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.
- [ ] An unrelated enclosing layer's signatures alone cannot admit a child. An asset inside the child but outside any ancestor gets no delegated raise. Include the layer's active version in the signed policy digest.

## Test Plan

- Test nested, disjoint and overlapping scopes, stale membership, forged signers, signer rotation and a child grant conflicting with a parent lock.
- Run `cargo test --locked --no-default-features --features l7` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.
- Use a three-level chain and an overlapping sibling. Change only the named parent, then only the grandparent scope. Reject unknown or cyclic parent chains that cannot establish delegated authority.

## Context

- `.adf-spec/spec/core.md` §§8.1, 8.3, 8.6, B.4, C. Read `.adf-spec/spec/later.md` L7 and its opening rules.
- `.adf-spec/docs/existing-systems.md` under Tightening and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L7 test plan covers enabled and disabled builds.
- [ ] The parent authority and delegated scope are explicit in the fixture.

## Notes

A layer's own signers cannot establish it or widen it. Record the authority chain exercised by each test. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
