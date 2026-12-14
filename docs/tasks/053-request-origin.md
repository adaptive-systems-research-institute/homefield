---
id: TASK-053
title: "Bind the request origin to the initiating path"
milestone: "M14: L4 Request origin"
priority: 3
estimate: 3
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [gate, mcp, ledger]
parent: null
---

## Summary

Add `origin` on requests and decisions, and `origins` on grants.

## Scope

### In scope

- The receiving interface sets `person_started`, `unattended_agent`, `operator_playbook` or `rule` from authenticated ingress. Bind origin to the decision context and evidence without extending the B.4 request hash.
- Match only listed origins and revalidate on dispatch. Revisit aegis, Vigil and kodeblue origin distinctions.

### Out of scope

- Treating an operator-started agent as a human approver.

## Deliverables

- `src/later/l4/`, request, decision and grant extensions, origin evidence projection and ingress tests.
- Add schema coverage and local candidate cases in `tests/vectors/later/l4/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] Each listed origin matches only its own allowed set. A missing or unverifiable origin cannot satisfy a restriction. A forged origin is rejected.
- [ ] A.4 copies the origin into the decision and therefore the evidence. Changing only origin changes the decision hash an approval names and leaves the four-field request hash unchanged.
- [ ] With only L4 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.

## Test Plan

- Exercise all four paths with each grant mask and an unfiltered grant. Attempt a mismatched MCP identity and replay the same request hash under another path.
- Run `cargo test --locked --no-default-features --features l4` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.

## Context

- `.adf-spec/spec/core.md` §§8.7, 9, A.8-A.9, B.4. Read `.adf-spec/spec/later.md` L4 and its opening rules.
- `.adf-spec/docs/existing-systems.md` under Two gates for one call and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L4 test plan covers enabled and disabled builds.
- [ ] Each initiating path has a trusted source of origin independent of request arguments.

## Notes

Keep any difference from Vigil's second check explicit. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
