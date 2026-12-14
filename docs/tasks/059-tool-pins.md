---
id: TASK-059
title: "Check signed tool pins at admission and use"
milestone: "M20: L10 Pinned tool definitions"
priority: 3
estimate: 3
blockedBy: [TASK-049]
blocks: [TASK-063]
areas: [actuation, authority]
parent: null
---

## Summary

Add a signed tool pin naming adapter, tool and definition hash.

## Scope

### In scope

- Use a signed `tool_pin` with `adapter`, `tool`, `definition_hash` and `replaces`. Hash exactly `name`, `description` (null if absent) and `inputSchema` in one RFC 8785 JSON object with SHA-256. Omit nothing. Preserve nested keys such as `state`, `signature` and `signatures`. Check at tool load and again before every use. Withdraw on difference and expose a human review diff.
- Verify a new signed pin under existing authority and lock checks before reuse. Compare Vigil's approval binding.

### Out of scope

- Using MCP hints as policy or making schema generation a dependency.

## Deliverables

- `src/later/l10/`, tool pin schema, withdrawal state and reapproval tests.
- Add schema coverage and local candidate cases in `tests/vectors/later/l10/` with published and proposed results reported separately.

## Acceptance Criteria

- [ ] A changed definition, unreadable definition or invalid pin prevents use of the affected pinned tool. No other adapter can borrow the pin.
- [ ] An existing approval cannot revive a withdrawn tool. Restart preserves withdrawal. Restoring service requires review, a valid new pin and a fresh decision.
- [ ] With only L10 enabled, its cases pass and every core result matches TASK-049. Removing it restores B.6 handling for unsupported inputs and leaves the core suite green.
- [ ] Match both canonical UTF-8 and SHA-256 for `tool-definition` in `.adf-spec/spec/conformance/hashes.yaml`. Verify the schema's `state` property survives. Include an effective signed pin in the policy digest.

## Test Plan

- Reorder JSON keys as a stable control, mutate each covered component separately and change the schema between approval and execution. Check zero issuance, then try an unsigned replacement, an unrelated tool and a valid signed replacement.
- Run `cargo test --locked --no-default-features --features l10` and `cargo test --locked --no-default-features`. Run all 49 vectors under the README comparator and the eleven B.4 known answers. Compare the TASK-049 reference with controlled test IDs and time. Check uniqueness separately on live decisions.
- Mutate only the nested `state` enum, then only a nested `signature` property. Compare missing description with explicit null. Match 12/12 answers with L10 enabled and 11/11 core answers with it absent.

## Context

- `.adf-spec/spec/core.md` §§7.1, 8.7, 10, B.4, C. Read `.adf-spec/spec/later.md` L10 and its opening rules.
- `.adf-spec/docs/existing-systems.md` on Vigil and `docs/implementation/implementation-brief.md` acceptance 12.
- See [coverage](coverage.md#conformance-matrix).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The core reference is available and the L10 test plan covers enabled and disabled builds.
- [ ] The reviewed tool definition and the replacement have distinct recorded bytes.

## Notes

Bind the reviewed definition to the executing instance and record the digest that was checked. Register only this optional capability. Preserve B.3 order and the core ownership of lease, limit, fallback and approval terms.
