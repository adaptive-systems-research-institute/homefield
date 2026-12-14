---
id: TASK-065
title: "Compare generated adapter schemas with signed contracts"
milestone: "M23: Combined conformance and Cedar experiments"
priority: 3
estimate: 3
blockedBy: [TASK-049]
blocks: [TASK-069]
areas: [gate, mcp, actuation]
parent: null
---

## Summary

Evaluate the `cedar-policy/cedar-for-agents` crates against typed actuator tool descriptions.

## Scope

### In scope

- Generate candidate request schemas in a Rust experiment and compare target prefixes, the four A.1 argument types and required fields against the signed catalog and the hand-reviewed Rust schema.
- Use harmless sample definitions with optional, missing and incompatible fields. Confirm that tool metadata never creates authority.

### Out of scope

- Using hints as permission, replacing the catalog, requiring L10 or adding generated policy to the core.

## Deliverables

- `experiments/cedar-tool-schema/` with a field comparison, negative cases and an adoption recommendation.

## Acceptance Criteria

- [ ] Each sampled field has a mapping or a documented gap. A changed definition or permissive hint cannot widen accepted requests.
- [ ] Both schema paths run the same valid and invalid inputs, with unexplained divergences treated as failures. Production builds and signatures are unchanged.

## Test Plan

- Regenerate twice and compare output. Mutate a target or omit a required argument and test validation against the existing gate. Record version incompatibilities explicitly.

## Context

- `.adf-spec/spec/core.md` §§7.1, 8.7, 15.
- `docs/implementation/architecture.md` under Work considered for the actuator layer.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The permitted inputs, evidence boundary and stopping point are recorded.
- [ ] The signed catalog and independent adapter descriptions can be compared field by field.

## Notes

Keep adapter descriptions separate from the reader and planner tools exposed to agents. Keep experimental evidence separate from core conformance and release claims.
