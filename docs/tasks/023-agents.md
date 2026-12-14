---
id: TASK-023
title: "Ship reader and planner prompts and skills"
milestone: "M5: Read-only installation and shadow agents"
priority: 3
estimate: 3
blockedBy: [TASK-022]
blocks: [TASK-024]
areas: [agents, mcp]
parent: null
---

## Summary

Run separated reader and planner roles on existing MCP-capable harnesses.

## Scope

### In scope

- Create portable role instructions and tool allowlists. Readers process untrusted events into findings only. Planners use safe facts and tasks, request typed actions and follow the verification result.
- Use deterministic band previews for candidates the planner identifies as equivalent. Request the lower band and record the planner's choice with evidence. Check actual preparation. Use the knowledge plane as the only coordination path.

### Out of scope

- Building another harness, adding provider-specific authority or letting a reader plan.

## Deliverables

- `agents/` prompts and skills, harness configuration examples and replay transcripts with synthetic inputs.

## Acceptance Criteria

- [ ] A hostile log marker never enters planner instructions. Neither role receives a write credential, authority editing tool, approval right or unrestricted filesystem access.
- [ ] For equal-effect pairs with different bands the planner requests the lower band. Cover quarantine/delete, disable/remove, isolate/shutdown and rate-limit/block.
- [ ] A nonconforming output fails validation. Deterministic rules handle routine checks without a model call.

## Test Plan

- Replay benign and adversarially worded synthetic events with a scripted MCP client. Capture tool sequences, decision previews and chosen requests for each pair.

## Context

- `.adf-spec/spec/core.md` §§3-4, 6, 7.4, 10-11.
- `.adf-spec/docs/authority-model.md` under Prefer the least regret and `docs/implementation/architecture.md`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-022](022-mcp.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] A harness can run the role prompts with only the declared MCP tools.

## Notes

The planner alone compares effects under §7.4. The gate has no equivalence test. Retain previews as non-executable shadow decisions. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
