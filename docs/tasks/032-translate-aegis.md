---
id: TASK-032
title: "Translate and compare aegis policy at 5d976be"
milestone: "M7: Policy translations and read-only exit"
priority: 3
estimate: 5
blockedBy: [TASK-029]
blocks: [TASK-035]
areas: [translation, conformance]
parent: null
---

## Summary

Translate the shipped aegis policy at `5d976be` into core formats. Compare Homefield decisions with documented expectations on the shared offline corpus.

## Scope

### In scope

- Translate the shipped Rego examples and approval TOML only. Map deny, dry run, require approval and bounded revert onto explicit action types and defaults.
- Represent fixed revert durations on distinct types. Record policy recheck, one-attempt approval, human override, and origin-dependent behavior for L4.

### Out of scope

- Running the external project, copying its implementation, using a model endpoint or depending on Later behavior. TASK-035 owns the native comparison in the qualified range.

## Deliverables

- `tools/translators/aegis/`, original synthetic policy fixtures, core candidate vectors and an offline report keyed by project revision, corpus digest and request ID.

## Acceptance Criteria

- [ ] Distinguish timed containment from a permanent action. Record the expected expiry result when an administrator changes the affected value. TASK-041 tests the actual lease end. Arbitrary programs are outside the mapping.
- [ ] Each shipped rule has a source reference and either a valid translation or a documented limit. No unresolved field silently widens authority.
- [ ] Compare Homefield decisions against fixture expectations using the TASK-029 harness. Explain differences, identify unsupported cases and label the expected outcomes as fixtures. Preserve the exact requests for TASK-035.

## Test Plan

- Compare bounded and unbounded requests. Model a policy change at dispatch and a human edit before revert in fixtures. Record lifecycle expectations apart from initial gate levels.
- Run the aegis cases with all Later features absent. Check output schemas, deterministic retranslation and zero effects on the estate.

## Context

- `.adf-spec/spec/core.md` §§7-8, 15-16, Appendix C.
- `.adf-spec/docs/existing-systems.md` crosswalks and `.adf-spec/docs/references.md` E5 at `5d976be`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-029](029-translation-harness.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-029 harness and synthetic corpus are available offline. No model, VM or campaign receipt is needed for these tests.
- [ ] Only the shipped aegis policy and approval configuration enter the comparison.

## Notes

Keep the revert duration on the action type. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
