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

Reproduce the shipped aegis policy at `5d976be` in core formats and explain the differences on the shared corpus.

## Scope

### In scope

- Translate the shipped Rego examples and approval TOML only. Map deny, dry run, require approval and bounded revert onto explicit action types and defaults.
- Represent fixed revert durations on distinct types. Record policy recheck, one-attempt approval, human override, and origin-dependent behavior for L4.

### Out of scope

- Copying project code, modifying the external system or depending on Later behavior.

## Deliverables

- `tools/translators/aegis/`, original policy fixtures, core candidate vectors and a private paired outcome report.

## Acceptance Criteria

- [ ] Timed containment is distinguished from a permanent action. When an administrator changes a value set by the action, Homefield leaves it in place at expiry. Arbitrary programs are explicitly outside the mapping.
- [ ] Each shipped rule has a source reference and either a valid translation or a documented limit. No unresolved field silently widens authority.
- [ ] The range process and Homefield both answer the same requests. Preserve both decisions and a reason for every difference.

## Test Plan

- Compare bounded and unbounded requests, a changed policy at dispatch and a human edit before revert. Record native lifecycle outcomes apart from initial gate levels.
- Run the aegis cases with all Later features absent. Check output schemas, deterministic retranslation and zero effects on the estate.

## Context

- `.adf-spec/spec/core.md` §§7-8, 15-16, Appendix C.
- `.adf-spec/docs/existing-systems.md` crosswalks and `.adf-spec/docs/references.md` E5 at `5d976be`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-029](029-translation-harness.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] Only the shipped aegis policy and approval configuration enter the comparison.

## Notes

Keep the revert duration on the action type. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
