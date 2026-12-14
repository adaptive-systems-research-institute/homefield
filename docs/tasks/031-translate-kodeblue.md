---
id: TASK-031
title: "Translate and compare kodeblue policy at 0ec16f8"
milestone: "M7: Policy translations and read-only exit"
priority: 3
estimate: 5
blockedBy: [TASK-029]
blocks: [TASK-035]
areas: [translation, conformance]
parent: null
---

## Summary

Reproduce the shipped kodeblue policy at `0ec16f8` in core formats and explain the differences on the shared corpus.

## Scope

### In scope

- Translate host TOML modes, fleet tightening, containment rules, CIDR scope and live dependency preconditions. Express permanent blocks with `lease: none`, caps on the action type and grant expiry as a UTC instant.
- Separate per-host and per-rule caps from one estate-wide type limit. Mark layer, proposal, origin, disposition and detection filters for L7, L8, L4, L9 and L12.

### Out of scope

- Copying project code, modifying the external system or depending on Later behavior.

## Deliverables

- `tools/translators/kodeblue/`, original policy fixtures, core candidate vectors and a private paired outcome report.

## Acceptance Criteria

- [ ] Off, recommend and contain map to explained outcomes. A protected live dependency prevents containment. A permanent block has no fictional short lease.
- [ ] Each shipped rule has a source reference and either a valid translation or a documented limit. No unresolved field silently widens authority.
- [ ] The range process and Homefield both answer the same requests. Preserve both decisions and a reason for every difference.

## Test Plan

- Compare a matching and nonmatching address, change a protected dependency and run the same rule against two hosts with different counts.
- Run the kodeblue cases with all Later features absent. Check output schemas, deterministic retranslation and zero effects on the estate.

## Context

- `.adf-spec/spec/core.md` §§7-8, 15-16, Appendix C.
- `.adf-spec/docs/existing-systems.md` crosswalks and `.adf-spec/docs/references.md` E2 at `0ec16f8`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-029](029-translation-harness.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] The kodeblue revision and live-state preconditions are available in the range.

## Notes

Do not broaden a detection-specific grant to every finding while L12 is absent. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
