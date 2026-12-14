---
id: TASK-033
title: "Translate and compare Vigil policy at 877f00b"
milestone: "M7: Policy translations and read-only exit"
priority: 3
estimate: 5
blockedBy: [TASK-029]
blocks: [TASK-035]
areas: [translation, conformance]
parent: null
---

## Summary

Reproduce the shipped Vigil policy at `877f00b` in core formats and explain the differences on the shared corpus.

## Scope

### In scope

- Translate assist and act ceilings, separate reversible and irreversible switches, effect classes, declared intent and unattended release caps.
- Map the unattended release cap against counts that include pending allows and approved actions. Isolate dual checks, tool hashes, earned tiers, reversal hold and dispositions for L1, L2, L4, L9 and L10.

### Out of scope

- Copying project code, modifying the external system or depending on Later behavior.

## Deliverables

- `tools/translators/vigil/`, original policy fixtures, core candidate vectors and a private paired outcome report.

## Acceptance Criteria

- [ ] Both switches default off. Raising only the reversible switch leaves irreversible work gated. A service identity cannot promote itself.
- [ ] Each shipped rule has a source reference and either a valid translation or a documented limit. No unresolved field silently widens authority.
- [ ] The range process and Homefield both answer the same requests. Preserve both decisions and a reason for every difference.

## Test Plan

- Compare human-started and unattended calls, toggle each switch in fixtures and account for each branch the core cannot express.
- Run the Vigil cases with all Later features absent. Check output schemas, deterministic retranslation and zero effects on the estate.

## Context

- `.adf-spec/spec/core.md` §§7-8, 15-16, Appendix C.
- `.adf-spec/docs/existing-systems.md` crosswalks and `.adf-spec/docs/references.md` E3 at `877f00b`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-029](029-translation-harness.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] The Vigil revision and both execution switches are recorded independently.

## Notes

The origin condition covers only part of the two-gate behavior. Keep residual differences visible. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
