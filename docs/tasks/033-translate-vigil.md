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

Translate the shipped Vigil policy at `877f00b` into core formats. Compare Homefield decisions with documented expectations on the shared offline corpus.

## Scope

### In scope

- Translate assist and act ceilings, separate reversible and irreversible switches, effect classes, declared intent and unattended release caps.
- Map the unattended release cap against counts that include pending allows and approved actions. Isolate dual checks, tool hashes, earned tiers, reversal hold and dispositions for L1, L2, L4, L9 and L10.

### Out of scope

- Running the external project, copying its implementation, using a model endpoint or depending on Later behavior. TASK-035 owns the native comparison in the qualified range.

## Deliverables

- `tools/translators/vigil/`, original synthetic policy fixtures, core candidate vectors and an offline report keyed by project revision, corpus digest and request ID.

## Acceptance Criteria

- [ ] Both switches default off. Raising only the reversible switch leaves irreversible work gated. A service identity cannot promote itself.
- [ ] Each shipped rule has a source reference and either a valid translation or a documented limit. No unresolved field silently widens authority.
- [ ] Compare Homefield decisions against fixture expectations using the TASK-029 harness. Explain differences, identify unsupported cases and label the expected outcomes as fixtures. Preserve the exact requests for TASK-035.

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
- [ ] The TASK-029 harness and synthetic corpus are available offline. No model, VM or campaign receipt is needed for these tests.
- [ ] The Vigil revision and both execution switches are recorded independently.

## Notes

The origin condition covers only part of the two-gate behavior. Keep residual differences visible. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
