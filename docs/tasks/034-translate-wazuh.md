---
id: TASK-034
title: "Translate and compare Wazuh-Autopilot policy at 07da85f"
milestone: "M7: Policy translations and read-only exit"
priority: 3
estimate: 5
blockedBy: [TASK-029]
blocks: [TASK-035]
areas: [translation, conformance]
parent: null
---

## Summary

Translate the shipped Wazuh-Autopilot policy at `07da85f` into core formats. Compare Homefield decisions with documented expectations on the shared offline corpus.

## Scope

### In scope

- Translate the nine-action JSON policy, per-agent ceilings, critical veto, hourly type limits, supervised approvals and permanent block semantics.
- Keep typed person IDs and deadlines in the complete defaults, supervised locks and limits on the action type. Distinguish recommendation from execution and two-person policy from the one-owner defaults. Reserve business hours and confidence floors for L3 and L5.

### Out of scope

- Running the external project, copying its implementation, using a model endpoint or depending on Later behavior. TASK-035 owns the native comparison in the qualified range.

## Deliverables

- `tools/translators/wazuh/`, original synthetic policy fixtures, core candidate vectors and an offline report keyed by project revision, corpus digest and request ID.

## Acceptance Criteria

- [ ] The critical veto survives a strong grant. A supervised action waits under the translated band terms and a reached type limit caps the level.
- [ ] Each shipped rule has a source reference and either a valid translation or a documented limit. No unresolved field silently widens authority.
- [ ] Compare Homefield decisions against fixture expectations using the TASK-029 harness. Explain differences, identify unsupported cases and label the expected outcomes as fixtures. Preserve the exact requests for TASK-035.

## Test Plan

- Compare observe, recommend, supervised and autonomous modes. Vary the risk class, count and approver count and record differences for the configured cap.
- Run the Wazuh-Autopilot cases with all Later features absent. Check output schemas, deterministic retranslation and zero effects on the estate.

## Context

- `.adf-spec/spec/core.md` §§7-8, 15-16, Appendix C.
- `.adf-spec/docs/existing-systems.md` crosswalks and `.adf-spec/docs/references.md` E4 at `07da85f`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-029](029-translation-harness.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The TASK-029 harness and synthetic corpus are available offline. No model, VM or campaign receipt is needed for these tests.
- [ ] The Wazuh-Autopilot revision and per-agent caps are available for comparison.

## Notes

A project-specific two-person example must leave the shipped Homefield defaults intact. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
