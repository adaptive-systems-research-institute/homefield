---
id: TASK-029
title: "Build a common policy comparison harness"
milestone: "M7: Policy translations and read-only exit"
priority: 3
estimate: 3
blockedBy: [TASK-028]
blocks: [TASK-030, TASK-031, TASK-032, TASK-033, TASK-034]
areas: [translation, conformance, range]
parent: null
---

## Summary

Turn a shipped policy and a shared input corpus into reproducible, paired decisions.

## Scope

### In scope

- Define a Rust-only development interface that translates pinned policy inputs into complete Appendix A documents and retains source rule IDs. The three translations in `.adf-spec/docs/existing-systems.md` show fields only. Supply full version, signature and replacement data as applicable. Compare native outcomes and approval semantics with gate decisions.
- Use external processes in the qualified range only, in decision mode with effects disabled. Record unrepresentable rules and extension-dependent portions without implementing extensions.

### Out of scope

- Arbitrary policy interpreters or running external systems on the development host.

## Deliverables

- `tools/translators/`, paired request corpus, comparison schema and private discrepancy workflow.

## Acceptance Criteria

- [ ] Each result records project revision, policy digest, request identity, original and translated outcomes, matched rules and explanation. Distinguish unsupported cases from matches.
- [ ] A missing decision or unexplained difference fails comparison. A local stub never counts as a native observation.
- [ ] No third-party implementation code enters Homefield. All inputs undergo license review and the range admission check.

## Test Plan

- Run two fixed mock decision sources, introduce a mismatch and a missing row, then verify the report rejects both until classified. Check the shared requests reach both sides unchanged.

## Context

- `.adf-spec/spec/core.md` §§15-16.0, C.
- `.adf-spec/docs/existing-systems.md`, `.adf-spec/docs/references.md` E1-E5 and `docs/research-program.md`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-028](028-map-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The test scope names only synthetic fixtures and the applicable range checks.
- [ ] The shared requests and native result vocabulary are fixed before comparing projects.

## Notes

Keep documentation-versus-code discrepancies private for institute review and maintainer contact before publication. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
