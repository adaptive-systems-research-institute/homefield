---
id: TASK-029
title: "Build a common policy comparison harness"
milestone: "M7: Policy translations and read-only exit"
priority: 3
estimate: 3
blockedBy: [TASK-027]
blocks: [TASK-030, TASK-031, TASK-032, TASK-033, TASK-034]
areas: [translation, conformance, range]
parent: null
---

## Summary

Build and test the Rust comparison harness offline with two deterministic fixture sources. Freeze the request corpus for the five translators.

## Scope

### In scope

- Define a Rust-only development interface that translates pinned policy inputs into complete Appendix A documents and retains source rule IDs. The three translations in `.adf-spec/docs/existing-systems.md` show fields only. Supply full version, signature and replacement data as applicable. Test the comparison of outcomes and approval semantics with fixture data.
- Identify the source of each outcome as a fixture, a Homefield evaluation or an observation from the qualified range. Keep fixture results separate from native evidence. Record unrepresentable rules and extension-dependent portions without implementing extensions.

### Out of scope

- Arbitrary policy interpreters, third-party execution, live model endpoints or range campaigns. TASK-035 owns native comparisons after Map qualification.

## Deliverables

- `tools/translators/`, paired request corpus, comparison schema and private discrepancy workflow.

## Acceptance Criteria

- [ ] Each result records project revision, policy digest, request identity, original and translated outcomes, matched rules and explanation. Distinguish unsupported cases from matches.
- [ ] A missing decision or unexplained difference fails comparison. A local stub never counts as a native observation.
- [ ] The suite runs offline with original synthetic fixtures and reviewed input licenses. It needs no VM, model credentials or range receipts. No third-party implementation code enters Homefield.

## Test Plan

- Run two fixed mock decision sources. Verify identical requests and reproducible output. Reject missing or duplicate rows and unexplained differences. Explain a mismatch and check it stays visible.
- Submit a complete fixture report to the native evidence check and require rejection even when all decisions agree.

## Context

- `.adf-spec/spec/core.md` §§15-16.0, C.
- `.adf-spec/docs/existing-systems.md`, `.adf-spec/docs/references.md` E1-E5 and `docs/research-program.md`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-027](027-range-safety.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned crosswalks are available and the test plan uses synthetic data only.

## Notes

Keep documentation-versus-code discrepancies private for institute review and maintainer contact before publication. Keep estate access read-only. Use synthetic snapshots for changes to facts or policies.
