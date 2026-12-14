---
id: TASK-064
title: "Evaluate symbolic verification of Cedar ceilings"
milestone: "M23: Combined conformance and Cedar experiments"
priority: 3
estimate: 5
blockedBy: [TASK-049]
blocks: [TASK-069]
areas: [gate, conformance]
parent: null
---

## Summary

Test whether symbolic analysis can establish lock preservation for the compiled policy language.

## Scope

### In scope

- In a separate Rust experiment evaluate `cedar-policy-symcc` 0.9 and cvc5 against the pinned compiler. Encode the property that no applicable lock, including one in an active restriction, can be skipped or exceeded by any grant.
- Define modeled schemas, supported conditions and assumptions. Replay any counterexample with the real decision path. Keep unsupported constructs and timeouts distinct from proofs.

### Out of scope

- Replacing Appendix C with symbolic checks or claiming a proof outside the modeled domain.

## Deliverables

- `experiments/cedar-locks/` with reproducible inputs, solver versions, results and limitations.

## Acceptance Criteria

- [ ] A deliberately dropped or weakened lock produces a replayable counterexample on a supported fragment. Sound results state the exact domain and status for each obligation.
- [ ] An incompatible API, unknown result or timeout is labeled unresolved with a minimal reproduction. Operational and core test builds remain independent of the solver.

## Test Plan

- Run the proof harness on a covered positive example and broken control. Re-run core lock checks without cvc5. Compare findings with the sampled witnesses.

## Context

- `.adf-spec/spec/core.md` §8.3 and Appendix C.
- `docs/implementation/architecture.md` under Planned and not run and `experiments/cedar-probe/README.md`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#specification-and-brief).
- Requires [TASK-049](049-core-acceptance.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The permitted inputs, evidence boundary and stopping point are recorded.
- [ ] The solver test has a stated domain, time bound and intentionally broken control.

## Notes

This is an experiment. Record an incompatibility as such, without changing Cedar 4.15 to accommodate it. Keep experimental evidence separate from core conformance and release claims.
