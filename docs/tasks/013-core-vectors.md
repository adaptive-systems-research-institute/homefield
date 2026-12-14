---
id: TASK-013
title: "Pass the 49 published core vectors and test gate invariants"
milestone: "M2: Deterministic gate and conformance"
priority: 2
estimate: 5
blockedBy: [TASK-005, TASK-012, TASK-071]
blocks: [TASK-014]
areas: [conformance, gate]
parent: null
---

## Summary

Run the actual pure gate against the unmodified pin and give local tests their own inventory.

## Scope

### In scope

- Load all 49 `core/*.yaml` files through TASK-005, including the five second passes handled by TASK-071. Use supplied state including rechecks, asking hashes and answers without reconstructing missing decisions. Run the eleven core B.4 answers separately. TASK-059 verifies the L10 answer.
- Cover the single-request B.6 paths and identified rule errors. Generate valid policies for grant monotonicity, order invariance and non-increasing locks, protections and reached limits. Register the 27 local cases in `coverage.md` under their owning tasks.

### Out of scope

- Publishing upstream or claiming agreement with projects before translation.

## Deliverables

- `tests/conformance.rs`, separate Rust tests for additional gate and authority-model examples, and a case report keyed by published ID or local test name.

## Acceptance Criteria

- [ ] `cargo test --locked --no-default-features --test conformance` runs 49 of 49 published cases with no skips or rewritten expectations. Use the README comparison rules, including set equality, stated exclusions and the three-field refusal projection.
- [ ] Both `defaults-unreadable-while-paused` and `invalid-request-while-defaults-unreadable` reach the gate and refuse with `policy_unreadable` and null autonomy. Check null digests, null computation and empty raising, lowering and approval lists separately. Test unreadable catalog and signer list locally.
- [ ] The five approval passes, fact collision, invalid counts and missing arguments, asset lookup on either side of pause, stale upstream source and property finding match the published expectations. Independently check unique IDs, complete refusals and empty approval lists on all other outcomes.
- [ ] Local property tests save minimized counterexamples and a seed. A deliberately weakened ceiling fails. The 27 unpublished cases stay Homefield tests and do not inflate the published count.

## Test Plan

- Run twice with fixed fixtures. Corrupt an asserted field in memory and check the ID and path. Reorder all four set fields and change only a reason as passing controls. Run separate regression tests for the twelve probe decisions and diagnostics.

## Context

- `.adf-spec/spec/core.md` §§6-8, B.1-B.6, C.
- `.adf-spec/spec/conformance/README.md`, `.adf-spec/docs/authority-model.md` and `experiments/cedar-probe/output.txt`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#first-cases).
- Requires [TASK-005](005-vector-reader.md), [TASK-012](012-lock-checks.md), [TASK-071](071-approval-pass.md).

## Definition of Ready

- [ ] The listed dependencies are complete and their outputs are available.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] The 49 published cases, eleven core known answers and local test assignments are indexed in `docs/tasks/coverage.md`.

## Notes

TASK-049 checks completion of all local lifecycle tests after their services exist. A passing comparator alone cannot establish gate conformance.
