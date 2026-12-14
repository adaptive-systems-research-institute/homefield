---
id: TASK-001
title: "Create the Rust workspace and pin checks"
milestone: "M1: Core documents and vector inputs"
priority: 2
estimate: 3
blockedBy: []
blocks: [TASK-002]
areas: [build, conformance]
parent: null
---

## Summary

Start the Homefield crate, one installed executable and an offline test path for a fetched pin.

## Scope

### In scope

- Name both crate and executable `homefield`. Keep development tools outside the install set and the probe independently runnable.
- Lock the Rust toolchain and dependencies including `cedar-policy` 4.15.x. Separate the fetch step from deterministic tests.

### Out of scope

- Editing the fetched tree, changing the pin or initializing the orchestrator.

## Deliverables

- `Cargo.toml`, `Cargo.lock`, `src/main.rs`, CI and a contributor quick start.

## Acceptance Criteria

- [ ] A clean job fetches the exact commit in `adf-spec.toml`, checks VERSION and requires 49 published core vectors and twelve known answers in `hashes.yaml` (eleven core and one L10). A trial commit cannot qualify a release.
- [ ] Only `homefield` installs. The crate declares Apache-2.0. Formatting, lint and tests run without Python or network access after dependency preparation.
- [ ] An empty cache or mismatched version fails with a recovery instruction.

## Test Plan

- Run `scripts/fetch-spec.sh` from the checkout root. Match VERSION and commit to the pin. Run `cargo metadata --locked` and `cargo test --workspace --locked --no-default-features`. Test missing inputs and compare installed files in a disposable checkout.

## Context

- `.adf-spec/spec/core.md` §§1, 12, C.
- `adf-spec.toml`, `scripts/fetch-spec.sh`, `experiments/cedar-probe/Cargo.toml` and `LICENSE`.
- `docs/implementation/implementation-brief.md` and [coverage](coverage.md#known-answers).

## Definition of Ready

- [ ] The fetched VERSION and commit match `adf-spec.toml`.
- [ ] The pinned examples and negative cases in the test plan are identified.
- [ ] A checkout can read the pin and build the probe independently of the proposed root crate.

## Notes

The release is `0.1.1` and the documents use `adf/0.1`. Match the full 64-digit commit in `adf-spec.toml`. Keep the fetched tree read-only.
