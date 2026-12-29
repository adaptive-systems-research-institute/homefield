# Working on Homefield

Homefield keeps declared security properties true under authority an owner granted in advance. The gate decides what may happen. Agents propose work. A person controls the rules.

## Current direction

The next two iterations are the vertical slices in [the roadmap](docs/roadmap.md#next-iterations), in order. Each connects a sensor, an agent, the gate and a real actuator, with an undo. The roadmap's phases and their exit conditions stay in place. Keep the gate deterministic and free of any model. A slice is done when its own end-to-end test passes. The steps below describe the first wave, whose tasks are complete.

## Start a task

1. Find the issue ID in [the manifest](docs/tasks/task-package.yaml). Read the referenced file, its immediate blockers and the [acceptance map](docs/tasks/coverage.md). Use the [milestone index](docs/tasks/milestones.md) to see how it fits.
2. From the repository root, fetch [the pin](adf-spec.toml) with the command below. Match the version and commit. Read `.adf-spec/CHANGELOG.md` first, then `.adf-spec/spec/core.md`, `.adf-spec/spec/conformance/` and the task's cited files. For an addition read the opening rules and its item in `.adf-spec/spec/later.md`.
3. Read the [implementation brief](docs/implementation/implementation-brief.md), [architecture](docs/implementation/architecture.md) and relevant [open questions](docs/tasks/spec-questions.md). The pin defines behavior. Never edit, vendor or commit `.adf-spec/`. Keep the 27 cases without vectors in Homefield's own tests. A specification issue belongs upstream under the [pin procedure](docs/implementation/architecture.md#when-the-implementation-finds-a-problem-in-the-specification).
4. Work on the declared scope. Resolve ordinary implementation choices locally and record any interpretation that changes test outcomes. Before completion, report changed paths, exact checks, pin, case counts, skipped cases and remaining uncertainties.

## Execution boundaries

- Build one Apache-2.0 Rust executable and crate, `homefield`. Prefer self-contained Rust tools and tests where practical. Use Python when it fits the task, including for external model runners. Keep those dependencies separate from the installed binary. Preserve the supplied fetch script. Use local CLI and socket interfaces. The product has no hosted-service requirement.
- Keep all core behavior usable by one person with one external key. Human private keys never enter Homefield. A signer controls increases in authority. Implementation agents cannot sign for an owner, approve a request, enable a live adapter or change policy on a real estate.
- Keep the gate deterministic, offline and model-free. Verify executable policy before compiling to Cedar 4.15. Apply active restrictions immediately. Follow B.3 on both passes. Check policy readability before request validation and pause. Validate Cedar inputs against the schema and inspect every diagnostic. Record the decision before any effect, including both digests or the reason policy was unreadable.
- Run readers and planners as prompts and skills on existing harnesses only through the embedded `rmcp` service. Untrusted text stays out of planner context. A reader emits findings only. A planner has no write credential.
- Keep estate access read-only through TASK-035. TASK-038 stages changes on copies. TASK-070 verifies an approved Harden action before Hold. Recheck authority for each execution, including requested undo. The original decision covers the end at lease expiry even while paused.
- Core qualification is TASK-049. Never add a dependency on an optional item to that path. Every addition must pass its own cases and reproduce the core-only decisions with the item present and removed.

## Verification

The fetch script and the standalone probe are available before TASK-001. The probe uses supplied grades. Its output cannot establish gate conformance.

```bash
scripts/fetch-spec.sh
cargo run --locked --manifest-path experiments/cedar-probe/Cargo.toml
```

After workspace bootstrap, run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked --no-default-features -- -D warnings` and `cargo test --workspace --locked --no-default-features`. TASK-013 introduces `cargo test --locked --no-default-features --test conformance`. Run the task-specific negative controls. Record separately which checks need the qualified range. Keep secrets, private comparisons and untrusted raw observations out of Git.

## OpenSymphony 4.0 pilot

Use the single wave `homefield-adf-0-1`. Task files carry reciprocal blockers and stable area names. Take ready tasks according to `blockedBy`. The manifest lists the files explicitly. Avoid filename discovery, renumbering or inferring extra prerequisites from milestone order. Where tasks can run together, keep changes local to their modules and reconcile shared registries and Cargo features on integration. Only `opensymphony init` creates `WORKFLOW.md`.

Use the [research rules](docs/research-program.md) from the first range change. Use owned, isolated systems and synthetic data. Require a watched boundary, a fresh stop and credential-revocation test, and reset between runs. External projects run only as separate processes in that range. Never copy AGPL source. Keep differences between a project's claims and code private for maintainer review. A person at the institute decides releases, announcements, contacts and external writes. Follow [SECURITY.md](SECURITY.md) privately for security issues.

Use semantic branch prefixes. Omit AI attribution in commits, PRs, issues and release notes. Follow the institute's writing guide at `$HOME/dev/trilogy/writing/docs/anti-slop-writing-guide.md` where available. Integrate corrections directly into the final text.
