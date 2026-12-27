# Homefield

Homefield is an implementation, in development, of the [Agentic Defensive Framework (ADF) specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework). An ADF is a system of coordinated agents that keeps declared security properties true across an organization's systems, under authority its owner granted in advance. The Adaptive Systems Research Institute publishes the specification and builds Homefield.

The name comes from the thesis behind the specification. Attack frameworks give an intruder many agents working in parallel at machine speed, and a defender who answers in kind breaks its own services. The defender's advantages come from defending home ground: it knows the estate, it can prepare before any attack, it writes what an intruding agent reads, and it issues every credential. Homefield puts those advantages to work, with a deterministic gate that decides what a defensive agent may do without asking a person.

## Status

The Rust workspace builds a `homefield` executable that prints its version. The [implementation milestones](docs/tasks/milestones.md) cover the gate and conformance runner.

Homefield implements specification version 0.1.1. [`adf-spec.toml`](adf-spec.toml) pins the version and the commit, and this repository holds no copy of the specification. To read the pinned version locally, run the script below. It puts the files in `.adf-spec/`, which git ignores.

Build with `--no-default-features --features l6` for L6 intruder position.
See the [observable action and lock examples](examples/catalogs/l6/).

```bash
scripts/fetch-spec.sh
```

The gate will compile signed policy documents to Cedar and run without a model. Agents will run as prompts and skills on existing harnesses and reach the system through an MCP server in the binary. An installation starts read-only and acts only as its owner grants it authority.

The `l4` feature enables [request-origin restrictions](docs/implementation/mcp.md#l4-request-origin).

## Contributor quick start

Install [rustup](https://rustup.rs/) and run these commands from the checkout root. Rustup selects the toolchain and components in [rust-toolchain.toml](rust-toolchain.toml).

```sh
cargo fetch --locked
env -u ADF_SPEC_SOURCE -u ADF_SPEC_COMMIT scripts/fetch-spec.sh

cargo metadata --offline --locked --format-version 1
cargo fmt --all -- --check
cargo clippy --offline --workspace --all-targets --locked --no-default-features -- -D warnings
cargo test --offline --workspace --locked --no-default-features
```

If the cache is missing or holds another VERSION, rerun the fetch command above. Keep `.adf-spec/` read-only. The tests read 49 core vectors and 12 known answers, including the L10 tool-definition answer. CI verifies the pin by fetching the commit in `adf-spec.toml` with both fetch overrides cleared. A trial cache is for local tests.

The [core qualification guide](docs/implementation/core-qualification.md) gives
the acceptance counts and decision reference commands for the core-only build.

The optional Cargo feature `l5` enables the ADF confidence floor on grants.
The [L5 fixtures](tests/vectors/later/l5/README.md) cover confidence, strength,
and the shared-corpus threshold checks.

Build with `--no-default-features --features l12` to enable finding-class
filters on grants. Every cited finding must be readable and belong to a
class listed by the grant. [L12 candidate vectors](tests/vectors/later/l12/README.md)

The optional `l7` feature adds [signed policy layers](schemas/later/l7/layer.schema.json).
Register delegated public keys in the organization signer list. The list's
`rules` role confers organization-wide authority. A layer authorizes its named
delegates within its scope and all ancestor scopes. The organization signs
top-level layers and the named parent signs child layers. An active grant
retains its admitting authority across signer rotation and uses the current
scope chain. If a grant has only layer authority, its signatures must establish
one layer quorum. Check the enabled build with
`cargo test --locked --no-default-features --features l7`.

Install and run the executable after preparing dependencies.

```sh
cargo install --offline --path . --locked --no-default-features
homefield
```

Install a local Map instance with your public key and a read-only inventory
export. The [one-owner walkthrough](docs/implementation/first-run.md) covers
external signing, property checks, shadow decisions and ledger verification.

Enable the optional `l8` feature for
[MCP grant proposals](docs/implementation/mcp.md#grant-proposals).

Build with `--no-default-features --features l2` to support timed reversal holds.
Set `after_human_reversal: {hold_at: A1, for: 7d}` in signed defaults to enable
the hold for that installation. After a person's rejection or applied undo,
the ledger records a restriction scoped to the original action type and target.
The restriction id names the source evidence sequence and original decision
hash. Its `expires` timestamp ends the hold automatically. A signed lift can
end it early. [L2 local verification](tests/vectors/later/l2/README.md)

Export an evidence directory with its configured OpenSSH ledger public key.
Close the writer before using either export. Both commands emit JSON Lines.

```sh
homefield ledger-export a9 ./evidence ./ledger.pub
homefield ledger-export ocsf ./evidence ./ledger.pub
```

The A.9 export preserves signed records in ledger order. The OCSF export maps
action results to Remediation Activity (7001). It uses the activated action
type's D3FEND function when available and carries ADF evidence references in
`unmapped.adf`. [OCSF 1.4.0 class definition](https://github.com/ocsf/ocsf-schema/blob/v1.4.0/events/remediation/remediation_activity.json)

Use `homefield ledger-verify` to validate the chain offline and compare its head
with an independently retained hash or record copy. [Ledger verification and copy setup](docs/implementation/ledger-verification.md)

The [Cedar probe](experiments/cedar-probe/) has its own manifest and lockfile.

```sh
cargo run --locked --manifest-path experiments/cedar-probe/Cargo.toml
```

## Reading order

| Order | Document | What it holds |
|---|---|---|
| 1 | [The specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework) | What an ADF must do: the thesis, the threat model, the core, the Later additions, the authority model and the references |
| 2 | [docs/implementation/architecture.md](docs/implementation/architecture.md) | How Homefield is put together: the pinned specification, the binary and its agents, the gate's policy engine |
| 3 | [docs/implementation/implementation-brief.md](docs/implementation/implementation-brief.md) | Decisions, constraints, the suggested order of work and acceptance cases |
| 4 | [docs/roadmap.md](docs/roadmap.md) | The profiles, the phases and the open design questions |
| 5 | [docs/research-program.md](docs/research-program.md) | Rules of conduct for the range, the catalog of attack-framework behaviors, the evaluation and its measures |

## Reviewing the plan

Start with the [architecture overview](docs/architecture.md) and [milestones](docs/tasks/milestones.md). The [task manifest](docs/tasks/task-package.yaml) lists each issue file. The [acceptance map](docs/tasks/coverage.md) traces the tests to the pinned release. The [research questions](docs/tasks/spec-questions.md) cover the studies in §16.

The first acceptance point is a read-only installation. Harden prepares fixes for review, Hold applies bounded controls and Respond verifies recovery. One owner with one key must be able to use the whole core. The twelve optional additions each follow core qualification.

## Contact

To reach the institute, use the [contact form](https://adaptivesystems.institute/contact/) on its site. To report a security problem, follow [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
