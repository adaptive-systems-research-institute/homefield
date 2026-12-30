# Homefield

Homefield is an agentic defensive system in development. It keeps a map of the systems you own, checks the security properties you declare, and decides which defensive actions an agent may take. The [Adaptive Systems Research Institute](https://adaptivesystems.institute/contact/) builds it as an implementation of the [Agentic Defensive Framework (ADF) specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework), which the institute also publishes.

The name comes from the thesis behind the specification. Attack frameworks give an intruder many agents working in parallel at machine speed, and a defender who answers in kind breaks its own services. The defender's advantages come from defending home ground: it knows the estate, it can prepare before any attack, it writes what an intruding agent reads, and it issues every credential.

## Status

Version 0.1.0 is the first release. It is early, so read [its limits](docs/implementation/host-defender.md#limits) before you run the defender on a host you depend on. The installed program reads and decides. On Linux, the [host defender](docs/implementation/host-defender.md) also acts: it blocks addresses that guess SSH passwords, removes an intruder who tries a decoy login, and can load a kernel shield against a known exploit. Nothing else changes your systems.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/overview-dark.png">
  <img alt="An inventory file feeds the estate map, which supplies facts to property checks and to the gate. Agents send requests through a local MCP socket. The host defender follows the SSH log of one Linux host and sends requests too. The owner signs policy and approvals. The gate records every decision in a signed ledger. Allowed actions reach that one Linux host. Actuators for other systems are tested on fixtures only." src="docs/diagrams/overview-light.png">
</picture>

| | Today |
|---|---|
| Works in the installed program | Import an inventory file, check properties against it, decide requests in a deterministic gate, collect signed approvals, pause, keep a signed ledger, serve agents over a local MCP socket, defend one Linux host against SSH intruders, look up exploited vulnerabilities in a threat graph |
| Built and tested only against test fixtures and the isolated range | Configuration repair, host isolation, credential revocation, host rebuild, decoys placed on other systems |
| Not built | Connectors for real systems beyond that one host |

[What works today](docs/status.md) has the detail and the evidence for each row.

## Try it

You need [rustup](https://rustup.rs/), which picks up the version in [rust-toolchain.toml](rust-toolchain.toml).

```sh
cargo install --path . --locked
homefield --help
```

Then follow the [first run](docs/implementation/first-run.md). From a checkout of this repository, it installs Homefield on a sample inventory with a throwaway key, finds a management service exposed to the internet, records a decision and verifies the ledger. It needs OpenSSH, and `jq` for the approval step.

To defend a Linux host, run these as root. `up` shows the starting policy, asks once and signs it with your SSH key. `defend` follows the SSH log and acts. The copy puts `homefield` where `sudo` finds it.

```sh
sudo install ~/.cargo/bin/homefield /usr/local/bin/
sudo homefield up /var/lib/homefield --key ~/.ssh/id_ed25519
sudo homefield defend /var/lib/homefield
```

## Documentation

| Document | What it holds |
|---|---|
| [What works today](docs/status.md) | What the program does, what is tested only on the range, what is missing |
| [First run](docs/implementation/first-run.md) | Install, sign the first policy, check, decide, approve, pause and verify |
| [Host defender](docs/implementation/host-defender.md) | Block password guessing, remove an intruder and shield a kernel on one Linux host |
| [Threat graph](docs/implementation/threat-graph.md) | Look up which vulnerabilities are being exploited |
| [Command reference](docs/cli.md) | Every command, grouped by task |
| [Optional features](docs/features.md) | The twelve Cargo features, `l1` to `l12` |
| [Agents over MCP](docs/implementation/mcp.md) | The local socket, reader and planner roles, and the tools each gets |
| [Architecture overview](docs/architecture.md) | One request from finding to ledger, and the code that holds each part |

The [changelog](CHANGELOG.md) lists what each version contains. The [documentation index](docs/README.md) lists the rest, including the design, the roadmap and the build history.

## Work on it

```sh
cargo fetch --locked
env -u ADF_SPEC_SOURCE -u ADF_SPEC_COMMIT scripts/fetch-spec.sh

cargo fmt --all -- --check
cargo clippy --offline --workspace --all-targets --locked --no-default-features -- -D warnings
cargo test --offline --workspace --locked --no-default-features
```

Homefield implements ADF 0.2.0. [`adf-spec.toml`](adf-spec.toml) pins the version and commit, and `scripts/fetch-spec.sh` puts that copy in `.adf-spec/`, which git ignores. The tests read its conformance vectors, so fetch it first and never edit it. [Core qualification](docs/implementation/core-qualification.md) explains what the tests cover. [AGENTS.md](AGENTS.md) holds the working rules for coding agents.

## Contact

To reach the institute, use the [contact form](https://adaptivesystems.institute/contact/) on its site. To report a security problem, follow [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
