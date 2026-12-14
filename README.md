# Homefield

Homefield is an implementation, in development, of the [Agentic Defensive Framework (ADF) specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework). An ADF is a system of coordinated agents that keeps declared security properties true across an organization's systems, under authority its owner granted in advance. The Adaptive Systems Research Institute publishes the specification and builds Homefield.

The name comes from the thesis behind the specification. Attack frameworks give an intruder many agents working in parallel at machine speed, and a defender who answers in kind breaks its own services. The defender's advantages come from defending home ground: it knows the estate, it can prepare before any attack, it writes what an intruding agent reads, and it issues every credential. Homefield puts those advantages to work, with a deterministic gate that decides what a defensive agent may do without asking a person.

## Status

Nothing is implemented. The repository holds the implementation's design documents, the roadmap, the research program and one experiment that tested the planned policy engine.

Homefield implements specification version 0.1.0-draft.3. [`adf-spec.toml`](adf-spec.toml) pins the version and the commit, and this repository holds no copy of the specification. To read the pinned version locally, run the script below. It puts the files in `.adf-spec/`, which git ignores.

```bash
scripts/fetch-spec.sh
```

The implementation is planned as one Rust binary, `homefield`. Its gate compiles signed policy documents to Cedar and has no model in it. Agents run as prompts and skills on existing harnesses and reach the system through an MCP server in the binary. An installation starts read-only and acts only as its owner grants it authority.

## Reading order

| Order | Document | What it holds |
|---|---|---|
| 1 | [The specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework) | What an ADF must do: the thesis, the threat model, the core, the Later additions, the authority model and the references |
| 2 | [docs/implementation/architecture.md](docs/implementation/architecture.md) | How Homefield is put together: the pinned specification, the binary and its agents, the gate's policy engine |
| 3 | [docs/implementation/implementation-brief.md](docs/implementation/implementation-brief.md) | Decisions, constraints, the suggested order of work and acceptance cases |
| 4 | [docs/roadmap.md](docs/roadmap.md) | The profiles, the phases and the open design questions |
| 5 | [docs/research-program.md](docs/research-program.md) | Rules of conduct for the range, the catalog of attack-framework behaviors, the evaluation and its measures |

[experiments/cedar-probe](experiments/cedar-probe/) holds the probe that tested whether Cedar can carry the gate's decision rules, with its output.

## Contact

To reach the institute, use the [contact form](https://adaptivesystems.institute/contact/) on its site. To report a security problem, follow [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
