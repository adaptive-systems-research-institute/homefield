# Homefield: an agentic defensive framework (ADF)

An agentic defensive framework is a system of coordinated agents that keeps declared security properties true across an organization's systems, under authority its owners granted in advance. Homefield is the Adaptive Systems Research Institute's reference specification for that category and the implementation being built from it.

The name comes from the thesis. Attack frameworks give an intruder many agents working in parallel at machine speed, and a defender who answers in kind breaks its own services. The defender's advantages come from defending home ground: it knows the estate, it can prepare before any attack, it writes what an intruding agent reads, and it issues every credential. Homefield puts those advantages to work, with a deterministic gate that decides what a defensive agent may do without asking a person.

## Status

Homefield is a draft specification, version 0.1. Nothing is implemented. The repository holds the specification, the documents behind it and one experiment that tested the planned policy engine.

The implementation is planned as one Rust binary, `homefield`. Its gate compiles signed policy documents to Cedar and has no model in it. Agents run as prompts and skills on existing harnesses and reach the system through an MCP server in the binary. An installation starts read-only and acts only as an organization grants it authority.

## Reading order

| Order | Document | What it holds |
|---|---|---|
| 1 | [docs/thesis.md](docs/thesis.md) | The argument: the defender as the side that cannot win a symmetric fight, the six home-side advantages, the evidence for each and the objections |
| 2 | [docs/threat-model.md](docs/threat-model.md) | What an ADF defends against: who sets agents in motion, how they coordinate, how much a person directs them |
| 3 | [spec/adf-spec.md](spec/adf-spec.md) | The reference specification: architecture, security properties, typed actions, regret bands, grants, the gate, evidence records, document formats and conformance, in a core and eleven later additions |
| 4 | [docs/authority-model.md](docs/authority-model.md) | Why regret governs what an agent may do alone, with reversibility as one input, and the worked cases |
| 5 | [docs/existing-systems.md](docs/existing-systems.md) | Five open-source defensive agent systems read from source and mapped onto the specification |
| 6 | [docs/research-program.md](docs/research-program.md) | Rules of conduct for the range, the catalog of attack-framework behaviors, the evaluation and its measures |
| 7 | [docs/roadmap.md](docs/roadmap.md) | The profiles, the phases and the open design questions |
| 8 | [docs/implementation-brief.md](docs/implementation-brief.md) | Decisions, constraints, the suggested order of work and acceptance cases for the implementation |
| 9 | [docs/references.md](docs/references.md) | Every source the documents rely on, the claims taken from each, and how each was checked |

[experiments/cedar-probe](experiments/cedar-probe/) holds the probe that tested whether Cedar can carry the gate's decision rules, with its output.

## Contact

To reach the institute, use the [contact form](https://adaptivesystems.institute/contact/) on its site. To report a security problem, follow [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
