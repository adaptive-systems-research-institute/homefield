# Homefield documentation

## Use it

- [What works today](status.md)
- [First run with one owner](implementation/first-run.md)
- [Command reference](cli.md)
- [Defend a Linux host](implementation/host-defender.md)
- [Look up exploited vulnerabilities](implementation/threat-graph.md)
- [Optional features](features.md)
- [Agents over MCP](implementation/mcp.md), and the [reader and planner prompts](../agents/README.md)
- [Sign a document with OpenSSH](implementation/external-signing.md)
- [Verify a ledger and keep a copy](implementation/ledger-verification.md)
- [Report the core measures](implementation/core-measures.md)
- [The sample properties](../examples/properties/README.md)

## Understand it

- [Architecture overview](architecture.md): one request from finding to ledger
- [Design](implementation/architecture.md): the specification pin, the binary and the Cedar encoding
- [Document schemas](../schemas/core/README.md)
- [Policy translations](../tools/translators/README.md): five existing projects' policies compared with Homefield's gate
- The [ADF specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework)

The [diagrams](diagrams/) are SVG files. After editing one, run `node scripts/render-diagrams.mjs` to export its PNGs.

## Test it

- [Core qualification](implementation/core-qualification.md)
- [Combined conformance](implementation/combined-conformance.md): the 26 feature configurations
- [Range controls](../tools/range/README.md)
- [Harden](implementation/harden-profile.md) and [decoy](implementation/l11-decoys.md) range reports

## Plans and research

- [Roadmap](roadmap.md) and [research program](research-program.md), written on 12 December 2026 before the build
- [Evidence review structure](research/qualification-review.md)

## Build history

These record how the first version was planned and built. They are not needed to use Homefield.

- [Implementation brief](implementation/implementation-brief.md) and [core and additions decision](decisions/0001-core-and-additions.md)
- [Milestones](tasks/milestones.md), the 73 task files and the [acceptance map](tasks/coverage.md)
- [Generated history by area](build-history/)
