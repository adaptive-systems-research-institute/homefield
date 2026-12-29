# Architecture

Version 0.1, 12 December 2026

Homefield is an implementation, in development, of the [Agentic Defensive Framework specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework). The specification says what an ADF must do and names no language or engine. This document says how Homefield does it. The [implementation brief](implementation-brief.md) holds the decisions, the constraints, the order of work and the acceptance cases.

The binary, the gate, the ledger, the estate map, the property verifier and the MCP server described here are built. The [host defender](host-defender.md) uses the actuator layer on one Linux host. The other adapters run only against test fixtures. [What works today](../status.md) separates the two.

## The specification Homefield implements

Homefield implements one version of the specification. [`adf-spec.toml`](../../adf-spec.toml), at the root of this repository, records it: the specification's repository, the version and the commit that holds it.

This repository holds no copy of the specification. `scripts/fetch-spec.sh` reads the pin and puts that commit's files in `.adf-spec/`, a folder git ignores:

```bash
scripts/fetch-spec.sh
```

| Path | Holds |
|---|---|
| `.adf-spec/spec/core.md` | The core: the requirements every build meets |
| `.adf-spec/spec/later.md` | The twelve Later additions |
| `.adf-spec/spec/conformance/` | The conformance vectors and the list of cases that have none yet |
| `.adf-spec/docs/` | The thesis, the threat model, the authority model, the reading of existing systems and the references |

The conformance runner reads its vectors from `.adf-spec/spec/conformance/`, so a build is tested against the version it pins.

Two settings change what the script fetches. `ADF_SPEC_SOURCE` names a local clone of the specification to fetch from, with no network. `ADF_SPEC_COMMIT` names a commit other than the pinned one, for trying a proposed change.

### When the implementation finds a problem in the specification

1. The problem is reported as an issue in the specification's repository. Until it is settled, Homefield builds to the pinned text as written.
2. The change is proposed there as a pull request, with the conformance vector that shows the problem. It can be tried against Homefield first, from a local clone of the specification.
3. An accepted change gets an entry in the specification's changelog and, when it is released, a new version.
4. Homefield moves its pin in one commit: `adf-spec.toml` names the new version and commit, and the same change makes the gate pass that version's vectors. Homefield carries no patched copy of the specification at any step.

## The shape of the system

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/overview-dark.png">
  <img alt="An inventory file feeds the estate map, which supplies facts to property checks and to the gate. Agents send requests through a local MCP socket. The host defender follows the SSH log of one Linux host and sends requests too. The owner signs policy and approvals. The gate records every decision in a signed ledger. Allowed actions reach that one Linux host. Actuators for other systems are tested on fixtures only." src="../diagrams/overview-light.png">
</picture>

Homefield is one Rust binary, `homefield`. It holds the document formats, the gate, the evidence ledger, the estate map and the property verifier, with a command line and an installer.

The host defender runs in the same binary. Its rules are fixed code, and it asks the gate as any agent does. Agents run outside the binary. Readers and planners are prompts and skills on an existing agent harness. They reach the system through the [local MCP socket](mcp.md) built into the binary with the `rmcp` crate. A reader's tool accepts schema-valid findings. A planner's tools accept action requests and return decisions. No agent holds a credential that changes the estate.

| Plane in the specification | In Homefield |
|---|---|
| Knowledge | The estate map, the property registry, the findings and the hash-chained ledger, in the binary |
| Sensing | Read-only connectors, the property verifier and the host defender's SSH log rules, in the binary |
| Reasoning | Prompts and skills on an existing harness, through the MCP server |
| Authority | The gate, the action catalog, the grants, approvals, the credential broker and the pause switch, in the binary, with no model |
| Actuation | Adapters that carry out one typed action each, with a credential the broker issues for that action |

### Tool pins

With `l10` enabled, a tool-backed actuator supplies its executing instance's
current definition through `LocalEstate::tool_definition`. The registered
operation verb identifies the tool. The adapter must resolve the definition and
the call to the same instance under the issuer lock. The owner signs the
`tool_pin` over the reviewed definition hash, and `LocalIssuer::load_tool_pin`
checks the signatures, prior version, policy locks and definition before
activation. It takes the same lock witnesses as other policy changes. `load_pinned_tool` checks an existing version on tool load.

The issuer checks the definition before capability issuance and again before
applying the effect. It records the signed pin hash and definition hash with
the dispatch claim. Use `homefield tool-review <dir> <adapter-id> <tool>` to see
which definition fields changed. A replacement supplies the preceding pin hash
in `replaces` and requires a new decision. For A1, the approval question must
also follow activation of the replacement. When the preceding version's local
state is unreadable, the issuer keeps that version unavailable and stages a
separate state file after validating the signed successor. Vigil binds approval
to the call arguments and tool definition hash. Homefield binds the request and
approval to their ledger decision and checks the signed pin version at execution.

## The gate's policy engine

The specification's signed YAML documents are the canonical form of policy, and an implementation may evaluate them with any engine that passes the conformance vectors. Homefield's gate compiles them to policies in the Cedar language and evaluates those with the `cedar-policy` library, version 4.15.

| In the signed documents | In the compiled set |
|---|---|
| A default cell | A permit conditioned on band, strength and level |
| An active grant | A permit for the grant's action types, conditioned on its scope, its strength requirement, the level and the highest band it reaches. An annotation carries the grant's identifier |
| A lock, a protected rule, a reached rate limit, the rule for an action with nothing to end at expiry | A forbid on the levels it rules out |

### How the encoding works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/policy-to-cedar-dark.png">
  <img alt="Signed documents are checked, compiled to Cedar permits and forbids, and evaluated. In the example a default permits up to A2, a grant permits up to A3 and a protected target forbids A3 and A2, so the result is A1, ask the owner." src="../diagrams/policy-to-cedar-light.png">
</picture>

1. **Allow or deny.** Cedar answers allow or deny for one request. The gate puts an autonomy level in the request context and asks about A3, A2 and A1 in turn. The first allow is the level, and three denials mean A0. A forbid overrides every permit, which is what makes a lock a ceiling.
2. **Signatures come first.** The gate checks signatures before it compiles anything. A document with fewer valid signatures than the defaults ask for never reaches the compiled set.
3. **State stays in gate code.** The gate keeps the state of each grant, the restrictions in force, the rate-limit counts, leases at expiry and approvals. Their state enters each request as context: whether the action type's rate limit has been reached, and whether the action has anything to end at expiry.
4. **Conditions pass through.** Cedar evaluates the signed expression in its original order. The condition compiler adds presence guards to a temporary policy for strict type checking. The target snapshot contains fresh values, so a signed `has` test returns false for a missing or stale fact. If Cedar attempts a value read and fails, the gate applies the outcome for that condition's use (core, Appendix B.1). A call such as `resource.address.isInRange(ip("10.0.0.0/8"))` tests an address block.
5. **Errors.** Cedar skips a policy whose evaluation raises an error, and it skips a forbid like any other. In the probe, a protection on a domain controller was skipped when the asset's criticality was missing and no schema was applied, and the isolation was allowed at A2. The gate therefore loads entities and builds every request against the schema, always, reads every error in the engine's diagnostics, and applies the outcome the core's Appendix B.6 gives for the policy that failed: a forbid counts as applying and a permit as absent. When it cannot tell which policy failed, it refuses the request.
6. **Digest.** Every decision records a SHA-256 digest of the compiled set beside the digest of the signed documents, so a reviewer can tell which rules the engine evaluated.

### What the probe showed

The [Cedar probe](../../experiments/cedar-probe/) encodes the shipped defaults, two protected targets, a rate limit, the rule for an action with nothing to end at expiry, a grant that says `highest_band: high`, the same grant without it, and one lock. All twelve of its decisions matched the specification, and the policy set passed Cedar's strict validation against the schema. It did not test signatures, approvals or leases at expiry.

### What the symbolic check showed

The [Cedar locks experiment](../../experiments/cedar-locks/) used Cedar's symbolic analysis (`cedar-policy-symcc` 0.9.1 with the cvc5 solver) on one lock in the defaults and one in an active restriction. For the fixed action, asset and facts it projects, the solver found no request that gets past either lock, and it found one as soon as the lock was removed. The result does not cover other action types, missing or stale facts, or the optional features.

## Work considered for the actuator layer

| Work | What it provides | Possible use |
|---|---|---|
| `cedar-policy/cedar-for-agents` | Crates that generate a Cedar schema from an MCP server's tool descriptions | Deriving the schema for action requests from the tools an adapter exposes |
