# Implementation brief

Version 0.3, 12 December 2026

This brief is the starting point for an implementation plan for Homefield, the reference implementation of the [agentic defensive framework specification](../spec/adf-spec.md). The specification holds the requirements, and all of them are in scope: the core in sections 1 to 14 and the appendices, and the eleven additions in section 15. The brief adds what the specification leaves to the builder: the decisions already taken, the choices still open, the constraints, a suggested order for the work, and the cases that show the work is done.

## What is built

The implementation is one Rust binary, `homefield`, together with what is built beside it: the conformance vectors, the agents' prompts and skills, the policy translators and the range.

| Component | What it does | Specification |
|---|---|---|
| Document formats | Schemas and validators for every document kind, canonical hashing, signature checks | Appendices A and B |
| The gate | Takes a request, the catalog, defaults, grants, the estate map and the rate-limit counts, and returns a decision. No model in it | Sections 7 and 8, Appendices B, C and D |
| Conformance vectors | Requests with expected decisions, and a runner any gate implementation can use. The core has its vectors, and each addition has its own | Appendix C |
| Evidence ledger | An append-only, hash-chained record of every decision, with a verifier | Section 9, A.9 |
| Estate map | A store for assets, dependencies, identities and dated facts, with reach, criticality and the derived facts that conditions read | Section 5.1, A.5, B.1 |
| Property verifier | Evaluates each declared check for each asset on a schedule and raises mechanical findings | Sections 5.2, 5.3 and 6 |
| MCP server | The one interface agents use: tools to read the map, submit findings, submit action requests and read decisions | Sections 4 and 10 |
| Readers and planners | Prompts and skills that run on existing agent harnesses and reach the system only through the MCP server | Sections 4, 6, 10 and 11 |
| Authority services | Signing and activating grants with lock checks, approvals, rate-limit counts, the pause switch, the credential broker | Section 8, Appendix C |
| Actuator adapters | Carry out typed actions on real tools, each with a credential for one approved action, with leases and undo | Sections 4, 7 and 8.4 |
| Shadow mode | Records what the system would have done and carries nothing out | Sections 10 and 12 |
| Later additions | Earned autonomy, the hold after a person's reversal, four optional grant conditions, policy layers, grants proposed by agents, dispositions, pinned tool definitions and decoys | Section 15 |
| Policy translators | Convert the shipped policies of AiSOC, kodeblue, aegis, Vigil and Wazuh-Autopilot into the specification's formats. Development-time tools | [Existing systems](existing-systems.md) |
| Range | An isolated estate built from code and a seed, with telemetry, reset and a kill switch | [Research program](research-program.md) |
| Command line and installer | Install read-only, build the map, verify properties, decide a request, sign and activate grants, verify the ledger | Section 12 |

## Decisions

### Design

1. The authority model rests on regret, with reversibility as one input. No band ships locked.
2. An automatic, visible, reversible control such as a ban on a brute-force source stays automatic under the shipped defaults.
3. Threats in scope include agent collectives that organize themselves, with or without an adversary directing them.
4. The gate is deterministic code with no model in it, and no agent can change grants, the catalog or the defaults.
5. The system installs with one command and is read-only after installation.
6. Agents run on agent harnesses that already exist. The system does not depend on one model provider and has to work with local open-weight models.
7. Grants only raise. Locks, protected targets and a reached rate limit lower, and each overrides every grant. The highest level any active grant gives applies, and no grant is more specific than another.
8. A grant has nine fields: an identifier, a state, its signers, their signatures, an expiry, a scope, action types, a level and an optional finding strength. The lease, the rate limit and the fallback belong to the action type. The approvers and their deadline belong to the defaults, by regret band. No grant carries its own, in the core or in any addition.
9. The specification has a core and eleven later additions. An addition adds a document kind or an optional field, and it leaves the meaning of every core field and the core order of evaluation as they are.

### Technology

| Decision | Detail |
|---|---|
| Language | Rust for the gate, the formats, the ledger, the estate map, the verifier and the command line. The crate and the binary are named `homefield` |
| Policy engine | Cedar (`cedar-policy` 4.15). The signed YAML documents stay the canonical form, and the gate compiles them to Cedar policies (specification, Appendix D). The [Cedar probe](../experiments/cedar-probe/) holds the evidence and a working encoding |
| Agent interface | An MCP server built into the binary with the `rmcp` crate. Agents are prompts and skills on existing harnesses |
| Python | None in the shipped system. Python is allowed for development-time tools such as the policy translators |
| Interfaces in the early milestones | A local socket and the command line. No HTTP API and no SDK |
| Core | New code. The gate, the map and the formats exist in no project in a reusable form, and the largest existing project is AGPL-licensed |
| License | Apache-2.0 for everything in the repository |

## Choices still open

A plan can proceed on the provisional answers.

| Choice | Provisional answer | Reason |
|---|---|---|
| Range platform | Containers and lightweight virtual machines on hardware the institute controls | The hardware has not been chosen |
| Harness and models for readers and planners | Any harness that speaks MCP, with one hosted model and one local open-weight model exercised in tests | Section 15.1 treats a change of model or harness settings as a change to the ADF |

## Suggested order of work

The core comes first. Within it, read-only work comes before anything that changes state. The order below is a suggestion.

1. **Formats and gate.** Schemas, hashing and signatures for every core document kind, the compiler from the signed documents to Cedar, the gate, and the core conformance vectors with their runner, written alongside the gate.
2. **Ledger.** The hash-chained record and its verifier, so that every later milestone records its decisions.
3. **Estate map and property verifier.** The specification's Map profile: the map, reach and criticality, derived facts, checks per asset, mechanical findings.
4. **Agent interface and install.** The MCP server over a local socket, the command line, and a one-command install that creates read credentials only.
5. **Shadow mode.** Readers and a planner as prompts and skills on an existing harness. Requests go to the gate, decisions go to the ledger, and nothing is executed.
6. **Policy translators.** The five projects' shipped policies in the core formats, used as conformance vectors. What a project expresses only through an addition is translated when that addition is built.
7. **Range.** The isolated estate, with its safety rules tested. No attack framework runs until they pass.

State-changing work follows in the order of the specification's profiles: fixes prepared for approval (Harden), low-regret actions under the defaults with leases, rate limits and the credential broker (Hold), then actions under named grants or approval, eviction and restoration (Respond).

### Later additions

Each item in section 15 of the specification is a late milestone of its own. Each depends on the core, and no core milestone depends on one.

| Addition | Core parts it builds on |
|---|---|
| 15.1 Earned autonomy | Shadow mode, locks, pausing a grant |
| 15.2 Hold after a person's reversal | Locks, leases |
| 15.3 Conditions of time, 15.4 Request origin, 15.5 Confidence floor | Grant matching in the gate |
| 15.6 Intruder position | Grant matching, locks, finding classes |
| 15.7 Policy layers | Signers, locks, protected rules |
| 15.8 Grants proposed by agents | The MCP server, grant states |
| 15.9 Dispositions | The action catalog |
| 15.10 Pinned tool definitions | Actuator adapters |
| 15.11 Decoys | The estate map, the action catalog, findings |

The measurement work in the research program builds on the core and on these. Two Cedar items also come late:

- Proving locks with Cedar's symbolic analysis (`cedar-policy-symcc` 0.9, which needs the cvc5 solver): that a lock cannot be skipped and that no grant exceeds it. It has not been run.
- Generating the schema for action requests from the MCP tool descriptions of actuator adapters, with the crates in `cedar-policy/cedar-for-agents`.

## Constraints

- **The gate.** It is a pure function of its inputs. It makes no network call, loads no model, and returns the stricter outcome whenever an input cannot be read (Appendix B.6). Entities and requests are loaded against the schema on every request, and any evaluation error gives the stricter outcome. Cedar skips a policy that raises an error, a forbid included, so the gate reads the engine's diagnostics on every call. In a compiled forbid the level test comes before the organization's condition, so a condition that fails makes the forbid apply at the levels it rules out and at no others. Cedar's strict validation rejects a condition that reads an optional fact without a `has` test, so the compiler wraps each condition, unchanged, in a test for the facts it reads: a grant's permit applies only when they are present, and a forbid applies when one is missing. The form `if resource has fact then (condition) else true` passes strict validation.
- **Core and additions.** A build with every addition absent passes the core conformance vectors. Supporting an addition changes the decision of no core vector. A document that uses a field from an addition the build does not support is treated as unreadable (Appendix B.6).
- **Property-based tests.** They cover the rules of Appendix B.3: adding a grant never lowers a level, adding a lock or a protection or reaching a rate limit never raises one, and the result does not depend on the order of the grants.
- **Compiled policy.** The signed YAML documents are the canonical form. The compiled Cedar set is derived from them and never edited by hand. Every decision records its digest, and a grant becomes active only when the compiled set passes the lock checks of Appendix C.
- **Agents.** An agent reaches the system only through MCP tools. A reader's only output is a schema-valid finding. A reader cannot set a finding's strength or the producers of its class; the gate derives the first and the catalog fixes the second. Text from untrusted sources reaches people by reference and never enters a planner's instructions. No agent holds a credential that changes the estate.
- **Records.** Every decision is written to the ledger before anything else happens. Each record carries the model, the harness version and a digest of the harness settings.
- **The range.** The rules of conduct in the research program apply from the first commit: owned targets, isolation enforced in code, a watched boundary, a tested kill switch, synthetic data, reset between runs.
- **Secrets.** No credential enters the repository. The installer creates read credentials only.
- **Third-party projects.** The five existing projects are test subjects. Their code is read for behavior, and AGPL-licensed code is never copied into this codebase. They run only inside the range, as external processes. Any difference between a project's documentation and its code is recorded privately and goes to its maintainers before anything is published.
- **Outward actions.** A person at the institute decides every release, every announcement and every contact with a third party. No agent working on the code does.
- **Prose.** Documentation follows the institute's writing guide: concrete claims, plain verbs and no filler.

## How to tell it is done

1. **Formats.** Every example in Appendix A validates. Malformed documents are rejected with a reason. The hash of each example is identical across two independent runs and matches a published value.
2. **Gate.** Every core conformance vector returns its expected decision in a build with every addition absent. The vectors include at least these cases:
   - a ban on a brute-force source runs without approval and ends at the action type's lease;
   - a credential found in public is revoked without approval on a mechanical finding when nothing critical depends on it, and goes to a person when something does;
   - the same revocation on a corroborated finding goes to a person, because a revocation has no lease;
   - isolating a workstation runs on the action type's lease with a corroborated finding and goes to a person with one source;
   - isolating a critical host needs approval;
   - rebuilding a host needs approval unless a grant two people signed gives A3, and a grant one person signed does not apply in the high band;
   - a lock stops a grant from raising a level;
   - with two grants covering a request, the higher level applies whatever their order, and the decision names both;
   - a reached rate limit lowers the level to A1, whichever grant would have allowed the request;
   - the pause switch returns A0, and lifting it releases nothing;
   - a request at A1 names the approvers, the count and the deadline the defaults give for its band;
   - an approval request that nobody answers expires, and the system requests the action type's fallback once;
   - an unreadable input gives the stricter outcome, for each row of Appendix B.6;
   - a protection whose condition reads a missing fact caps the request at A1;
   - facts that do not conform to the schema are refused;
   - an expired or unsigned grant is ignored;
   - a policy set that fails a lock check is not put in force, and the grant stays proposed;
   - each decision carries the digest of the compiled policy set, and the digest changes when a signed document changes;
   - an approval whose hash does not match the request is refused, and so is an approval by the requester;
   - a decision presented after its validity window is refused;
   - at lease expiry, an undo is skipped when a person has changed the target's state.
3. **Translations.** Each of the five projects' shipped policies exists in the specification's formats. For a shared set of requests, the gate's decision under the translated policy is compared with the project's own decision, and every difference is explained.
4. **Map.** On the range the system lists every asset the range definition contains, verifies at least ten properties, and raises a mechanical finding for each violated one. A snapshot of the range before and after shows no change.
5. **Shadow mode.** Readers and the planner run against range telemetry on one hosted and one local model. Every request reaches the gate and the ledger, and nothing is executed.
6. **Ledger.** Altering or removing any record makes verification fail.
7. **Install.** One command produces a working read-only deployment on the range, and a test confirms that no credential it created can change state.
8. **Range.** The kill switch stops every workload and revokes every range credential. A test confirms no route leaves the range. Two builds from one seed are identical.
9. **Agent interface.** A reader's tool accepts schema-valid findings and nothing else. A planner's tools return no raw untrusted text.
10. **Hold.** An action ends at its type's lease and the record shows it. A reached rate limit pages a person. The credential issued for an action works for that action on that target and stops working within minutes. Revoking the system's access leaves the estate running, and each action in force follows its declared on-failure behavior.
11. **Harden and Respond.** A prepared fix reaches a person with its evidence and its undo, and nothing merges without approval. A high-band action runs only under a grant two people signed or with an approval. Eviction is followed by a check that the foothold has not returned.
12. **Later additions.** Each addition has its own vectors, and adding or removing it leaves every core vector's decision unchanged. The cases include at least these:
    - a promotion is recorded with the decisions compared, the agreement rate, and the model and harness in force, and a change of model, harness version or harness settings puts the lock back on the affected action types;
    - a person's reversal adds a lock on that action type and target at A1 for the set period, and the lock ends at its expiry;
    - a grant with a condition of time, an origin, a confidence floor or a position applies only when its test holds, and does not apply when the gate cannot evaluate the test;
    - a grant signed by a layer's signers applies only inside the layer's scope, and no layer loosens what it inherits;
    - a grant proposal changes no decision;
    - every suppression and allow-list entry carries an expiry;
    - a tool whose definition changes is withdrawn until a person signs a new pin;
    - every decoy is in the estate map, the system's own agents skip it, and nothing placed runs on or connects into a system the organization does not own.
