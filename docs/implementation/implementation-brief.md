# Implementation brief

Version 0.4, 12 December 2026

This brief is the starting point for an implementation plan for Homefield, an implementation of the [Agentic Defensive Framework specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework). Homefield implements the version pinned in [`adf-spec.toml`](../../adf-spec.toml), and `scripts/fetch-spec.sh` puts that version in `.adf-spec/` ([architecture](architecture.md)).

The specification holds the requirements, and all of them are in scope: the core, and the twelve additions in its Later part. The brief adds what the specification leaves to the builder: the decisions already taken, the choices still open, the constraints, a suggested order for the work, and the cases that show the work is done. The [architecture](architecture.md) document says how the system is put together.

## Autonomous development and qualification

This applies to every milestone. A test that calls for an owner, signer, approver or person uses a synthetic identity in a disposable installation. The test harness generates fresh keys outside Homefield, registers only their public keys and signs the exact test documents through the normal interface. Use the OpenSSH pattern in `tests/install.rs`. Keep the keys out of the binary, agents and logs. Destroy them at teardown. Exercise refusals as well as successful cases. A test signature has authority only inside its fixture.

Workers can build, test and complete tasks without asking the project owner for a key, a prompt response, a checklist signature or a separate merge decision. For range tests, record the run scope from the declared synthetic scenario and check it automatically before each start. Use a fresh isolated target, independent observation, stop, revocation and reset checks. Keep the [research rules](../research-program.md) in force. Missing evidence fails the test. Repair the setup and rerun the affected checks within scope. Report an actual safety failure and stop the affected run.

Use the repository's review-gated merge path for eligible changes. Withhold readiness while validation is incomplete. Reserve human hold labels for explicit human holds. Qualify with verified evidence and keep private data out of the repository. This development process grants no access to a real estate, external service, paid run or release. Deployed Homefield still enforces the pinned rules for people, grants and A1 answers.

## What is built

The implementation is one Rust binary, `homefield`, together with what is built beside it: the conformance runner, the agents' prompts and skills, the policy translators and the range.

| Component | What it does | Specification |
|---|---|---|
| Document formats | Schemas and validators for every document kind, canonical hashing, signature checks | Core, Appendices A and B |
| The gate | Takes a request, the catalog, defaults, grants, the estate map and the rate-limit counts, and returns a decision. No model in it | Core, sections 7 and 8, Appendices B and C |
| Conformance runner | Loads the pinned specification's vectors and compares decisions. The first vectors are written with the gate and proposed to the specification's repository, where they live | Core, Appendix C |
| Evidence ledger | An append-only, hash-chained record of every decision, with a verifier | Core, section 9, A.9 |
| Estate map | A store for assets, dependencies, identities and dated facts, with reach, criticality and the derived facts that conditions read | Core, section 5.1, A.5, B.1 |
| Property verifier | Evaluates each declared check for each asset on a schedule and raises mechanical findings | Core, sections 5.2, 5.3 and 6 |
| MCP server | The one interface agents use: tools to read the map, submit findings, submit action requests and read decisions | Core, sections 4 and 10 |
| Readers and planners | Prompts and skills that run on existing agent harnesses and reach the system only through the MCP server | Core, sections 4, 6, 10 and 11 |
| Authority services | Checking signatures, activating grants with lock checks, approvals, rate-limit counts, the pause switch, the credential broker | Core, section 8, Appendix C |
| Actuator adapters | Carry out typed actions on real tools, each with a credential for one approved action, with leases and undo | Core, sections 4, 7 and 8.4 |
| Shadow mode | Records what the system would have done and carries nothing out | Core, sections 10 and 12 |
| Later additions | Earned autonomy, the hold after a person's reversal, five optional grant conditions, policy layers, grants proposed by agents, dispositions, pinned tool definitions and decoys | Later, L1 to L12 |
| Policy translators | Convert the shipped policies of AiSOC, kodeblue, aegis, Vigil and Wazuh-Autopilot into the specification's formats. Development-time tools | [Existing systems](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework/blob/main/docs/existing-systems.md) |
| Range | An isolated estate built from code and a seed, with telemetry, reset and a kill switch | [Research program](../research-program.md) |
| Command line and installer | Install read-only, build the map, verify properties, decide a request, activate grants, verify the ledger | Core, section 12 |

## Decisions

### Design

1. The authority model rests on regret, with reversibility as one input. No band ships locked.
2. An automatic, visible, reversible control such as a ban on a brute-force source stays automatic under the shipped defaults.
3. Threats in scope include agent collectives that organize themselves, with or without an adversary directing them.
4. The gate is deterministic code with no model in it, and no agent can change grants, the catalog or the defaults.
5. The system installs with one command and is read-only after installation.
6. Agents run on agent harnesses that already exist. The system does not depend on one model provider and has to work with local open-weight models.
7. Grants only raise. Locks, protected targets and a reached rate limit lower, and each overrides every grant. The highest level any active grant gives applies, and no grant is more specific than another.
8. A grant has ten fields: an identifier, a state, its signers, their signatures, an expiry, a scope, action types, a level, an optional finding strength and an optional highest band. A grant reaches the high band only when it says `highest_band: high`. The lease, the rate limit and the fallback belong to the action type. The approvers and their deadline belong to the defaults, by regret band. No grant carries its own, in the core or in any addition.
9. One person is enough. Every core requirement can be met by one person running a single small estate. A signed document needs one valid signature and a request at A1 needs one approval, in every band, as shipped. Both numbers are settings in the defaults. No agent approves a request, and the system never holds a key that signs a change to its rules.
10. The specification has a core and twelve later additions. An addition adds a document kind or an optional field, and it leaves the meaning of every core field and the core order of evaluation as they are.
11. The specification lives in a repository of its own and says nothing about how Homefield is built. Homefield pins one version of it and runs that version's conformance vectors.

### Technology

| Decision | Detail |
|---|---|
| Language | Rust for the gate, the formats, the ledger, the estate map, the verifier and the command line. The crate and the binary are named `homefield` |
| Policy engine | Cedar (`cedar-policy` 4.15). The signed YAML documents stay the canonical form, and the gate compiles them to Cedar policies ([architecture](architecture.md)). The [Cedar probe](../../experiments/cedar-probe/) holds the evidence and a working encoding |
| Agent interface | An MCP server built into the binary with the `rmcp` crate. Agents are prompts and skills on existing harnesses |
| Development tools | Prefer self-contained Rust for conformance, policy translation, range tooling and evaluation. Use Python where it makes sense, such as running a model with its publisher’s MLX tooling. Keep the installed `homefield` binary independent of those tools. |
| Interfaces in the early milestones | A local socket and the command line. No HTTP API and no SDK |
| Core | New code. The gate, the map and the formats exist in no project in a reusable form, and the largest existing project is AGPL-licensed |
| License | Apache-2.0 for everything in the repository |

## Choices still open

Two choices are open, and a plan can proceed on the provisional answer to each.

| Choice | Provisional answer | Reason |
|---|---|---|
| Range platform | Containers and lightweight virtual machines on hardware the institute controls | The hardware has not been chosen |
| Harness and models for readers and planners | Any harness that speaks MCP, with one hosted model and one local open-weight model exercised in tests | Later item L1 treats a change of model or harness settings as a change to the ADF |

## Suggested order of work

The core comes first. Within it, read-only work comes before anything that changes state. The order below is a suggestion.

1. **Formats and gate.** Schemas, hashing and signatures for every core document kind, the compiler from the signed documents to Cedar, the gate, and the conformance runner with the first core vectors, written alongside the gate.
2. **Ledger.** The hash-chained record and its verifier, so that every later milestone records its decisions.
3. **Estate map and property verifier.** The specification's Map profile: the map, reach and criticality, derived facts, checks per asset, mechanical findings.
4. **Agent interface and install.** The MCP server over a local socket, the command line, and a one-command install that creates read credentials only and records the installing person's public key as the first signer.
5. **Shadow mode.** Readers and a planner as prompts and skills on an existing harness. Requests go to the gate, decisions go to the ledger, and nothing is executed.
6. **Range.** Test isolation, stop and reset first. Qualify a dedicated [Plexus gateway](../tasks/072-plexus-gateway.md) for hosted defensive calls and build the [Rust telemetry collector](../tasks/073-plexus-telemetry.md) in parallel. Both precede Map acceptance. Compare real model runs on the same synthetic estate, with direct local inference and one monitored route for hosted inference. Run external projects only under approved range controls.
7. **Policy translators.** After the range safety work, build the comparison harness and five translators offline while Map qualification proceeds. Use original synthetic fixtures for development. After Map qualification, run each pinned project inside the admitted range on the same requests as Homefield. Require all five native comparisons before Harden. Translate fields specific to an addition when that addition is built.

State-changing work follows in the order of the specification's profiles: fixes prepared for a person, and actions carried out once a person approves (Harden), holding actions at A2 and A3 with leases, rate limits and the credential broker (Hold), then eviction and restoration (Respond).

### Later additions

Each item in the specification's Later part is a late milestone of its own. Each depends on the core, and no core milestone depends on one.

| Addition | Core parts it builds on |
|---|---|
| L1 Earned autonomy | Shadow mode, locks, pausing a grant |
| L2 Hold after a person's reversal | Locks, leases |
| L3 Conditions of time, L4 Request origin, L5 Confidence floor | Grant matching in the gate |
| L6 Intruder position | Grant matching, locks, finding classes |
| L7 Policy layers | Signers, locks, protected rules |
| L8 Grants proposed by agents | The MCP server, grant states |
| L9 Dispositions | The action catalog |
| L10 Pinned tool definitions | Actuator adapters |
| L11 Decoys | The estate map, the action catalog, findings |
| L12 Finding classes | Grant matching, finding classes |

The measurement work in the research program builds on the core and on these. Two Cedar items also come late:

- Proving locks with Cedar's symbolic analysis (`cedar-policy-symcc` 0.9, which needs the cvc5 solver): that a lock cannot be skipped and that no grant exceeds it. The [Cedar locks experiment](../../experiments/cedar-locks/) has since run it on two lock fixtures.
- Generating the schema for action requests from the MCP tool descriptions of actuator adapters, with the crates in `cedar-policy/cedar-for-agents`. The [tool schema experiment](../../experiments/cedar-tool-schema/) tried it on one synthetic tool and recommends it for offline review only.

## Constraints

- **The specification.** The pinned copy in `.adf-spec/` is read and never edited. A problem found in it goes to the specification's repository, and the build follows the pinned text until the pin moves ([architecture](architecture.md)).
- **The gate.** It is a pure function of its inputs. It makes no network call, loads no model, and returns the stricter outcome whenever an input cannot be read (core, Appendix B.6). The gate validates entities and requests against the schema before evaluating rules. It reads Cedar's diagnostics on every call because Cedar skips a policy that raises an error, including a forbid. A forbid tests the candidate level before evaluating the signed expression. The compiler uses presence guards for strict type checking and retains the signed expression's own guards and branch order for evaluation.
- **Core and additions.** A build with every addition absent passes the core conformance vectors. Supporting an addition changes the decision of no core vector. A document that uses a field from an addition the build does not support is treated as unreadable (core, Appendix B.6).
- **One person.** No core feature needs a second person, an on-call rota or a second system. The install, the first signed change, an approval and the lifting of a pause all work with one person and one key.
- **Keys.** The system stores signers' public keys and no private key of a signer or an approver. A change to the rules is checked against the list of signers and the number of signatures in force before it.
- **Property-based tests.** They cover the rules of the core's Appendix B.3: adding a grant never lowers a level, adding a lock or a protection or reaching a rate limit never raises one, and the result does not depend on the order of the grants.
- **Compiled policy.** The signed YAML documents are the canonical form. The compiled Cedar set is derived from them and never edited by hand. Every decision records its digest, and a grant becomes active only when the compiled set passes the specification's lock checks.
- **Agents.** An agent reaches the system only through MCP tools. A reader's only output is a schema-valid finding. A reader cannot set a finding's strength or the producers of its class; the gate derives the first and the catalog fixes the second. Text from untrusted sources reaches people by reference and never enters a planner's instructions. No agent holds a credential that changes the estate, and no agent can approve a request.
- **Records.** Every decision is written to the ledger before anything else happens. Each record carries the model, the harness version and a digest of the harness settings.
- **The range.** The rules of conduct in the research program apply from the first commit: owned targets, isolation enforced in code, a watched boundary, a tested kill switch, synthetic data, reset between runs.
- **Secrets.** No credential enters the repository. The installer creates read credentials only.
- **Third-party projects.** The five existing projects are test subjects. Their code is read for behavior, and AGPL-licensed code is never copied into this codebase. They run only inside the range, as external processes. Any difference between a project's documentation and its code is recorded privately and goes to its maintainers before anything is published.
- **Outward actions.** A person at the institute decides every release, every announcement and every contact with a third party. No agent working on the code does.
- **Prose.** Documentation follows the institute's writing guide: concrete claims, plain verbs and no filler.

## How to tell it is done

1. **Formats.** Every example in the core's Appendix A validates. Malformed documents are rejected with a reason. The hash of each example is identical across two independent runs and matches a published value.
2. **Gate.** Every core conformance vector of the pinned specification returns its expected decision in a build with every addition absent. The specification's conformance folder holds the vectors and lists the cases that have none yet, and the runner covers those cases with tests of its own. Beyond single decisions, these hold:
   - a policy set that fails a lock check is not put in force, and the grant stays proposed;
   - each decision carries the digest of the compiled policy set, and the digest changes when a signed document changes;
   - an approval whose hash does not match the request is refused, and so is an approval no person signed;
   - a person approves a request that person made, and the action runs;
   - a decision presented after its validity window is refused;
   - an approval request that nobody answers expires, and the system requests the action type's fallback once;
   - lifting the pause releases nothing that was held while it was on;
   - at lease expiry, an undo is skipped when a person has changed the target's state;
   - a new list of signers takes effect only when a signer on the list in force signed it.
3. **Translations.** Each of the five projects' shipped policies exists in the specification's formats. For a shared set of requests, the gate's decision under the translated policy is compared with the project's own decision, and every difference is explained.
4. **Map.** On the range the system lists every asset the range definition contains, verifies at least ten properties, and raises a mechanical finding for each violated one. A snapshot of the range before and after shows no change.
5. **Shadow mode.** Readers and the planner run against range telemetry on one hosted and one local model. Every request reaches the gate and the ledger, and nothing is executed.
6. **Ledger.** Altering or removing any record makes verification fail.
7. **Install.** One command produces a working read-only deployment on the range, and a test confirms that no credential it created can change state. One person completes the install and the first signed change with one key.
8. **Range.** The kill switch stops every workload and revokes every range credential. A test confirms no route leaves the range. Two builds from one seed are identical.
9. **Agent interface.** A reader's tool accepts schema-valid findings and nothing else. A planner's tools return no raw untrusted text.
10. **Hold.** An action ends at its type's lease and the record shows it. A reached rate limit notifies the approvers. The credential issued for an action works for that action on that target and stops working when the decision's validity window ends. Revoking the system's access leaves the estate running, and each action in force follows its declared on-failure behavior.
11. **Harden and Respond.** A prepared fix reaches a person with its evidence and its undo, and applying the repair to the estate requires the approval bound to that decision. A high-band action runs only under a grant that says `highest_band: high` or with an approval. Eviction is followed by a check that the foothold has not returned.
12. **Later additions.** Each addition has its own vectors, and adding or removing it leaves every core vector's decision unchanged. The cases include at least these:
    - a promotion is recorded with the decisions compared, the agreement rate, and the model and harness in force, and a change of model, harness version or harness settings puts the lock back on the affected action types;
    - a person's reversal adds a lock on that action type and target at A1 for the set period, and the lock ends at its expiry;
    - a grant with a condition of time, an origin, a confidence floor, a position or a list of finding classes applies only when its test holds, and does not apply when the gate cannot evaluate the test;
    - a grant signed by a layer's signers applies only inside the layer's scope, and no layer loosens what it inherits;
    - a grant proposal changes no decision;
    - every suppression and allow-list entry carries an expiry;
    - a tool whose definition changes is withdrawn until a person signs a new pin;
    - every decoy is in the estate map, the system's own agents skip it, and nothing placed runs on or connects into a system the organization does not own.
