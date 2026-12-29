# Roadmap

Version 0.1, 12 December 2026

## What this is

Agentic offensive frameworks (AOFs) let one operator run long, parallel, tool-using attacks from a single install. The defensive counterpart has no shared name. Several open-source projects built during 2026 fit the description, each with its own scheme for what agents may do, and none has published a test against an AOF. This work, by the Adaptive Systems Research Institute, names the category, specifies it, builds what is missing and measures the result:

1. **A category.** "Agentic defensive framework" (ADF) names a system of coordinated agents that keeps declared security properties true on an estate, under authority the organization granted in advance.
2. **A reference specification.** [An open document](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework) that says what an ADF must do, centered on what an agent may do without asking. A 2024 paper commissioned by the UK NCSC named "some permissions specification" for autonomous defensive agents as a vital enabler and an open area of research. The existing projects each define their own.
3. **A working system.** Homefield, an implementation that installs with one command and starts read-only. It reuses existing open work wherever that already meets the specification.
4. **Evidence.** A range, a catalog of AOF behaviors and paired tests that show whether the system holds.

Four gaps in what exists today define the work. [Existing systems](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework/blob/main/docs/existing-systems.md) gives the reading of source behind them.

1. **No shared authority format.** Each project has its own schema: Python contracts, TOML keys, a Rego program, a stored row, a JSON object. Nothing is portable between them. The five agree on eight design points and differ on whether the highest class of action can ever be automatic, which the specification leaves to each organization through locks.
2. **Two halves that do not meet.** No project joins the vulnerability loop (mapping the estate, finding and fixing weaknesses) with the operations loop (detecting, isolating, evicting, restoring) under one authority model.
3. **Deception is nearly absent.** One pre-release project has a honeytoken detector.
4. **No independent test.** No study found puts an open LLM attack framework against an open LLM defense framework on a live multi-host range and reports attacker success together with the disruption the defender causes.

## The position

The usual picture casts the attacker as the small, patient side that picks its moment. AOFs give the attacker mass and tempo: many agents, working in parallel, in bursts of seconds, for hours. A defender who answers in kind loses, because each defensive action needs an owner's consent and can break the defender's own service. The defender wins by using what only the home side has:

- knowledge of the estate, including its source code;
- time to prepare before any attack;
- control of what an intruding agent reads;
- many chances to see the intruder, whose tools are public and can be studied in a lab;
- control of identities and credentials;
- the right to change the terrain and make the intruder's knowledge stale.

An ADF is the system that turns those advantages into routine work. [The thesis](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework/blob/main/docs/thesis.md) develops the argument and its sources.

## Profiles

The implementation follows the specification's profiles in order, and each profile is useful by itself.

| Profile | The system can | Risk to the estate |
|---|---|---|
| Map | Build the estate map and verify declared properties | None. Read-only |
| Harden | Prepare tested fixes, and carry out an action once a person approves it | Nothing runs without a person |
| Hold | Carry out holding actions at the level the gate decides, within leases and rate limits | Bounded by the defaults, the grants and the rate limits |
| Respond | Evict and restore, at the level the gate decides | Bounded by the defaults, the grants and approvals |

The specification separates a core from twelve later additions, among them earned autonomy and decoys. The core is built first, and each addition follows as a step of its own.

Four choices keep the build within reach of a small team. [The implementation brief](implementation/implementation-brief.md) has the detail.

- **One binary.** The gate, the document formats, the ledger, the estate map and the property verifier are Rust code in one binary. The gate's policy engine is Cedar, and the signed policy documents stay the canonical form.
- **Build on agent harnesses that exist.** A coding-agent harness already supplies the agent loop, subagents, skills, permission rules and logs. Homefield's agents are prompts and skills on such a harness, and they reach the system through an MCP server in the binary.
- **Reuse published defensive work.** OpenAI's `codex-security` and Anthropic's reference harness publish skills for the find, validate and fix loop under Apache-2.0, and the AIxCC systems are open source. The Harden profile starts from those.
- **Stay model-agnostic.** The system has to run on open-weight models, with cyber-capable models from trusted-access programs as an upgrade. Hugging Face found during its July 2026 incident that hosted frontier models refused forensic work on real attack payloads, and it ran an open-weight model on its own infrastructure.

## Phases

| Phase | Work | Exit conditions |
|---|---|---|
| 0. Foundations | The thesis, the threat model, specification v0.1 and a probe of the gate's policy engine | The specification and its companion documents are public |
| 1. Map | The formats, the gate, the ledger and the estate map; the range as code; existing open ADFs installed in the range and checked against the specification; the Map profile on the range; a first recorded AOF run | At least two existing ADFs assessed. The system maps the range and verifies about ten properties. One AOF run has complete telemetry |
| 2. Hold | Grants, leases and rate limits in force; low-regret actions in the range; shadow mode on the institute's own systems; the first stage of the behavior catalog; the paired baseline | The paired baseline and the first catalog stage are reported |
| 3. Respond | Actions with approval; the specification's later additions; the rotating range; one pilot on an estate the institute does not own | The pilot is complete. Specification v0.2 records what building and running the system changed |

Versions of the specification follow the evidence: 0.1 is a design, 0.2 follows the first implementation in the range, and 1.0 waits for a deployment on a real estate. The [draft changes for 0.2](implementation/spec-0.2-draft.md) are proposals.

### Next iterations

The next two iterations are vertical slices. Each connects a sensor, an agent, the gate and an actuator on a real system, with an undo. They cut across the phases above and leave the phases' exit conditions in place. The gate stays deterministic code that evaluates signed policy with Cedar, so nothing an agent says changes its answer.

| Slice | What it does | Done when |
|---|---|---|
| 1. Remove an intruder from one Linux host | One command installs the defender. It reads the SSH log, process events and a decoy credential, then blocks the address, ends the session and disables the access used | On a fresh stock Linux VM the intruder is out within 60 seconds of touching the decoy with no person involved, an administrator's session is untouched, and one command undoes the response |
| 2. Shield an exploited vulnerability | The [threat graph](implementation/threat-graph.md) shows that a vulnerability on the host is being exploited and where it is fixed. An agent prepares a shield that blocks the exploit until the fix is installed, and tests it against a reproducer. The gate decides, and Homefield removes the shield afterward | The reproducer succeeds before the shield and fails after it, the workload stays healthy, a request outside policy is refused, and removing the shield restores the first behavior |

Slice 1 runs on stock Linux. Its first part works: the [host defender](implementation/host-defender.md) blocks addresses that guess SSH passwords, and undoes the block. Process events, the decoy, ending a session, disabling a credential and the agent come next. The mechanism for slice 2 is open. [Shirudo](https://docs.shirudo.dev/start/faq.html) loads signed shields, but it is pre-release and its targets need a kernel that common distributions do not ship yet, and a TPM 2.0. Something with less friction may come first.

## Open design questions

Section 16 of the specification's core states each of these in full.

- **On-failure behavior.** Whether a safe general default exists for holding or releasing an action when the ADF stops.
- **Finding strength.** How to calibrate the strength of a finding that an agent reports.
- **Band boundaries.** How often actions in each regret band turn out wrong in range tests, and where the boundaries should move.
- **Corroboration.** How the estate map records where telemetry comes from, so that two sources with a shared upstream input do not count as two.
- **Grant complexity.** A small default set of grants that an organization with no security team can adopt as written.
- **Decoys and the organization's own agents.** What stops agents that do not consult the estate map from taking the bait.
- **Approval load.** How to cap or batch approval requests so that people still read them.
- **Cost.** The cheapest mix of scripts, rules and agents for each function.

Two questions belong to the range: which attack framework runs first, and what hardware the range runs on.

<!-- BEGIN OPENSYMPHONY MANAGED MEMORY SYNC -->

## Implementation history

Private work item references include ADA-26, ADA-27, ADA-37, ADA-40, ADA-45, ADA-69, ADA-70, ADA-71, ADA-72. Related changes include PR #78, PR #77, PR #76, PR #75, PR #50.

<!-- END OPENSYMPHONY MANAGED MEMORY SYNC -->
