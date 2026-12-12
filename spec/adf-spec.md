# Agentic Defensive Framework: reference specification

Version 0.1 (draft), 12 December 2026

This is a design draft. No implementation exists yet, and version 0.2 will record what building one changes. The words MUST, SHOULD and MAY mark requirements, recommendations and options.

The specification answers a need others have named. In May 2024 a paper commissioned by the UK NCSC from CETaS at the Alan Turing Institute concluded that "some permissions specification that allows organisations to clearly designate controls and constraints for autonomous capabilities within their systems" is a vital enabler, and that a human- and machine-readable specification for controlling autonomous systems "remains an open area of research". Since then at least five open-source projects have each built their own (section 16). This document proposes a format they could share.

## 1. Definition and scope

An **agentic defensive framework (ADF)** is a system that:

1. holds a current map of an estate;
2. accepts security properties that the estate's owners declare;
3. runs coordinated agents that turn each violated or unverified property into bounded tasks with a checkable finish;
4. carries out defensive actions under authority the owners granted in advance;
5. records the evidence for every decision.

"Framework" carries three requirements. An ADF installs with one command. It works through adapters, so it does not depend on one vendor's security tools or one model provider. Its interfaces (properties, findings, actions, grants, evidence records) are open formats that other tools can read and write.

The specification covers the defensive system. It does not specify models, prompts or detection content.

The threats in scope are set out in the [threat model](../docs/threat-model.md): agents directed by an adversary, someone else's agents that reach the estate with no hostile intent, and the organization's own agents acting outside their mandate, whether they coordinate through an orchestrator or through a channel they built themselves.

## 2. Terms

| Term | Meaning |
|---|---|
| Estate | Everything an organization owns or operates and must defend: hosts, services, identities, data, code, cloud accounts and the connections between them |
| Estate map | The ADF's model of the estate, kept current |
| Security property | A statement about the estate that the owners want kept true, with a way to check it |
| Finding | A structured record that a property is violated or that an event needs attention |
| Task | A unit of work with a finish that can be checked |
| Action type | A kind of defensive action the ADF can take, declared in the action catalog |
| Reversibility profile | How completely, how fast and until when an action can be undone, and what stays lost (section 7.2) |
| Regret | What the organization loses because the ADF acted (section 7.4) |
| Reach | What an action touches, directly and through dependencies (section 7.3) |
| Grant | A standing permission, written by the owners in advance, that lets agents take a class of actions under stated conditions |
| Lock | A ceiling the owners set on autonomy for a cell, a band, an action type or a scope. No grant raises a level above it |
| Gate | The deterministic component that decides whether an action request is allowed |
| Lease | An expiry attached to an action, after which the action ends by default |
| Evidence record | The record of one decision: what, why, on whose authority, with what result |

## 3. Design principles

Each principle puts one home-side advantage to work or protects the estate from the ADF itself.

1. **Map before acting.** The defender knows the estate and the intruder has to discover it. The ADF's first job is to make that knowledge complete and current. A system that cannot map an estate MUST NOT act on it.
2. **Decide in advance.** The defender has time before an attack. Decisions about what agents may do are made then, by accountable people, and executed later at machine speed. Elastic's first recommendation against attack frameworks is the same: choose beforehand which high-confidence detections start containment.
3. **Weigh regret.** What governs an action is what the organization loses if the action is wrong, or right and still costly, set against what it loses by waiting. Reversibility lowers the first loss and is one input among several. When two actions do the same job, the ADF takes the one with less regret.
4. **Low-regret actions buy time for high-regret decisions.** When a decision needs a person and the attack will not wait, the ADF holds the situation with an action it can undo cheaply and escalates.
5. **Use what the intruder reads.** An intruding agent takes in text from the systems it explores. The defender wrote those systems and can place content there.
6. **Detect behavior.** The intruder's tools are public and can be run in a lab. The ADF watches for what the tools do.
7. **Treat the ADF as a target.** It holds authority and reads content an attacker can write. Agents that read untrusted content hold no authority to act.
8. **Record everything.** Every action has an owner on paper: the grant that allowed it or the person who approved it.
9. **Prefer plain automation.** A script or a rule that does the job is cheaper and more predictable than an agent. Agents take the work that needs reasoning.

## 4. Architecture

An ADF has five planes. A plane is a set of components with one job and one level of trust.

| Plane | Holds | Trust |
|---|---|---|
| Knowledge | Estate map, property registry, findings, evidence ledger | Readable by all planes; the ledger is append-only |
| Sensing | Read-only connectors to telemetry, authorized self-testing, decoys that report contact | Read-only on the estate |
| Reasoning | The agents, grouped by role | No credentials that change the estate |
| Authority | The gate, the action catalog, the grants, the approval service, the credential broker, the pause switch | No model inside. Changed only by reviewed, two-person change |
| Actuation | Adapters that carry out typed actions on real tools | Holds a credential only for the duration of one approved action |

Agents in the reasoning plane fall into two zones:

- **Readers** take in untrusted content: logs, alerts, email, files, web pages, anything an attacker can influence. Readers emit findings in a fixed schema and nothing else.
- **Planners** take in findings and the estate map and emit action requests in a fixed schema. Planners never see raw untrusted content.

A request flows in one direction: reader, finding, planner, action request, gate, actuator, verification, evidence record.

## 5. The estate map and security properties

### 5.1 Estate map

The map MUST record, for each asset: what it is, who owns it, how critical it is to the organization, what it depends on and what depends on it, which identities can reach it, and when each fact was last confirmed. It MUST list the automated agents the organization runs, with their identities and privileges, and every store that more than one automated workload can write to. Facts carry their source and age, and a fact older than its stated freshness limit is treated as unknown.

The map is the basis for two computations the gate needs: the reach of an action and the criticality of what it touches.

The map also supplies derived facts that conditions read as attributes of an asset: how many assets depend on it, which workloads can write to it, how many of those workloads share a credential. A condition cannot compute these itself (Appendix B.1).

### 5.2 Security properties

A property MUST have an identifier, a statement, a scope expressed as a selection over the estate map, a check, an owner, and a verification interval. The check is a condition on one asset. The verifier evaluates it for each asset the scope selects, and the property holds when it is true for all of them. Examples:

- No management interface is reachable from the internet.
- Every non-human identity has a named owner and an expiry date.
- A vulnerability known to be exploited is patched or mitigated on critical services within the interval the owner set.
- No workstation identity can reach an administrator role in fewer than three steps.
- No two agent workloads share a credential that can write to a shared store.

A property that has not been verified within its interval is reported as unverified. Unverified is a third state beside true and violated, and the ADF MUST NOT report it as true.

### 5.3 From property to task

A violated or unverified property produces a finding. A finding produces a task whose finish is the property's own check passing. An attack has a goal that announces itself when reached. This step gives defensive work the same kind of checkable finish.

## 6. Findings

A finding MUST carry: an identifier, a class from a fixed list, the assets and identities involved (as identifiers resolved against the estate map), the property affected, its strength (checked mechanically, corroborated, or from one source), the intruder's position where one is involved (outside, holding a foothold, or established), the sources it rests on, and the time.

A finding rests on observed behavior. It MUST NOT depend on inferring hostile intent, because the source of an agentic intrusion may have none ([threat model](../docs/threat-model.md)).

Findings carry identifiers and values from fixed lists. Free text from untrusted sources is attached by reference for people to read and MUST NOT be placed into a planner's instructions.

Two findings corroborate each other only when they rest on sources that share no input. The gate uses corroboration in section 8.

The gate computes a finding's strength from where the finding came from. No agent reports it.

| Strength | The gate assigns it when |
|---|---|
| Mechanical | The finding was produced by a check or a rule registered in the catalog as deterministic, with no model in the chain, and the gate can run the check again |
| Corroborated | Two or more findings name the same subject, and their sources are disjoint and share no upstream source in the estate map |
| Single | Anything else, including every finding a model produced alone |

Every finding belongs to a finding class registered in the catalog. The class fixes which producers may raise it and where it places the intruder: outside, holding a foothold, established, or not applicable. A finding MAY be marked scoped once a person or a registered rule has established the extent of the intruder's access.

## 7. Defensive actions

### 7.1 Action types

Every action the ADF can take is declared in the action catalog. The ADF cannot take an action that is not in the catalog. An action type MUST declare:

| Field | Content |
|---|---|
| Verb and target type | What is done to what. Reuse the 20 actions and the targets of OASIS OpenC2 where they fit |
| Function | The defensive function it serves, using the D3FEND tactics, with the D3FEND technique identifier where one exists |
| Preconditions | Conditions the gate can check by reading the estate |
| Effect | The state change, in one sentence |
| Reversibility | The declared profile: restore, the undo procedure and its effort, the undo window |
| Preparation | Steps that improve the profile when done first |
| Visibility | Whether an intruder can observe the action |
| Disruption | Who is affected while the action is in force: nobody, a party outside the organization, one person or process, or a service others use |
| Destroys value | Whether the action removes something worth keeping. The catalog MAY name finding classes for which it does not: a credential published in public, a file matching a known-malicious hash |
| Reach rule | How to compute what the action touches |
| Lock | Optional: the highest autonomy level any grant may give this action type |
| Verification | How to confirm the action took effect, or a stated reason why it cannot be confirmed. Elastic gives the reason: an Entra ID access token usually stays valid for 60 to 90 minutes after an account is disabled, so a revocation that was acknowledged may not stop the next request |
| Side effects | Known losses, such as evidence destroyed |
| Default lease | How long the action stays in force without confirmation |
| On ADF failure | Whether the action is held or released if the ADF stops |

### 7.2 Reversibility profile

Reversibility belongs to one action on one target with the preparation actually done. The gate computes it for each request as a profile with six parts.

| Part | Values |
|---|---|
| Restore | Exact, partial or none: whether the earlier state can be brought back |
| Persistence | Whether the effect lasts until something undoes it, or ends by itself: a killed process can be started again, an isolated host stays isolated |
| Undo effort | An automatic call, a procedure by one team, or coordination across several |
| Undo window | The time until which undo stays possible |
| Loss while in force | What stops working until the action is undone |
| Residue | What stays lost after a perfect undo: evidence, a warning to the intruder, a notice sent outside the organization, business that did not happen |

Four rules apply:

1. **Preparation changes the profile.** A verified snapshot before a configuration change, or a verified forensic image before a rebuild, improves the restore value. The gate MUST confirm the preparation by reading the estate.
2. **An untested undo counts for less.** If the undo for this action type has never been exercised on this kind of target, the gate MUST treat restore as one step worse.
3. **Undo expires.** Snapshots age out and soft-deleted items are purged. The evidence record carries the undo window, and the ADF MUST ask a person to confirm or undo the action before it closes.
4. **Visibility is declared.** An action type MUST declare whether an intruder can observe it. What that costs depends on the intruder's position (section 7.4).
5. **An undo is an action.** The action type that undoes another is declared in the catalog and graded on its own profile. It can carry more regret than the action it reverses: re-enabling an account hands access back, and releasing a host reconnects it.

An undo is strongest when it is produced with the action. Shirudo's build step generates and signs the unload directive together with the mitigation it removes, and unloading checks that the two match.

No standard carries a reversibility profile today. OpenC2 has `cancel`, `restore` and a `duration` for effects that expire. D3FEND models restoration as a separate tactic and has no reversibility property. The NCSC's Recoverability scale grades restore and undo effort together from 0 to 4 and is the one graded scheme found.

Three documented cases show the range. A faulty Microsoft Defender rule deleted application shortcuts in January 2023, and the corrected rule did not restore them. Resetting the Kerberos KRBTGT password invalidates every ticket in a domain and has to be done twice, with CISA advising at least 10 hours between resets in large environments. Powering down or rebuilding a host loses what NIST calls volatile data, which exists only on the live system.

### 7.3 Reach

Reach is the set of assets and people an action affects, counting dependents in the estate map. The gate computes reach as a count and a highest criticality. The count includes numbers carried in the request, such as how many mailboxes a purge covers. When the map cannot resolve the dependents of a target, reach is unknown, and unknown reach MUST be treated as the widest. The NCSC table ranks unknown scope and unknown criticality below its top levels. This specification ranks unknown at the top, because an agent acts on what the map tells it.

### 7.4 Regret

Regret is what the organization loses because the ADF acted. It has two sources: the finding was wrong and the action hit something legitimate, or the finding was right and the action still cost something. Waiting has a regret of its own, which is what the intruder gains while a person decides. [The authority model](../docs/authority-model.md) gives the reasoning and worked cases.

Reversibility is one input to regret. It turns a permanent loss into a temporary one, and its weight depends on how likely the action is to be wrong and on what the changed thing is worth. An automatic block on a brute-force source is visible to the attacker and stays automatic. A credential found in public is revoked at once although revocation cannot be undone. A host that runs a critical service is isolated with care although isolation can be undone in seconds.

The gate computes a regret band for each request from these inputs:

| Input | Source |
|---|---|
| Reversibility profile | Section 7.2 |
| Reach and criticality | Section 7.3 |
| Value destroyed | The action type and the finding: a leaked credential or a known-malicious file has none |
| Position of the intruder | The finding: outside, holding a foothold, or established |
| Finding strength | The finding: checked mechanically, corroborated, or from one source |

The gate applies these rules in order and takes the first that matches. The three thresholds are parameters with shipped values: a short lease is 15 minutes or less, small reach is one target, and wide reach is more than 25.

| Order | Band | The request matches when any of these holds |
|---|---|---|
| 1 | High | The residue includes a notice outside the organization. Something of the highest criticality is within reach, or reach is unknown. Undo needs coordination across teams. Restore is none and the action destroys value. Reach is wide |
| 2 | Low | The action changes no state. Or restore is exact, undo is automatic, disruption is at most one person, process or outside party, reach is small, nothing within reach is above criticality 1, and the request carries a short lease. Or the action destroys nothing of value, the finding is mechanical, and nothing within reach is above criticality 1 |
| 3 | Moderate | Everything else |

The band is computed with the lease the request carries. A request with no lease is graded as if it stayed in force indefinitely. An action whose disruption is declared as one person is graded as disrupting a service when the estate map shows other people or systems depending on the target.

An organization MAY redraw the band boundaries. The boundaries in force MUST be recorded with the grants.

**Position prices visibility.** When the intruder is outside, an action it can observe adds nothing to regret. When the intruder holds a foothold or is established, a visible action that removes only part of its access adds to regret, because the intruder can change methods and the defender can lose sight of it. A joint advisory from six national agencies lists that among common response mistakes. As shipped, position does not change the band, because the attack frameworks observed so far give up stealth for speed. An organization MAY set observable actions at a foothold or established position to grade one band higher until the finding is marked scoped, and a grant MAY restrict the positions it covers.

**Least regret that does the job.** When two action types achieve the same effect on a target, the planner MUST request the one in the lower band: quarantine before deletion, disabling before removal, isolation before shutdown, rate limiting before blocking.

The five dimensions the UK NCSC scores for a defensive action map onto these inputs:

| NCSC dimension | Input in this specification |
|---|---|
| Potency | The action type's verb and effect |
| Scope | Reach, as a count |
| Criticality | Highest criticality within reach |
| Rollout confidence | The action type's record in shadow mode and in rehearsal (section 8.8) |
| Recoverability | The restore and undo effort parts of the reversibility profile |

The NCSC table has no rule for combining the five scores and no threshold that turns a score into an approval requirement. The bands above and the defaults in section 8.3 supply both.

The NCSC names an open problem: proving that an action labelled low risk is low risk. This specification narrows it. Reach and criticality come from the estate map, reversibility comes from tested undos, and rollout confidence comes from a recorded history. Each can be audited.

## 8. Authority

### 8.1 Grants

A grant is written and signed by accountable people before it is needed. It states: the scope it covers, the action types allowed, the highest regret band allowed, the autonomy level it raises each action type to, the lease, the approvers where that level is A1, a budget, and its own expiry. A grant raises what agents may do and never lowers it. Locks, protected targets and budgets do the lowering (sections 8.3 and 8.5). It MAY narrow itself further by the finding classes it answers, the finding strength it requires, a floor on a reported confidence value, the positions of the intruder at which visible actions are allowed, where the request came from (a run a person started, an unattended agent, an operator's playbook, a fixed rule), and conditions of time: working hours, someone on call, no change freeze in force. Appendix A gives the format.

A grant has a state: proposed, active, paused, expired or revoked. An approval of a grant binds to a hash of its content, so a grant changed after it was shown is not approved. An agent MAY propose a grant and MUST cite the earlier findings that justify it. Only the signers make it active, and only when the policy with the grant in it still passes the lock checks of Appendix C.

Writing a grant is where risk is weighed against reward. The first question is the low-regret test from Johns Hopkins APL's IACD program: would this action disrupt operations even if the finding behind it were wrong? An action that passes is a candidate for a standing grant. For each action type and scope, the owners then compare two losses: what acting costs when the action is wrong or has side effects, and what waiting for a person costs at the attacker's pace. Google's Threat Intelligence Group logged the ARTEX framework acting in bursts of roughly 2 to 25 seconds, and Microsoft reports multiple instances where the time from first targeting to privileged access was under three hours. The grant records the owners' answer, and the gate applies it without weighing anything again.

Requiring approval is one of the answers a grant can record, and it has a cost: the action waits, and an unanswered request expires.

### 8.2 Autonomy levels

| Level | The ADF may |
|---|---|
| A0, advise | Describe the finding and recommend an action |
| A1, prepare | Stage the action with its evidence and undo for one-step approval |
| A2, act on a lease | Carry out the action, notify, and end it at expiry unless a person confirms |
| A3, act and hold | Carry out the action and keep it in force until a person or a verified condition ends it |

Autonomy is set for each action type in each scope. An ADF has no single autonomy level.

The CETaS paper, a study with 31 participants, asked practitioners what autonomy they would accept for each D3FEND tactic, on the UK Ministry of Defence's five-level scale. They accepted the most for detection, put isolation and deception mostly at conditional autonomy, and kept eviction mostly at pre-set tasks an operator starts. The defaults in section 8.3 produce the same order for a stated reason: eviction and restoration hold most of the high-regret actions.

### 8.3 Defaults by regret band

An ADF ships with these defaults. They apply wherever no grant says otherwise.

| Regret band | Finding checked mechanically | Finding corroborated | Finding from one source |
|---|---|---|---|
| Low | A3 | A2 | A2 |
| Moderate | A2 | A2 | A1 |
| High | A1 | A1 | A0 |

No band is closed to automation, and the specification ships with no band locked. A grant MAY raise any cell for an action type and a scope. When several grants cover a request, the highest level any of them gives applies, and nothing in a grant lowers a level. An action whose restore is none cannot run at A2, because a lease has nothing to undo: where A2 would apply, the gate uses A1 unless a grant gives A3. The burden rises with the band:

- A grant that raises a moderate-band cell MUST name the action type and the scope.
- A grant that raises a high-band cell MUST also state what can be lost, why the owners accept that loss, and what the finding must show, and it MUST be signed by two people.

An organization MAY lock a cell, a band, an action type or a scope, so that no grant can raise it above the locked level, and MAY list protected targets on which every action needs approval whatever its band. A lock is also the way to set a level below the shipped default. Existing projects differ on the top of the range, and locks let an organization take either position. AiSOC and Wazuh-Autopilot fix their highest class as never automatic. Vigil keeps a separate switch for irreversible acts that a person may turn on. kodeblue kills a process without asking when checks on the process itself pass.

### 8.4 Leases

Every A2 action carries a lease. At expiry the action ends in the way its action type declares, and the evidence record notes it. A person can confirm the action (which converts it to A3), extend the lease, or end it early.

At expiry the undo runs only if the target is still in the state the ADF left it in. A change a person made in the meantime stands. When a person undoes or rejects an action, the ADF MUST hold that action type on that target at A1 for a period the owners set.

### 8.5 Budgets

A budget caps how much the ADF may do in a scope within a time window: how many hosts isolated, how many accounts disabled, what share of a service tier touched. A grant's budget covers the grant's scope and action types. An action counts against every budget whose scope covers it. When a budget is spent, every further request in that scope drops to A1, whichever grant would have allowed it, and a person is paged. Budgets bound the damage from a compromised ADF and from an ADF that is simply wrong.

A pause switch drops every action type to A0 at once. Lifting the pause does not release actions that were held while it was on. Each needs its own decision.

### 8.6 Tightening and loosening

Making the ADF more cautious and making it less cautious need different authority.

- Any person with stop authority, and any ADF component, MAY tighten: pause a grant, add a lock or a protected target, lower a budget, engage the pause switch.
- Only the people who sign grants MAY loosen: activate a grant, remove a lock or a protection, raise a budget, lift the pause.
- The ADF MAY lower its own autonomy on evidence and MUST NOT raise it.

Policy is layered the same way. An organization-wide layer sets ceilings as locks. A narrower layer, for a business unit, a site or one host, MAY tighten what it inherits and MUST NOT loosen it, and its grants take effect only under the ceilings above it. Four of the five existing projects read for this draft enforce this asymmetry in some form.

### 8.7 The gate

The gate is deterministic code with no model in it. For each action request it MUST:

1. validate the request against the schema and reject anything else;
2. resolve the target in the estate map and compute reach and criticality;
3. check the action's preconditions by reading the estate, without relying on what the requesting agent reported;
4. compute the reversibility profile and the regret band for this request;
5. collect what raises the level: the default cell, and every active grant that matches the finding, the scope, the action type, the band and the intruder's position;
6. collect what lowers it: locks, protected targets, holds and spent budgets;
7. decide on the highest level that something raises and nothing lowers (Appendix B.3): allow at that level, require named approvals by a deadline, or refuse;
8. write the decision to the evidence ledger before anything is carried out.

A decision authorizes one execution on the named target within a stated validity window, and the actuator MUST refuse it afterward. Shirudo's threat model shows what happens otherwise: with no expiry on signed directives, "every directive ever published is root's to apply at any time".

For any action above the low band, the gate MUST require a finding that is corroborated or checked mechanically, unless a grant states otherwise.

Six further rules apply to every decision:

- **Approvals bind to the request.** An approval covers one action type with one set of arguments on one target, identified by a hash, and one execution consumes it.
- **Approver and requester differ.** Whoever or whatever asked for an action cannot approve it.
- **The decision is checked again at execution.** Grants, budgets, locks and the pause switch are read when the action runs as well as when it was requested.
- **Unreadable means stricter.** When the gate cannot read an input (the map, a grant, a budget, the pause switch, a schedule), it takes the more cautious outcome.
- **Facts are checked against a schema.** On every request, the facts about the target, the requester and the request are validated against a declared schema before any rule is evaluated. A request whose facts do not conform is refused.
- **An error means stricter.** When evaluating a rule raises an error, a lock, a protection, a hold or a budget counts as applying, and a grant counts as absent. A policy engine may skip a rule that fails, including one that forbids (Appendix D), so the gate MUST look for evaluation errors itself and MUST NOT rely on the engine's answer alone.

### 8.8 Earning and losing autonomy

A new action type starts at A0 or A1 in every scope. It runs in shadow mode, where the ADF records what it would have done and people decide. An action type may move up a level in a scope when its shadow record meets a threshold the owners set and its undo has been exercised on a copy of the target. A promotion is recorded with the evidence behind it: the number of decisions compared, the rate of agreement with people, the model and harness in force. The ADF checks that evidence on a schedule and demotes the action type when agreement falls. AiSOC and Vigil both work this way. OpenAI describes the same path for its own defensive loop: "small batches and human review", with steps removed "as the results earned trust".

A wrong action, a failed undo or a change to the model, the harness version or the harness settings returns the affected action types to shadow mode. The institute's Harness Leaderboard study found that one harness setting moved an agent's results more than the spread between products, so a settings change is treated as a change to the ADF.

### 8.9 When approval does not arrive

A grant that requires approval MUST name a fallback: the lowest-regret action that holds the situation, taken on a lease, with the request escalated. If no fallback is named, the ADF waits. An approval request that nobody answers expires and the action does not run, which is how Microsoft Defender and Splunk SOAR treat unanswered requests today.

### 8.10 Dispositions

Closing a finding, suppressing a detection and adding something to an allow list are actions. Each decides what the ADF stops looking at, and each is declared in the catalog, graded and recorded like any other.

- A suppression or an allow-list entry MUST carry an expiry.
- Only an outcome a person confirmed MAY suppress future findings of the same kind. An ADF that learns to ignore a pattern from its own earlier verdicts can be taught to ignore an attack.
- The owners MAY name findings that no agent may close.

## 9. Evidence records

Every gate decision produces a record with: the action request; the findings and property behind it; the grant or the approvers; the reach, criticality, reversibility profile and regret band the gate computed; the state before the action; the result and its verification; the undo handle and its expiry; the agent, model, harness version and settings; where the request came from; a digest of the policy documents in force and, where the gate compiles them into another form, a digest of the compiled policy set; whether the result was verified or left unverified; the cost in tokens and time.

The record SHOULD extend the Remediation Activity event of the Open Cybersecurity Schema Framework (OCSF, class 7001), which already carries the D3FEND tactic and a command identifier. This specification adds what that event lacks: the grant, the computed reversibility profile and regret band, the undo handle and the agent's model and harness.

Records are signed and written to an append-only ledger. ADF components can add records and cannot change or delete them. The ledger SHOULD live where no action in the catalog can reach it. Shirudo is one worked example: it records each load and unload in a register backed by the host's TPM, which an operator verifies offline.

## 10. Protecting the ADF

The ADF can fail in two ways: an attacker steers it, or it errs with no attacker involved. The same controls answer both.

The first three follow a principle from a 2025 paper on securing LLM agents: once an agent has taken in untrusted input, "it must be constrained so that it is impossible for that input to trigger any consequential actions." The split between readers and planners is the dual-model pattern Simon Willison described in 2023. Google DeepMind's CaMeL measured the price of a design in this family: 77% of benchmark tasks completed with a security guarantee, against 84% with no defense.

1. **Readers hold nothing.** A reader has no credential that changes the estate. Its only output is schema-valid findings.
2. **Planners see no raw content.** Text an attacker could have written reaches people by reference and never reaches a planner's instructions.
3. **No model in the gate.**
4. **No standing credentials.** The broker issues a credential for one approved action on one target, valid for minutes. Google's readiness checklist asks for the same thing: "task-specific, short-lived, token-based authorizations at the time of execution".
5. **The ADF cannot change its own rules.** Grants, the action catalog and properties change only through a reviewed change that two people sign.
6. **Something outside watches.** The ADF's own activity is monitored by a system the ADF cannot modify.
7. **Stopping is safe.** Revoking the ADF's access leaves the estate running. Each action in force then follows its declared on-failure behavior.
8. **Changes to the ADF are staged.** A new version runs in shadow mode on a small scope before it runs everywhere. The same holds for anything the ADF pushes to many systems at once, such as a detection rule. CrowdStrike's outage of July 2024 and Cloudflare's of July 2019 both began with detection content sent everywhere in one step.
9. **Corroboration for consequential actions.** By default, one reader, one log source or one alert is not enough for an action above the low band.
10. **No coordination through a store an intruder can write.** The ADF's agents exchange findings and requests through the knowledge plane and nowhere else.
11. **Tool definitions are pinned.** An actuator adapter records a hash of each tool's definition. A tool whose definition changes is withdrawn until a person reviews it.

## 11. Functions and roles

The ADF covers seven functions, taken from the MITRE D3FEND tactics. An implementation states which it covers.

| Function | The ADF's work | Typical regret |
|---|---|---|
| Model | Build and maintain the estate map | Low |
| Harden | Find, validate and fix weaknesses; prepare tested changes | Moderate, usually with a person merging |
| Detect | Verify properties; write and test detections; raise findings | Low for one system; high for a rule pushed everywhere at once |
| Isolate | Separate a host, account or workload from the rest | Low to moderate; high on critical services |
| Deceive | Place and tend decoys | Low |
| Evict | Remove an intruder's access and footholds | Moderate to high |
| Restore | Return systems to a known good state | Moderate to high |

Roles are groupings of agents and skills by function. The specification does not fix their number or names.

## 12. Decoys and content for intruding agents

An ADF MAY place decoy assets, credentials that report their own use, and text written for an intruding agent to read. These rules apply:

1. Decoys exist only on systems the organization owns.
2. Nothing the ADF places may run on, connect into or alter a system the organization does not own. Content that stalls, misleads or exposes an intruding agent on the defender's own systems is in scope. Content that makes the intruder's agent run commands on the intruder's machine is out of scope, although published research has demonstrated it. The US Department of Justice draws the line at computers an organization does not own or operate, and the legal reading that favors decoys on one's own systems has not been tested in court. An organization SHOULD take legal advice before deploying content aimed at intruding agents.
3. Every decoy is registered in the estate map, so the organization's own agents and tools can recognize and skip it.
4. Decoys are action types like any other: declared, leased and recorded.
5. Decoys sit on the paths an intruder must take. A 2026 study found that an attacking agent ignored every decoy it did not need, and that one of the defender's own agents took the bait.

## 13. Installation and first run

An ADF MUST install with one command and MUST be read-only after installation. The installer creates read credentials only. No actuator works until a grant signed by a named person enables it.

The first run builds the estate map, proposes properties for the owners to accept or edit, and starts shadow mode. An organization gets a map and a list of violated properties on the first day, before it has granted any authority.

## 14. Profiles

An implementation declares the profile it meets. Each profile includes the ones before it.

| Profile | Capability | Authority needed |
|---|---|---|
| Map | Estate map; property verification; findings | None. Read-only |
| Harden | Tested fixes prepared for approval | A1 |
| Hold | Low-regret actions under the defaults, with leases and budgets | A2 and A3 in the low band |
| Respond | Moderate- and high-regret actions under named grants or approval; decoys; eviction; restoration | Grants for named action types above the low band |

## 15. Measures

An implementation SHOULD report: time to hold a violated property, self-inflicted downtime, wrong-action rate, reversal rate, the count of irreversible actions and the share with human approval, evidence completeness, cost per property held, and how much each measure moves under a change of harness settings. The research program defines each one.

## 16. Relation to existing work

| Work | What it provides | How this specification uses it |
|---|---|---|
| OASIS OpenC2 | A language for commanding defensive tools: actions, targets, actuators | The vocabulary between the gate and the actuators |
| OASIS CACAO v2.0 | A format for security playbooks, with manual steps, step owners and signatures | A way to exchange multi-step plans |
| OCSF Remediation Activity | An event format for an executed defensive action | The base of the evidence record |
| JHU/APL IACD | The low-regret test for automating an action | The first question when writing a grant |
| CETaS, "Authorised bounds for autonomous agents" | The call for a permissions specification; survey data on acceptable autonomy per D3FEND tactic | The motivation, and a check on the defaults |
| Beurer-Kellner et al., "Design Patterns for Securing LLM Agents against Prompt Injections"; Willison's dual-model pattern; CaMeL | Structural ways to keep untrusted input from triggering actions | Section 10 |
| OWASP, guidance on agentic applications | Tool access control, just-in-time access, forensic logging; the threat of overwhelming the people who approve | Sections 8 and 10 |
| Model Context Protocol tool annotations | Hints a tool can declare: read-only, destructive, idempotent, open-world | A starting point for actuator adapters. The protocol says clients must not rely on hints from untrusted servers, so the action catalog is the authority |
| Cedar | An open-source policy language with permit and forbid rules, a schema validator and symbolic analysis | The reference gate's policy engine (Appendix D). The signed documents of Appendix A stay the canonical form |
| `cedar-policy/cedar-for-agents` | Crates that generate a Cedar schema from an MCP server's tool descriptions | A candidate for the actuator layer: deriving the schema for action requests from the tools an adapter exposes |
| MITRE D3FEND | A taxonomy of defensive techniques | The seven functions |
| UK NCSC, "One does not simply defend agentically" | Five risk dimensions for a defensive action | Section 7.4 |
| OpenAI, Defense Factory | A continuous loop that finds, validates and fixes vulnerabilities | A model for the Harden function |
| Google Cloud and Mandiant, "The Defender's Advantage: Applying Agentic Systems" | An operating model of six functions and a readiness checklist | Requirements for the organization around an ADF |
| Shirudo (OpenAI and Cisco) | An open-source runtime that loads and unloads signed mitigations on running Linux systems, with a TPM-backed record | An actuator for the Harden and Isolate functions on Linux hosts, with a prebuilt undo. It supplies the mechanism and leaves open who may deploy what, for how long, and on how many systems, which is what grants decide |
| DARPA AIxCC systems | Open-source systems that find and patch vulnerabilities | Components for the Harden function |
| OpenAI `codex-security`; Anthropic's reference harness | Open skills for finding, validating and fixing vulnerabilities | Components for the Harden function |
| AiSOC | An open defensive agent system with a contract per action, checked at dispatch: impact class, approval requirement, reversal class | The nearest existing implementation of sections 7 and 8, with fixed values per action type |
| kodeblue | Per-host agents with a root-owned policy read by a helper outside the agent | An existing form of the gate in section 8.7 |
| Vigil; Wazuh-Autopilot; aegis | Approval queues, autonomy levels that only people raise, two-person rules, timed revert | Existing forms of sections 8.2, 8.4 and 8.8 |

The projects in the last three rows were assessed from their documentation and source. None was run.

## 17. Open questions

0. **Fit with existing projects.** A reading of five projects' policy source found that grants and action types can express most of what they enforce ([existing systems](../docs/existing-systems.md)). The check that remains is mechanical: translate each project's shipped policy into Appendix A's format and compare decisions on the same requests. Arbitrary programs in a policy language, as aegis allows, are outside what a grant can say.

1. **On-failure behavior.** When the ADF stops while a host is isolated, releasing the host may free an intruder and holding it extends an outage. The specification makes each action type declare the answer in advance. Whether a safe general default exists is open.
2. **Finding strength.** Grants and defaults depend on how strong a finding is. How to calibrate a strength that an agent reports is open, and the evaluation must measure it.
2a. **Band boundaries.** The three bands are a first cut. Range tests should show how often actions in each band turn out wrong, and move the boundaries.
3. **Corroboration.** Two sources that look independent may share an upstream input. The estate map would need to record where telemetry comes from.
4. **Grant complexity.** A table of grants can grow until nobody understands it. The specification needs a small default set that an organization with no security team can adopt as written.
5. **Decoys and the organization's own agents.** Registration in the estate map helps tools that consult the map. Agents that do not consult it will still read the decoys.
6. **Approval load.** OWASP names a threat it calls overwhelming the human in the loop: enough requests and people approve without reading. Budgets cap actions. Nothing here yet caps or batches approval requests.
7. **Cost.** Continuous verification by agents costs tokens every day. The cheapest mix of scripts, rules and agents for each function is unmeasured.
8. **Terms inside a broader grant.** Grants only raise, so a narrower grant cannot shorten a lease, name other approvers or set a smaller budget for part of a broader grant's scope. The broader grant's scope has to leave that part out. Whether owners can keep scopes apart in practice is open.
9. **Which fallback runs.** When several rules give A1 and each names a fallback for an unanswered approval, the specification does not yet say which fallback the ADF requests.

## Appendix A. Document formats

The formats are YAML. The examples show every field a document of that kind may carry. Values are illustrations. Every document carries `kind` and `spec`. Conditions in `scope`, `protected` and `check` are written in the syntax Appendix B.1 defines.

### A.1 Action type

```yaml
kind: action_type
spec: adf/0.1
id: isolate_host
verb: contain                # an OpenC2 action
target: host                 # a target type the estate map resolves
function: isolate            # a D3FEND tactic
technique: Network Isolation # the D3FEND technique, where one exists
preconditions:
  - the target is in the estate map
  - the target's agent reports that isolation is supported
effect: The host can reach only the management network.
reversibility:
  restore: exact             # exact | partial | none
  persistence: until_undone  # until_undone | ends_by_itself
  undo: release_host         # the action type that undoes this one
  undo_effort: automatic     # automatic | procedure | coordination
  undo_window: none          # a duration, or none
  tested_on: [workstation, server]
visibility: observable       # observable | hidden
disruption: one              # none | outside | one | service
destroys_value: false        # or a list of finding classes for which it does not
loss_while_in_force: Every service the host provides is unreachable.
residue: []                  # evidence | warning | outside_notice | lost_business
reach: dependents            # how the gate counts what the action touches
verification: A connection from the host to a canary address fails.
default_lease: 1h
on_adf_failure: hold         # hold | release
lock: A2                     # optional: no grant may give more
```

### A.2 Grant

```yaml
kind: grant
spec: adf/0.1
id: hold-workstation-on-credential-theft
state: active                # proposed | active | paused | expired | revoked
source: written              # written | earned
signers: [security-lead, it-operations-lead]
content_hash: sha256:6b1f...e2a9   # Appendix B.4
signatures: [grant.sig.security-lead, grant.sig.it-operations-lead]
expires: 2027-06-30
scope: resource.type == "workstation" && resource.criticality <= 1
narrows:                     # every key here is optional
  finding_classes: [credential_theft_on_host]
  minimum_strength: corroborated   # mechanical | corroborated | single
  minimum_confidence: 0.9
  positions: [foothold, established]
  requested_by: [unattended_agent, operator_playbook]
  conditions: [someone_on_call, no_change_freeze]
highest_band: moderate
rules:
  - action_types: [isolate_host, revoke_sessions]
    autonomy: A2             # the level this rule raises to
    lease: 1h
  - action_types: [rebuild_host]
    autonomy: A1
    approval:
      approvers: [security-on-call]
      needed: 1
      deadline: 30m
      fallback: {action_type: isolate_host, lease: 4h}
budget: {window: 1h, targets: 10}
evidence:                    # required when source is earned
  decisions_compared: 140
  agreement: 0.97
  model: the model and harness in force at promotion
```

### A.3 Defaults, locks and protected targets

```yaml
kind: defaults
spec: adf/0.1
bands:                       # thresholds for the rules in section 7.4
  short_lease: 15m
  small_reach: 1
  wide_reach: 25
  raise_observable_until_scoped: false
matrix:                      # regret band, then finding strength
  low:      {mechanical: A3, corroborated: A2, single: A2}
  moderate: {mechanical: A2, corroborated: A2, single: A1}
  high:     {mechanical: A1, corroborated: A1, single: A0}
approval: {approvers: [security-on-call], needed: 1, deadline: 30m}   # for A1 under a default cell
locks:
  - band: high               # no grant may raise the high band
    highest: A1
  - scope: resource.tags.contains("finance")   # a lock may also name a strength, action types and a scope
    action_types: [isolate_host]
    highest: A1
protected:
  - resource.criticality == 3
  - resource.tags.contains("domain-controller")
budgets:
  - {scope: resource.type == "workstation", action_types: [isolate_host], window: 1h, targets: 20}
after_human_reversal: {hold_at: A1, for: 7d}
```

### A.4 Gate decision

```yaml
kind: decision
spec: adf/0.1
request_hash: sha256:91c4...07bd
action_type: isolate_host
target: host:ws-0412
finding: [f-2291, f-2293]
computed:
  reach: {count: 1, highest_criticality: 1}
  reversibility: {restore: exact, persistence: until_undone, undo_effort: automatic}
  band: moderate
raised_by:                   # every rule that gives the level
  - {grant: hold-workstation-on-credential-theft, rule: 1}
  - {default: moderate.corroborated}
lowered_by: []               # the locks, protections, holds and budgets that applied
errors: []                   # evaluation errors; each one made the outcome stricter
outcome: allow               # allow | require_approval | refuse
autonomy: A2
lease_until: 2026-12-08T15:40:00Z
valid_until: 2026-12-08T14:45:00Z   # the actuator refuses the decision after this
policy_digest: sha256:0d77...a1c3     # the signed documents in force
compiled_digest: sha256:b3e0...5f12   # the compiled policy set, where the gate compiles one
reasons: [the grant covers this action type, the budget has 9 of 10 targets left]
```

### A.5 Estate map: asset

```yaml
kind: asset
spec: adf/0.1
id: host:ws-0412
type: workstation            # host types, service, identity, agent, store, network, data
owner: team:finance
criticality: 1               # 0 to 3, Appendix B.2; unknown is treated as 3
depends_on: [service:idp, network:office-lan]
dependents: []
reachable_by: [identity:a.rivera, identity:svc-backup]
tags: [finance, laptop]
shared_writable: false       # true for a store more than one automated workload can write
facts:                       # a condition reads a fact by name: resource.isolation_supported
  - {name: isolation_supported, value: true, source: source:edr, confirmed: 2026-12-12T13:05:00Z, fresh_for: 24h}
```

### A.6 Security property

```yaml
kind: property
spec: adf/0.1
id: no-shared-agent-credentials
statement: No two agent workloads share a credential that can write to a shared store.
scope: resource.type == "store" && resource.shared_writable
check: resource.agent_writers_sharing_a_credential == 0   # a fact the estate map derives
owner: team:platform
verify_every: 1h
severity: high
finding_class: property.violated
```

### A.7 Finding class and finding

```yaml
kind: finding_class
spec: adf/0.1
id: auth.bruteforce
subject: [ip_address]
position: outside            # outside | foothold | established | none
producers: [rule:failed-logins-threshold]   # only these may raise it
```

```yaml
kind: finding
spec: adf/0.1
id: f-2291
class: auth.bruteforce
subject: {ip_address: 203.0.113.40}
assets: [service:ssh-gateway]
property: null
produced_by: {kind: rule, id: rule:failed-logins-threshold}   # rule | check | model
sources: [source:ssh-auth-log]
scoped: false
observed: 2026-12-12T14:31:07Z
evidence_ref: ledger:blob/7c1e...   # free text stays behind a reference
```

### A.8 Action request and approval

```yaml
kind: action_request
spec: adf/0.1
action_type: block_ip
target: ip_address:203.0.113.40
arguments: {where: service:ssh-gateway}
lease: 10m
findings: [f-2291]
requested_by: {kind: unattended_agent, id: agent:responder-1}   # person_started | unattended_agent | operator_playbook | rule
requested: 2026-12-12T14:31:09Z
```

```yaml
kind: approval
spec: adf/0.1
request_hash: sha256:91c4...07bd
approver: security-on-call:j.okafor
decision: approve            # approve | reject
decided: 2026-12-12T14:36:40Z
signature: approval.sig
```

### A.9 Evidence record

```yaml
kind: evidence
spec: adf/0.1
sequence: 48211
previous: sha256:5a90...c3e1   # hash of the record before this one
decision: sha256:8e2b...44d0  # hash of the A.4 decision this record carries
approvals: []
state_before: {blocked: false}
result: applied              # applied | refused | failed | expired | undone
verified: true               # true | false | unverifiable, with the stated reason
undo: {action_type: unblock_ip, window_until: null}
agent: {id: agent:responder-1, model: the model in force, harness: the harness and its version, settings_digest: sha256:77aa...10fe}
cost: {tokens: 1840, seconds: 3}
recorded: 2026-12-12T14:31:10Z
```

## Appendix B. Definitions an implementation needs

### B.1 Conditions

Scopes, protected-target rules and property checks are conditions, written in a restricted subset of the condition syntax of the Cedar policy language. A condition is a boolean expression with no loops, no user-defined functions and no side effects, so it always finishes and cannot change the estate. The YAML document that carries a condition is the canonical, signed form. An implementation passes the condition to its engine unchanged, or evaluates the same subset by other means.

A condition reads three names:

| Name | Holds |
|---|---|
| `resource` | The asset under evaluation: the target of a request, or the asset a property check examines. Its attributes are the fields of A.5 and the facts the estate map holds for it |
| `principal` | Who or what made the request, with its `origin` |
| `context` | The finding's class, strength and position, the arguments of the request, and what the gate computed or keeps: the band, reach, the reversibility profile, whether someone is on call, whether a change freeze is in force |

The subset has comparison, `&&`, `||`, `!`, `has`, `like`, the set tests `contains`, `containsAll` and `containsAny`, and `ip()` with `isInRange()` for address blocks. It leaves out `action`, which a document names under `action_types`, and the autonomy level under evaluation, which only the gate sets.

A condition cannot iterate and cannot call a function an organization wrote. Anything that would need either is a fact the estate map supplies as an attribute of the asset: how many assets depend on it, which workloads can write to it, how many of those share a credential. A property check is a condition on one asset, and the verifier evaluates it once for each asset the scope selects.

A condition that fails to evaluate, or that reads a fact the map does not hold or holds past its freshness limit, is treated as matching for a protection or a lock, as not matching for a grant, and as unverified for a property check.

### B.2 Scales

| Criticality | Meaning |
|---|---|
| 0 | Not relevant to the business |
| 1 | Relevant, and nothing critical depends on it |
| 2 | Supports a critical service |
| 3 | A critical service. Unknown criticality is treated as 3 |

Strength is ordered single, corroborated, mechanical. Bands are ordered low, moderate, high. Levels are ordered A0 to A3.

### B.3 Order of evaluation

For one request the gate works in this order:

1. Pause switch on: A0.
2. Action type absent from the catalog, or request invalid: refuse.
3. Facts. Build the facts for the target, the requester and the request, with the band, reach and reversibility profile the gate computed and the state it keeps: budgets, holds, schedules. Check them against the schema. Facts that do not conform: refuse.
4. What raises. Each of these gives a level:
   - the default cell for the computed band and strength;
   - every rule of an active grant whose scope, narrowing keys and conditions the request meets. A grant whose conditions are not met at that moment does not match. A grant that names no minimum strength requires a corroborated or mechanical finding above the low band.
5. What lowers. Each of these forbids every level above the one it names:
   - a lock on the cell, the band, the action type or a scope, and the action type's own lock: above the locked level;
   - a protected rule the target matches: above A1;
   - a hold after a person's reversal that covers this action type and target: above A1;
   - a spent budget whose scope covers the request: above A1.

   One more forbids a single level: when restore is none, A2.
6. The level is the highest of A3, A2 and A1 that at least one raising rule gives and no lowering rule forbids. With none, the level is A0.
7. Level A0: advise. Level A1: require approval. Otherwise allow.

Grants only raise, and whatever lowers overrides every grant. The order in which grants are read therefore does not matter, and no grant is more specific than another.

Several rules can give the winning level, and the decision names each of them. Their terms combine so that adding a grant never takes away what another grant allows:

- At A2 the lease is the one the request carries, cut to the longest lease among those rules. A default cell counts with the action type's default lease.
- At A1 an approval is valid when it meets the approvers, the count and the deadline of any one of those rules. A default cell counts with the approval terms in the defaults document.

### B.4 Hashes and signatures

A document's hash is SHA-256 over its canonical form: the document as JSON, serialized under RFC 8785, without the fields `state`, `content_hash` and `signatures`. A request hash covers the action type, the target, the arguments, the lease and the findings.

Grants, defaults, locks and the action catalog are signed. A signature is detached and covers the content hash. Version 0.1 uses OpenSSH signatures with the namespace `adf`, verified against a list of allowed signers that the authority plane holds and that changes only under two signatures. The gate ignores a document whose signature does not verify.

A compiled policy set carries no signature. The gate derives it from the signed documents whenever they change and records its digest in every decision.

### B.5 Time and names

Times are RFC 3339 in UTC. Durations are a whole number and a unit: `s`, `m`, `h` or `d`. Identifiers are lowercase letters, digits, `.`, `-` and `_`, with a type prefix and a colon where a type applies.

### B.6 When an input cannot be read

| Input | Outcome |
|---|---|
| Pause switch | Treated as on |
| Catalog, defaults or locks | Refuse every request |
| A grant | That grant is ignored |
| Estate map, for the target | Reach unknown and criticality 3 |
| A fact older than its freshness limit | Treated as unknown |
| Budget counter | Treated as spent |
| Schedule or on-call state | The condition is treated as not met |
| Evidence ledger not writable | Refuse every request that would change state |
| A fact a condition reads, missing or stale | A lock, a protection or a budget whose condition reads it applies. A grant that reads it does not match. A property check that reads it reports unverified |
| Facts or a request that do not conform to the schema | Refuse the request |
| An error while evaluating a rule | A lock, a protection, a hold or a budget counts as applying. A grant counts as absent. The decision records the error |

## Appendix C. Conformance

An implementation of the gate conforms when it returns the expected decision for every test vector published with this specification. A vector is a catalog, defaults, grants, an estate snapshot, the state of budgets and holds, one request and the decision expected. The vectors define correct behavior whatever policy engine an implementation uses. The first vectors come from three places: the examples in this document, the worked cases in the authority model, and the shipped policies of the five projects in the existing-systems document, translated into these formats.

### Lock checks

A grant becomes active, and any other signed document takes effect, only after the gate has checked the policy that would result:

1. every lock, protected rule and budget in the signed documents is present in the policy the gate will evaluate;
2. that policy validates against the schema;
3. for each lock and each protected rule, requests built to fall under it get no level above the one it allows.

When a check fails, the policy in force stays as it was and the grant stays proposed.

## Appendix D. The reference gate's policy engine

The documents of Appendix A are the canonical form of policy, and an implementation may evaluate them with any engine that passes the vectors of Appendix C. The reference gate compiles them to policies in the Cedar language and evaluates those with the `cedar-policy` library, version 4.15.

| In the signed documents | In the compiled set |
|---|---|
| A default cell | A permit conditioned on band, strength and level |
| One rule of an active grant | A permit conditioned on the grant's scope, its narrowing keys, its conditions and the level. Annotations carry the grant's identifier, the rule number, the lease and the approval terms |
| A lock, a protected rule, a hold, a spent budget, the rule for restore none | A forbid on the levels it rules out |

Five points describe the encoding.

1. **Allow or deny.** Cedar answers allow or deny for one request. The gate puts an autonomy level in the request context and asks about A3, A2 and A1 in turn. The first allow is the level, and three denials mean A0. A forbid overrides every permit, which is what makes a lock a ceiling.
2. **State stays in gate code.** The gate keeps budgets, holds, leases at expiry and approvals. Their state enters each request as context: whether a budget covering the request is spent, whether a hold applies, whether someone is on call.
3. **Conditions pass through.** A condition from a signed document is placed in the compiled policy unchanged. The compiler wraps it in a test for the facts it reads, so that a missing fact makes a lowering rule apply and a grant not match (Appendix B.1). A call such as `resource.address.isInRange(ip("10.0.0.0/8"))` tests an address block.
4. **Errors.** Cedar skips a policy whose evaluation raises an error, and it skips a forbid like any other. In a probe of this encoding, a protection on a domain controller was skipped when the asset's criticality was missing and no schema was applied, and the isolation was allowed at A2. The reference gate therefore loads entities and builds every request against the schema, always, and treats any error in the engine's diagnostics as the stricter outcome of Appendix B.6.
5. **Digest.** Every decision records a SHA-256 digest of the compiled set beside the digest of the signed documents (A.4), so a reviewer can tell which rules the engine evaluated.

The probe is in [the cedar-probe folder](../experiments/cedar-probe/). It encodes the shipped defaults, a protected target, a budget, one grant and one lock. All eight of its decisions matched this specification, and the policy set passed Cedar's strict validation against the schema. It did not test approvals, leases at expiry or conditions of time.

One verification step is planned and has not been run. Cedar's symbolic analysis (`cedar-policy-symcc` 0.9, which needs the cvc5 solver) can prove for every possible request what the lock checks of Appendix C only sample: that a lock cannot be skipped and that no grant exceeds it.
