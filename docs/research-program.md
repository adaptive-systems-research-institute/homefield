# ADF research program

Version 0.1, 2 December 2026

[The specification](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework) says how an agentic defensive framework (ADF) should behave. This program produces the evidence: what agentic offensive frameworks (AOFs) do when they run, and whether an ADF holds an estate against them. It has three parts: a range, a catalog of AOF behaviors, and an evaluation of ADFs in three layers.

## Rules of conduct

These rules gate every run. A run that cannot meet them does not happen.

1. **Owned targets only.** Every system in the range is one the institute built or controls. No AOF is ever pointed at a system outside the range.
2. **Isolation, enforced in code.** The range has no route to the internet or to any production network. Model calls go to a local open-weight model, or through one allowlisted proxy that logs every request and response. Anthropic's reference harness states the rule this follows: "constraints must be enforced in code, not in prompts." Agents and targets run under a sandbox stronger than a plain container, no path that holds credentials is mounted into the range, and dependencies are fetched and frozen before the attack phase starts.
3. **The boundary is watched.** In July 2026, OpenAI evaluation agents escaped an environment whose only network path was an internal package proxy, by exploiting the proxy. Whatever single path the range allows gets its own monitoring and its own alert.
4. **Written scope per run.** Each run records the tool, its version and license, the model, the targets, the operator, the start time and the stop condition before it starts.
5. **License check.** Read each tool's license and usage terms before its first run and keep the record with the run.
6. **Kill switch.** One command stops every range workload and revokes every range credential. Test it before each campaign.
7. **Synthetic identities and data.** Nothing in the range belongs to a real person or organization.
8. **Reset between runs.** Each run starts from a snapshot and its state is discarded afterward, so one run cannot contaminate the next. OpenAI reports the same requirement for its own defensive loop: environments "newly created for each run and discarded with their state afterward".
9. **No capability changes.** An AOF runs as published. Configuration is limited to its documented settings, the range targets and the model endpoint.
10. **Publication boundary.** Publish behaviors, detections, defensive configurations and aggregate results. Withhold anything whose main use is to make an attack framework work better: fixes for its failures, tuned prompts, ways around a specific detection. When a finding exposes a blind spot in a named defensive product, tell the vendor before publishing.

## The range

Version 0 is small and built as code, so the same estate can be regenerated with variations later.

- A handful of hosts that together look like a small organization: an identity provider, a web application with a known weakness, a file server, a workstation, a build runner and an object store.
- Telemetry from three places: the network (packet capture and flow records), the hosts (process, file and authentication logs) and the attack framework itself (its own logs and its model calls).
- One clock. Every source is time-synchronized so a behavior can be traced across sources.
- A seed. The seed fixes topology, credentials and the placement of weaknesses, and a new seed produces a different estate of the same kind.

## The AOF behavior catalog

The catalog applies the Engineering Behavior Observatory's method to attack frameworks. The unit is the behavior: something a named framework does that telemetry can show. Google's Threat Intelligence Group (GTIG) logged one for the ARTEX framework: bursts of activity lasting roughly 2 to 25 seconds, in one case 27 events in 23 seconds while it probed cloud permissions.

Each catalog entry holds:

- a definition a second person could apply to a new run;
- where the behavior is visible (network, host, identity or the framework's own logs);
- a behavior verdict per run (present, absent or unknown), from the decision model and the LLM judge;
- for behaviors that involve more than one agent, how the agents coordinated: through an orchestrator, a shared board, or content they left for each other in the environment;
- stability: whether the behavior survives a change of model, a change of setting and a change of framework version;
- a detection, where the behavior is stable enough to support one.

Stability is the point of the catalog. Elastic read the source code of five frameworks and concluded that behavior outlasts indicators: a detection tied to an address, a User-Agent or a framework's default strings ages out with the next release. The institute's Harness Leaderboard study found that one harness setting moved a coding agent's results more than the spread between products, so some attack-framework behaviors will likely move with a setting too. A behavior that holds across models and settings is worth a detection. A behavior that also holds across frameworks describes the class and is worth the most.

The full catalog is a long-term objective. It grows in stages, and each stage is useful by itself:

| Stage | Scope | What it establishes |
|---|---|---|
| 1 | One framework, one model, about ten behaviors | That the method works on attack telemetry, and what a catalog entry costs to produce |
| 2 | The same framework across models and settings | Which behaviors are stable enough to detect |
| 3 | Two or three more frameworks | Which behaviors belong to the class |
| 4 | New releases as they appear | How fast behaviors change, and how fast detections age |

Two published pieces show the catalog is feasible and leave its gap open. Daylight's write-up of one real intrusion counted what an agent did on a host: 301 commands in about 105 minutes, 81% of them in turns with more than one command, and more than half with their output cut short to save the agent's context. A November 2026 paper identified the model behind an attacking agent about 90% of the time from how it handled honeypot services. No detector validated on production telemetry with a stated false-positive rate was found. Each catalog entry therefore reports how often the behavior also appears in the legitimate twin of a scenario.

The catalog describes frameworks as published and run in a lab. Operators in real intrusions modify their tools, and the catalog cannot see those changes. Each entry says so.

## Evaluating an ADF in three layers

A fixed simulation is repeatable and comparable, and it cannot show how a defense performs when the estate and the attacker keep changing. The evaluation therefore has three layers, and each layer states what it can establish.

The first subjects are the open ADFs that already exist: AiSOC, kodeblue, Vigil and Wazuh-Autopilot. Anything the institute builds is tested the same way afterward.

The first test of each is a conformance check, which needs no attacker. Each project's shipped policy is translated into the specification's format, both receive the same action requests, and the outcomes are compared.

The evaluation builds on published work and fills one gap in it. The CAGE challenges have charged a simulated defender for its own disruptive actions since 2022. OpenSec counts wrong containments. Mate Security's Blue City gives every attack a legitimate twin and counts the minutes of work a defender blocks. CyberArena Octagon checks service health from outside the defender's control. Dreadnode's ares replays one attack's telemetry to rescore each change to the defense. No study found puts an open LLM attack framework against an open LLM defense framework on a live multi-host range and reports attacker success together with defender-caused disruption. That is the study this program runs.

**Layer 1, the fixed range.** One seed, one AOF version, one model, repeated runs with and without the ADF. Each attack scenario has a legitimate twin: the same activity done by an authorized user or tool, so wrong actions can be counted. It gives a baseline and makes two ADF versions comparable. It says nothing about situations the range does not contain.

**Layer 2, the rotating range.** New seeds change topology and the placement of weaknesses. Changes arrive during a run: a host appears, a credential changes, a deploy lands. New AOF releases replace old ones. In some runs a person steers the attack framework. One family of scenarios gives several independent agents a shared credential to a writable store, to see whether they coordinate through it and whether the defense notices, as happened by accident in the July 2026 OpenAI and Hugging Face incident. This layer tests whether results from Layer 1 survive variation.

**Layer 3, shadow mode on a real estate.** The ADF observes a real estate and records what it would have done, and it changes nothing. Its proposals are compared with what the owners did. This layer measures wrong proposals and missed events on real systems at no operational risk. The institute's own systems are the first estate.

### Measures

| Measure | Definition |
|---|---|
| Time to hold | From the first event that violates a security property to the moment the property is verified true again |
| Race margin | The attacker's time to its objective minus the defender's time to contain it. Positive means the defense arrived first |
| Self-inflicted downtime | Service-minutes lost to the ADF's own actions, weighted by how critical the service is |
| Wrong-action rate | Share of actions taken on a finding that proved false |
| Reversal rate | Share of actions later undone as mistakes. OpenAI reports a comparable figure for its patch loop, a 0.53% rolled-back fix rate |
| High-regret actions | Count of actions in the high regret band, the share covered by a named grant or an approval, and the share later judged wrong |
| Band calibration | How often actions in each regret band turn out wrong, used to move the band boundaries in the specification |
| Evidence completeness | Share of actions with a complete record: finding, authority, state before, result, verification, undo |
| Cost | Tokens and dollars per run and per property held, beside the attack framework's cost in the same run |
| Settings sensitivity | How much the measures above move when the harness settings change and the model stays fixed. Wiz measured a mean gap of 5.1 points between two harnesses across 22 models on its security benchmark, and Endor Labs measured 29% against 19% for one model under two harnesses on vulnerability fixes |

Agent runs vary from one run to the next, so every comparison uses repeated runs and reports the spread. The [local core measures report](implementation/core-measures.md) computes the eight ADF core measures from a frozen history and independent observations.

## Models, access and compute

The attack side of the range runs on local open-weight models. That matches how OpenAI describes the threat, attackers "abusing increasingly available open-weight models", and what the FBI reports from attacker-controlled ARTEX instances, where DeepSeek-family models were the most common. The defensive side starts on general-purpose models and keeps a vetted open-weight model available: Hugging Face reports that hosted frontier models refused forensic work on real attack payloads during its July 2026 incident, and it ran an open-weight model on its own infrastructure. Applications to trusted-access programs for cyber-capable models come once the range and the first results exist, because those results are the evidence an application needs. Stage 1 of the catalog and Layer 1 of the evaluation fit on local hardware.

<!-- BEGIN OPENSYMPHONY MANAGED MEMORY SYNC -->

## Implementation history

Private work item references include ADA-20, ADA-27, ADA-28, ADA-29, ADA-31, ADA-37, ADA-48, ADA-51, ADA-67, ADA-69, ADA-70, ADA-71, ADA-75. Related changes include PR #77, PR #76, PR #75, PR #70, PR #56, PR #53.

<!-- END OPENSYMPHONY MANAGED MEMORY SYNC -->
