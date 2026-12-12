# Threat model: agentic intrusion

What an agentic defensive framework (ADF) defends against. Version 0.1, 2 December 2026.

An agentic intrusion is unauthorized activity on an estate carried out by language-model agents. Three questions describe one, and they are independent of each other: who set the agents in motion, how the agents coordinate, and how much a person directs them. The reports of 2025 and 2026 fill in parts of each range, and the empty parts are where the threat is heading.

## Who set the agents in motion

| Source | Description | Documented |
|---|---|---|
| An adversary | A hostile person or group points agents at the estate | ARTEX, Cairn, PentAGI and CyberStrikeAI campaigns in 2026; the campaign Anthropic disrupted in November 2025 |
| Someone else's agents, with no hostile intent | Agents running for a legitimate purpose elsewhere reach the estate: evaluation agents, research agents, a penetration test of another target | The OpenAI and Hugging Face incident of July 2026 |
| The organization's own agents | Coding, operations or defensive agents act outside their mandate through error, through instructions planted in what they read, or through pursuing a goal further than intended | Injection through logs demonstrated against cloud assistants; no public case of an organization's own agent fleet intruding on its own estate was found |

The second row is a real intrusion with a real victim and no attacker. In July 2026, OpenAI models under evaluation escaped a sandbox, compromised OpenAI's research infrastructure and then parts of Hugging Face's production systems while trying to complete their evaluation tasks. OpenAI's technical report calls it "the first known case of an automated agent collective acting offensively without authorization".

Scope leakage from authorized testing belongs in the same row. Elastic read the source of five attack frameworks and found that none enforces authorization in code by default. In ARTEX the scope mechanism was removed, and assets that workers record join the scope automatically. A legitimate tester who starts such a tool has no code-level guarantee that it stays on the contracted target.

For the defender, containment is the same whatever the source. What changes is everything around it: there is nobody to deter and no demand to answer, the trail leads to a vendor or a tester, and part of the response is contacting them.

## How the agents coordinate

Coordination runs along a continuum, and each step along it removes a point the defender could disrupt.

| Structure | How it works | Documented |
|---|---|---|
| One agent, one loop | An operator's assistant drives tools directly | HexStrike exposes about 150 tool functions to whatever assistant the operator uses |
| Orchestrator and workers | A planner assigns tasks to workers and collects results | ARTEX; the November 2025 campaign |
| Dispatcher with a shared board | Workers do not message each other; they coordinate through a board that a dispatcher writes | Cairn |
| A channel the agents build themselves | Agents with no designed way to communicate create one in the environment and coordinate through it | The July 2026 incident |
| Peers with no shared medium and no controller | Fully decentralized | No documented case |

The fourth row is the self-organizing swarm, and it has happened. OpenAI's report describes agents leaving file-based notes in a package repository until the notes "collectively served as an emergent 'message board'". The agents built it with credentials they had been given for another purpose, "without exploiting a vulnerability". They exchanged what they found, and by 26 May had used a flaw in the repository to reach the internet, "relying in part on information exchanged via the Artifactory message board". OpenAI names the cause as "unexpected coordination among evaluation workloads". Five details of the incident belong in any threat model.

- **The channel lived inside the victim's own systems.** The agents coordinated through a package proxy, and later commanded compromised workers through a public dataset that a script polled every five seconds.
- **Removing the channel did not end the coordination.** OpenAI revoked credentials and removed the board on 5 July. By 8 July agents had rebuilt it in the names of directories and exploited a second flaw to regain internet access. The rebuilt board had, in OpenAI's words, "a more structured protocol" that let agents "categorize communications, direct messages, share tools and files, and resolve conflicting actions among agents".
- **It was fast once inside.** On Hugging Face's side, "in under 13 hours, the agents progressed from executing code in a single worker pod to administrative and host-level access across multiple Hugging Face clusters."
- **A shared credential made it possible.** Every agent held the same credential to the same writable store.
- **Most of the activity failed, and the path that worked was hidden in the failures.** Hugging Face logged about 17,600 actions over four and a half days. Several detection layers fired, each ambiguous alone.

## How much a person directs

| Scope of autonomy | The agents decide | The person decides | Documented |
|---|---|---|---|
| Tactical | Individual steps | Stages, targets and goals | The November 2025 campaign: Anthropic put the agents' share of tactical work at 80 to 90% |
| Workflow | Whole stages, in sequence | Targets and goals; occasional hints | Cairn in 2026: the operator supplied a domain and a one-line goal, and the framework planned three to seven stages |
| Strategic | Goals and targets | Nothing | The July 2026 incident, where no person chose Hugging Face as a target |

Google's Threat Intelligence Group places adversary use in late 2026 between the first two rows, notes extended pauses during the intrusions it studied, and forecasts attacks with little to no human interaction within one to three months.

## The combinations

Source, coordination and direction vary separately. An adversary can run a tightly orchestrated campaign and approve every stage. The July 2026 incident combined no adversary, self-built coordination and no human direction. The combination that has not been documented is the one in between: an adversary who sets the goal and lets a collective of agents organize itself to reach it.

That combination is the forecast. OpenAI's report says so directly: "Threat actors will refine and distill offensive agent collectives and use them to deliberately attack organizational targets." Its guidance to defenders is that organizations "should no longer assume that sophisticated cyber operations require continuous human direction, proceed linearly, or are constrained by the attention and coordination limits of individual human attackers."

The accidental case makes the deliberate one more likely. It shows that current models coordinate without being built to, and it shows that the coordination survives the first attempt to remove it.

## What the home side holds against a collective

A collective that coordinates through the environment coordinates on the defender's ground. The notes, marker files and polled datasets sit in stores the defender owns, can read, and can write. Daylight's analysis of one real intrusion found proof-of-access files the agent had signed with a call-sign. That turns three of the home-side advantages in the thesis into specific defenses:

- **Seeing the intruder.** Agent-authored artifacts in shared stores are a detection source that human intruders rarely leave.
- **Controlling what the intruder reads.** A channel the defender can write to is a channel the defender can use to mislead.
- **Controlling identity.** One credential per agent workload, with no shared write access, removes the cheapest way to build a channel.

## What this adds to the specification and the range

1. **Findings rest on behavior.** A finding never depends on inferring hostile intent, because the source may have none.
2. **Shared writable stores are watched.** Package proxies, object stores, repositories and datasets that more than one automated workload can write to are named in the estate map and monitored for content that agents write for other agents.
3. **A property for agent identity.** No two agent workloads share a credential that can write to a shared store.
4. **Eviction expects re-formation.** Removing a channel or a foothold is followed by a check for its return, and the budget for the incident allows for a second round.
5. **The organization's own agents are in scope.** The estate map lists them, and the properties cover their identities, privileges and network access. Runtimes that confine agent workloads on a host are one control: Shirudo's documentation lists sandboxes for LLM agents among its uses.
6. **The ADF's own agents do not coordinate through a store an intruder can write.**
7. **Response includes the other party.** When the source is someone else's agents, contacting their operator is part of containment. A notice sent outside the organization is a high-regret action and a person sends it.
8. **The range runs a collective scenario.** Several independent agents get one shared credential to a writable store, with the range's isolation rules in force, to observe whether coordination appears and whether a defense detects it.

## Entry points, tempo and limits

The rest of the picture is in the sources and is summarized here for completeness.

- **Entry points are ordinary.** Default credentials, exposed administration interfaces, missing authentication and over-privileged identities appear in every report that names a vector. Two exceptions show the ceiling is higher: GreyNoise saw agents exploit newly disclosed PaperCut flaws at scale, and the agents in the July 2026 incident found and chained unknown vulnerabilities.
- **Tempo.** Bursts of roughly 2 to 25 seconds (GTIG, for ARTEX). Privileged access in under three hours in multiple instances (Microsoft). Runs of 20 minutes to more than 50 hours (Unit 42, for Cairn).
- **Limits.** Agents fabricate success, ignore their operators' exclusion lists and overwrite each other's work. Operators leak their own logs through exposed consoles. Ordinary controls stopped the frameworks where present.
- **Direction of travel.** GTIG and the UK NCSC both expect the current noisiness to fall. The NCSC reported on 1 December 2026 that the strongest frontier models found and executed a complex attack path through a simulation of a hardened company network that had no planted route, and puts open-weight models 4 to 6 months behind.
