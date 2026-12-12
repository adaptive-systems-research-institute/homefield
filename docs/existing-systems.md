# Existing systems measured against the specification

Version 0.1, 8 December 2026

Five open-source projects already limit what defensive agents may do and enforce the limits in code. This document reads their policy models from source, sets them beside the [specification](../spec/adf-spec.md), and records what the specification takes from them, where they disagree with each other, and what none of them has. It also places Shirudo, which works at a different layer.

Everything here comes from reading source at the commits named below. Nothing was installed or run.

## What was read

| Project | License | Commit read | Where its policy lives |
|---|---|---|---|
| AiSOC | AGPL-3.0 | `2400daa`, release v24.4.0, 8 Dec 2026 | A contract for each of 76 action verbs in code; per-tenant tier, overrides, allow-list entries and earned grants in a database |
| kodeblue | Apache-2.0 | `0ec16f8`, 22 Nov 2026 | A root-owned TOML file on each server, settings a fleet hub may tighten, and approved containment rules |
| aegis | MIT | `5d976be`, 18 Nov 2026, no release | A Rego program the operator owns, with approval rules in a TOML file |
| Vigil | Apache-2.0 | `877f00b` | One stored "autonomy ceiling", an effect class per outside tool, and an optional Git directory of declared intent |
| Wazuh-Autopilot | MIT | `07da85f` | One JSON policy, a nine-action catalog in code, and a cap per agent |

## Where the five agree

Independent teams reached the same answers on eight points. The specification holds each of them.

1. **Authority attaches to the action type.** Every project classifies each kind of action once and grades requests against that class. AiSOC states the reason: "Impact is a property of the action, not of the confidence in the finding."
2. **A check outside the model decides.** kodeblue runs a root helper behind a socket that re-reads a root-owned file. Wazuh-Autopilot withholds state-changing tools from agents with a tool filter and a hook. aegis and AiSOC route every request through one dispatcher. Vigil has one door for tool calls.
3. **Three outcomes.** Run, wait for a person, or refuse.
4. **Tightening is open and loosening needs a person.** Vigil's README puts it as "the system can only demote its own autonomy, and only humans can promote it", and a service account there may lower a setting and may not raise one. In kodeblue "pausing is always allowed (it only takes power away)", and a fleet hub can tighten a server's policy and cannot loosen it. AiSOC composes every input in one direction, so that no tenant setting lowers a floor an action's contract sets.
5. **An approval covers one exact request.** kodeblue binds an approval to a hash of the rule the person saw. Vigil binds it to one tool call with one set of arguments and to a hash of the tool's definition. aegis consumes one approval per attempt and evaluates its policy again when the action runs.
6. **The asker cannot approve.** AiSOC, aegis, Vigil and Wazuh-Autopilot each separate the requester from the approver or support a two-person rule.
7. **What the system may stop looking at is governed too.** Closing a case, dismissing a finding and adding an exception are gated acts in Vigil. kodeblue names detections a model can never close, and its allow rules expire. AiSOC removed a rule that let repeated model verdicts close future alerts and now holds that "Only a human-confirmed prior suppresses."
8. **Unreadable means stricter.** Wazuh-Autopilot's policy engine: "anything uncertain resolves to the more restrictive outcome." AiSOC records a cautious choice for each input it might fail to read.

Two projects go further on one point. AiSOC and Vigil both let autonomy be earned from measured agreement with people and take it away automatically. AiSOC requires at least 100 labelled decisions with at least 30 malicious before a grant, and demotes on drift. Vigil stores the model a tier was earned on and drops the tier when agreement falls or the model changes.

## Where they differ

### Is the top of the range closed to automation?

| Project | Position |
|---|---|
| AiSOC | Closed. Actions classed "severe" always need a person and "irreversible" ones cannot run from the platform: "No autonomy tier may execute these, ever." No shipped verb is classed irreversible; an action with no declared contract is treated as one |
| Wazuh-Autopilot | Closed. An action with critical risk is never automatic |
| Vigil | Open by a separate switch. Acting on reversible tools and acting on irreversible tools are two flags, both off until a person raises them |
| kodeblue | Open with checks. Killing a process cannot be undone, and in its automatic mode kodeblue does it when the process itself looks like attacker tooling at that moment |
| aegis | The operator's policy decides. Its sample policy allows containment without approval only when the request carries a bounded time after which it reverts |

AiSOC gives the strongest statement of the cautious position: "The cost of an unnecessary approval is a few minutes of analyst time. The cost of a wrong autonomous containment is an outage plus the organisational trust needed to ever enable autonomy again, and that second one does not come back."

The specification's defaults already send high-regret actions to a person. It differs from AiSOC in letting owners grant otherwise, and it lets an organization adopt AiSOC's position by locking the high band.

### Does a model's confidence authorize an action?

AiSOC and Wazuh-Autopilot set numeric floors on a confidence value the agent supplies: 0.90, 0.98 and 0.99 by impact class in AiSOC, and 0.85 to 0.95 by action in Wazuh-Autopilot. Vigil, kodeblue and aegis take no confidence as input to an action. Vigil's code says so in a comment. None of the five requires two independent sources to agree before acting.

### Do effects expire?

Only in aegis, where a request can carry a time after which the action reverts unless a person confirms, extends or ends it. kodeblue's documentation says "A blocked address stays blocked". Wazuh-Autopilot's blocks are permanent until rolled back.

### Other differences

- **Rate limits.** kodeblue caps actions per hour on each server and per rule. Wazuh-Autopilot caps each action type per hour. Vigil caps unattended releases per hour. AiSOC and aegis have no cap at the point of dispatch.
- **The finding as an input.** Only kodeblue's containment rules key on which detection fired. The others key on the action, the target, and in two cases a confidence number.
- **Reversibility vocabulary.** AiSOC uses five values and argues for them: "'Reversible' is not one thing, and collapsing it into a boolean forces wrong answers." The other four use a yes-or-no.

## Crosswalks

### Autonomy levels

| Specification | AiSOC | kodeblue | aegis | Vigil | Wazuh-Autopilot |
|---|---|---|---|---|---|
| A0, advise | Tier L0 or L1; outcome blocked or preview | `off` | `deny`, or a dry run | Tier `assist` | `observe`; `recommend`, where a person approves and executes |
| A1, prepare | Queued for an analyst or a mandatory human | `recommend` | `require_approval` | Every approval row | `supervised` |
| A2, act on a lease | No equivalent in force | No equivalent | `allow` with a revert time | No equivalent | No equivalent |
| A3, act and hold | Automatic | `contain` | `allow` | Tier `act` | `autonomous` |

### Action classes, nearest equivalents

| Regret band | AiSOC impact | Wazuh-Autopilot risk | Vigil effect class | aegis tier |
|---|---|---|---|---|
| Low | read_only, low | low | read, read_unverified | auto |
| Moderate | moderate, high | medium, high | reversible | gated |
| High | severe, irreversible | critical | irreversible | gated |

The bands are computed for each request from reach, criticality, the reversibility profile and the finding. Each project's class is fixed per action type, with two adjustments in AiSOC: a critical asset raises the class one rank, and a mail action is graded by how many mailboxes it touches.

## What the specification takes from these projects

| In the specification | Seen in |
|---|---|
| A lock that no grant can raise (section 8.3) | AiSOC's contract floors; Wazuh-Autopilot's risk veto |
| Different authority to tighten and to loosen, and layers that only tighten (sections 8.6 and 15.7) | Vigil, kodeblue, AiSOC |
| Approvals bound to a hash of the request and consumed once; asker and approver differ (section 8.7) | kodeblue, Vigil, aegis, AiSOC |
| The decision checked again at execution (section 8.7) | aegis |
| Earned autonomy with recorded evidence and automatic demotion, including on a change of model (section 15.1) | AiSOC, Vigil |
| An undo that is its own action with its own grading (section 7.2) | AiSOC, where re-enabling a user is graded more strictly than disabling one; aegis |
| An expiry undo that does not override a person's later change, and a hold after a person reverses an action (sections 8.4 and 15.2) | aegis: "An automatic revert must not replace a decision of an administrator"; Vigil's seven-day hold |
| Persistence as part of reversibility (section 7.2) | AiSOC's "self-healing" reversal |
| Dispositions as governed actions with expiry (section 15.9) | Vigil, kodeblue, AiSOC |
| Conditions of time on a grant: working hours, someone on call, no change freeze (section 15.3) | AiSOC's response schedule; Wazuh-Autopilot's business hours |
| The origin of a request as a condition (section 15.4) | aegis, which lets a policy give a model's draft less authority than an operator's playbook; Vigil; kodeblue |
| Agents may propose a grant and must cite earlier findings (section 15.8) | kodeblue's containment rules, which need two prior incidents |
| A stated reason when an action cannot be verified (section 7.1) | AiSOC's verification gap |
| Pinned tool definitions (section 15.10) | Vigil |
| A digest of the policy in each record (section 9) | aegis |
| Lifting a pause does not release held actions (section 8.5) | Vigil |
| One rate limit for each action type, counted per hour (section 8.5) | Wazuh-Autopilot |

## What none of the five has

- **A map of the estate that prices an action.** AiSOC's README says "There is no discovery." Reach in the five is a fixed property of the action type, a count in the request, or a protected list. None computes what depends on a target.
- **Finding strength and corroboration.** No project asks whether a finding was checked mechanically or confirmed by a second independent source.
- **The intruder's position.** No project distinguishes acting on an outside source from acting on an intruder who already holds access.
- **Leases as the normal case.** One of five implements them.
- **A format another project could read.** Python contracts, TOML keys, a Rego program, a stored row and a JSON object.

## What the grant format cannot say

- **A program.** aegis policies are Rego and can compute anything. A grant is a declaration. The shipped aegis policies translate, and an arbitrary one does not.
- **Checks on live host state as policy.** kodeblue protects whatever is the gateway, a resolver or a live SSH session at that moment. In the specification these are preconditions of an action type, which works only if the estate map knows the same facts.
- **Two gates for one call.** Vigil treats a run a person started differently from an unattended one at the same door. The origin condition (section 15.4) covers the common case and not Vigil's full logic.
- **Which detection fired.** kodeblue's containment rules key on the detection that fired. A grant names action types and a scope, so a translated rule keeps the action and loses the trigger.
- **A cap per server or per rule.** kodeblue counts actions per hour on each server and for each rule. The specification keeps one rate limit per action type.

## Three translations

A kodeblue containment rule becomes a grant, with its duration and its cap on the action type:

```yaml
kind: grant
id: cr-block-ssh-bruteforce
state: active
signatures: [cr-block-ssh-bruteforce.sig]   # kodeblue binds a person's approval to a hash of the rule
expires: 2027-03-08                   # kodeblue: days, 1 to 90
scope: resource.address.isInRange(ip("0.0.0.0/0"))   # kodeblue: scope.cidr
action_types: [block_ip]
level: A3
```

```yaml
kind: action_type
id: block_ip
lease: none                           # kodeblue sets no duration on a block
rate_limit: 6                         # kodeblue: max_per_hour, which it counts for each rule
```

A Wazuh-Autopilot action rule lands on the action type and in the approval terms of the defaults. Its `min_confidence` is a confidence floor, which the specification carries as an optional field on a grant (section 15.5).

```yaml
kind: action_type
id: isolate_host
lock: A1                              # "supervised": a person approves, the platform executes
rate_limit: 3                         # max_per_hour
```

```yaml
kind: defaults
approval:
  moderate: {approvers: [analyst], needed: 1, deadline: 60m}   # approval_expiry_minutes
```

An AiSOC contract becomes an action type, and its floor becomes a lock:

```yaml
kind: action_type
id: isolate_host
reversibility:
  restore: exact                      # reversal: platform
  persistence: until_undone
  undo: unisolate_host                # reverse_capability
verification: A probe confirms the host's containment state.   # has_verification_probe
lock: A1                              # approval: analyst, a floor no tenant setting lowers
```

## Shirudo and the tools beneath

Shirudo, announced by OpenAI and Cisco on 23 November 2026, is an open-source runtime (BSD-2-Clause) that loads and unloads signed mitigations on running Linux systems. It sits under an ADF as an actuator.

| Question | Shirudo, from the pages read | What an ADF adds |
|---|---|---|
| Who may deploy a mitigation? | Whoever holds a trusted signing key; no target holds one | Grants: which agents may request which mitigations, on what findings |
| On how many systems? | Selectors by kernel, architecture and node label. "An entry without a selector applies everywhere." | Reach computed from the estate map, staged rollout, rate limits |
| For how long? | Until unloaded or the system reboots | Leases |
| How is it undone? | A signed unload directive built with the mitigation | The undo's own grading |
| What is recorded? | Each load and unload, in a TPM-backed register verified offline | The finding, the grant and the reasoning behind the load |
| Is it right? | A signature "says nothing about whether the upatch is correct" | Shadow mode, verification, regret |

On the vulnerability side, OpenAI's `codex-security`, Anthropic's reference harness and the AIxCC systems find and fix flaws in code. They cover the Model and Harden functions and leave runtime actions to others.

## The check that remains

Reading source shows that the formats can say what these projects enforce. It does not show that a gate built on the specification would decide the same way. The range work for this is mechanical: translate each project's shipped policy into Appendix A's format, send both the same requests, and compare outcomes.
