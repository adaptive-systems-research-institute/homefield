# What a defensive agent may do without asking

Design rationale for the authority model in the ADF specification. Version 0.1, 2 December 2026.

## The quantity that governs is regret

An agentic defensive framework (ADF) has to decide, for every action, whether an agent takes it alone, takes it for a limited time, prepares it for a person, or only recommends it. The specification bases that decision on regret: what the organization loses because the ADF acted, set against what it loses because the ADF waited. Regret comes from three places.

- **Wrong-target regret.** The finding was false and the action hit something legitimate. A user is locked out, a service goes down, a file is gone.
- **Side-effect regret.** The finding was true and the action still cost something: evidence destroyed, an intruder warned before it was fully removed, a dependent system broken.
- **Waiting regret.** The finding was true and nothing happened while a person decided. Google's Threat Intelligence Group logged the ARTEX framework working in bursts of roughly 2 to 25 seconds, and Microsoft saw "multiple instances where the time from initial targeting to privileged access was less than 3 hours." A request for approval that nobody answers expires, and the intruder finishes.

Requiring a person is therefore a decision with a cost of its own. It is the right decision when the first two kinds of regret are large, and the wrong one when they are small and the third is large.

Johns Hopkins APL's IACD program reached the same position for deterministic automation in 2018. It sorted actions by benefit and regret, and its guidance was to "focus on when to take an action in an automated manner instead of whether the action should be automated". Its high-benefit, high-regret quadrant is headed "Risk Posture Defines Automation Opportunities". Its examples of high-benefit, low-regret actions, the ones already automated everywhere, include locking accounts after repeated login failures.

## Reversibility is one input

Reversibility matters because it turns a permanent loss into a temporary one. How much that is worth depends on two other things: how likely the action is to be wrong, and how much the changed thing is worth. Three cases show why reversibility cannot decide the question alone.

**A visible, automatic block is normal practice.** A tool such as fail2ban bans an address after repeated failed logins. The ban is reversible and expires by itself. It also tells the source it has been noticed, and that cannot be taken back. Nobody waits for a person, and the evidence says nobody should: in the password spray Microsoft observed in October 2026, "lockout responses represented nearly 98% of all activity" and "no successful authentication, token issuance, Graph call, or directory change was observed". The control was automatic, visible to the attacker, and decisive. Telling an attacker who holds nothing that it has been seen costs the defender nothing.

**An irreversible action can carry no regret.** A credential found in a public repository has to be revoked. Revocation cannot be undone: the old credential is dead, and the service that used it needs a new one. The finding can be checked mechanically, and the thing destroyed has no value left to protect. Waiting for a person only extends the exposure.

**A reversible action can carry a great deal.** Isolating a host can be undone in seconds. If the host runs a payment system during a sale, or monitors patients, the minutes it was isolated cannot be given back. The action's state is reversible and its consequences are not.

So the specification records reversibility as a profile with several parts, and treats the profile as one of the inputs to regret.

| Part of the profile | Question |
|---|---|
| Restore | Can the earlier state be brought back: exactly, partly, or never? |
| Undo effort | Does undo take an API call, a procedure by one team, or coordination across several? |
| Undo window | Until when is undo possible? Snapshots age out and soft-deleted items are purged |
| Loss while in force | What stops working until the action is undone? |
| Residue | What stays lost after a perfect undo: evidence, a warning given to the intruder, a notice sent outside, business that did not happen |

Preparation changes the profile. A verified snapshot before a configuration change, or a forensic image before a rebuild, moves "never" to "partly" or "exactly". An undo that has never been exercised on this kind of target counts for less than one that has.

Tooling changes the profile too. Shirudo, the open-source Linux runtime OpenAI and Cisco announced in November 2026, loads a signed mitigation into a running system and removes it again without a restart. Its build step produces the unload directive together with the load artifact, so the undo exists, signed, before the action is taken. Mitigating a flaw in a running service used to mean a patch and a restart. Where such a runtime is in place it means loading a shield that can be withdrawn, and the same mitigation sits in a lower band.

## The other inputs

| Input | Question | Where it comes from |
|---|---|---|
| Finding strength | How likely is the finding wrong? Checked mechanically, corroborated by independent sources, or resting on one source | The finding |
| Reach | How many assets and people does the action touch, counting dependents? | The estate map |
| Criticality | How much does the organization depend on what it touches? | The estate map |
| Value destroyed | Is the thing being removed worth anything? A leaked key and a known-malicious file are worth nothing | The action type and the finding |
| Position | Where is the intruder: outside, holding a foothold, or established? | The finding class, where the position addition is in use (specification, section 15.6) |
| Waiting cost | What does the intruder gain in the time a person takes to answer? | The finding class and measured approval times |

Preconditions lower the chance of being wrong, and they are cheap. IACD's method checks an indicator against an allow list of resources the organization uses, and against whether anything in the organization has ever contacted it, before blocking. In its pilots up to 99% of incoming indicators that were not false positives then qualified for automatic blocking. The failures on record are the ones that skipped such checks: in 2010 a McAfee signature update identified a Windows system file as malware and took machines out of service.

## Warning the intruder is priced by position

Whether it matters that an action reveals detection depends on where the intruder is.

- **Outside.** The intruder holds nothing. A block, a lockout or a challenge costs the defender nothing in disclosure. This is where fail2ban, account lockout and rate limits live.
- **Foothold or established.** The intruder holds access the defender may not have fully mapped. A joint advisory from six national agencies lists "mitigating the affected systems before responders can protect and recover data" and preemptive blocking among common mistakes, because the intruder changes methods and the defender loses sight of it. Here disclosure is a real cost when the action removes only part of the intruder's access.

Two findings narrow even that. GTIG observes that current attack frameworks give up stealth for speed, which suits operations where being detected costs the attacker little; against such an attacker the defender loses little by showing its hand, and speed matters more. And in the Tularosa study of professional red teamers, telling attackers that deception was present made the decoys more effective.

The core of the specification leaves position out of the gate's decision for that reason. An addition (section 15.6) lets an action type declare whether an intruder can see it, lets a grant name the positions it covers, and lets a lock hold visible actions for a person until the intruder's access is mapped.

## Prefer the least regret that does the job

When two actions achieve the same effect, the ADF takes the one with less regret. Quarantine a file before deleting it. Disable an account before removing it. Isolate a host before shutting it down, because shutdown loses what is in memory. Rate-limit before blocking. Take the snapshot, then make the change.

## How the decision is made

People weigh regret when they write grants, in advance. The gate applies their answer mechanically. It computes a regret band for each request from the inputs above, looks up the default for that band and that strength of finding, and applies any grant that raises it.

| Regret band | What puts an action here | Examples |
|---|---|---|
| Low | Nothing changes; or the change restores exactly within seconds, touches few non-critical things and expires soon; or nothing of value is destroyed and the finding was checked mechanically | Ban a brute-force source for ten minutes. Lock an account after repeated failures. Revoke a credential found in public. Quarantine a file that matches a known-malicious hash and is absent from the allow list |
| Moderate | Something is lost while the action is in force, or restore is partial, or reach is wider | Isolate a workstation. Revoke a user's sessions. Kill a process on a non-critical host. Disable an account after an impossible sign-in |
| High | Nothing can be restored and something of value is at stake; or reach includes critical services; or undo needs several teams | Rebuild a host. Reset the Kerberos KRBTGT password. Isolate a production database. Delete data. Push a detection rule to every system at once. Notify a regulator or a customer |

The specification gives the exact rule and its three thresholds in section 7.4: a short lease is 15 minutes or less, small reach is one target, and wide reach is more than 25.

Starter defaults, which an organization raises by signing a grant that states its reason and lowers with a lock:

| Regret band | Finding checked mechanically | Finding corroborated | Finding from one source |
|---|---|---|---|
| Low | Act and hold | Act on a lease | Act on a lease |
| Moderate | Act on a lease | Act on a lease | Prepare for approval |
| High | Prepare for approval, or act under a grant that names the action and the scope | Prepare for approval | Recommend |

No band is closed to automation, and the specification ships with none locked. A high-regret action can be granted to agents when the owners decide that waiting costs more. Two people have to sign that grant, and the review that activates it records what is lost and why that is acceptable. The burden rises with the band.

## The cautious position, and how the model holds it

Existing projects disagree about the top of the range, and one of them argues the opposite of this model well. AiSOC classes some actions as never automatic at any confidence, and its source gives the reason: "The cost of an unnecessary approval is a few minutes of analyst time. The cost of a wrong autonomous containment is an outage plus the organisational trust needed to ever enable autonomy again, and that second one does not come back."

That argument adds a term to regret that the bands above leave out: after a bad automatic action, an organization may switch automation off altogether, and every later intrusion is then met at human speed. It weighs most on actions whose harm is visible to the whole business.

The model answers it in two ways. The shipped defaults already send every high-regret action to a person. And an organization can lock a band or an action type, so that no grant raises it, which is AiSOC's position expressed as a choice. What the model does not do is make that choice for everyone, because the cost of an unnecessary approval is only "a few minutes" when someone answers within a few minutes. Of the five projects read, two close the top of the range, one opens it with a separate switch, one automates an action it cannot undo when checks on the target pass, and one leaves it to the operator's policy. [Existing systems](existing-systems.md) has the comparison.

## Reversible actions buy time

When a decision belongs to a person and the intruder will not wait, the ADF takes the lowest-regret action that holds the situation, puts an expiry on it, and escalates. An isolated host can wait an hour for someone to decide whether to rebuild it.

## What this model leaves open

- **Calibration.** The bands are a first cut. The range tests should show how often each band's actions turn out wrong, and move the boundaries.
- **Confidence.** Everything depends on how strong a finding is, and an agent's own estimate of that is unproven. In the OpenSec benchmark two frontier models took a wrong containment action in 82.5% and 97.5% of episodes.
- **Approval load.** Every "prepare for approval" lands on a person. Enough of them and people approve without reading, which OWASP lists as a threat.
- **Signed is not the same as right.** Shirudo's documentation says a signature "proves who built a upatch" and "says nothing about whether the upatch is correct". A mitigation with a ready undo can still break the application it protects while it is loaded, which is why staging and a monitor-only period stay in the model.
- **Consequences the map cannot see.** Loss while in force depends on what the business is doing at that moment. The estate map knows criticality and knows little about timing.
