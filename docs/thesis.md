# The Asymmetric Warfare of Cyberdefense

Agentic defensive frameworks in an age of offensive swarms. Version 0.1, 2 December 2026.

## The argument

Agentic offensive frameworks (AOFs) give attackers mass and tempo: many agents working in parallel, acting in bursts of seconds, for hours on end. Google's Threat Intelligence Group (GTIG) and Mandiant named the class on 30 October 2026. A defender who tries to match that pace with the same kind of automation runs into limits the attacker does not have. Every defensive action lands on the defender's own systems, needs someone's consent, and can cause the outage it was meant to prevent.

The defender is therefore the side that cannot win a symmetric fight. Asymmetric warfare is the method of that side. The defender holds advantages the attacker cannot copy, all of which come from defending home ground, and an agentic defensive framework (ADF) is the system that puts them to work.

## 1. The familiar asymmetry

Security writing has long described the defender's position this way: defenders have to keep everything secured, all the time, and attackers need one vulnerability, once. That is the defender's dilemma, and it has well-known answers.

- Richard Bejtlich named the "Intruder's Dilemma" in 2009: "The defender only needs to detect one of the indicators of the intruder's presence in order to initiate incident response within the enterprise."
- Lockheed Martin's kill chain paper (Hutchins, Cloppert and Amin, 2011) argued that "just one mitigation breaks the chain" and that such aggressors "have no inherent advantage over defenders".
- John Lambert wrote in 2015 that "Defenders think in lists. Attackers think in graphs." The same post states the home-side point: defenders "can have full information about their own network, whereas attackers need to study the network piece by piece."
- Mandiant's 2021 book defined the Defender's Advantage as "the concept that organizations are defending against attacks in their own environment", and added that "organizations struggle to capitalize on this advantage." Its 2026 follow-up on agents says "defenders control the battlespace".
- Andrew Lohn's 2025 study of AI and the offense-defense balance has a section titled "Defenders determine the digital terrain".
- OpenAI names two structural advantages: defenders can give agents direct access to their own code, and they can use frontier models before attackers have equivalents.
- Dave Chismon of the UK NCSC stated the first half of this thesis in September 2026: "Defenders simply cannot put AI to work in the same way attackers can." His advice is that "rather than trying to mimic attackers' use of agentic tooling (and risk breaking things), defenders need to solve the problem by explicitly considering the constraints."

So two claims are established: defenders have advantages on their own ground, and defenders cannot use agents the way attackers do. Three things are missing, and they are what this work adds. No source read applies the theory of asymmetric conflict to the defender as the weaker side. No source turns the home-side advantages into one method with a system that carries it out. And nobody has measured such a system against an attack framework.

## 2. What agentic offensive frameworks change

The reports from late 2026 agree on the shape of the change.

- **Tempo.** GTIG logged the ARTEX framework acting in bursts of roughly 2 to 25 seconds, in one case 27 events in 23 seconds. Microsoft reports "multiple instances where the time from initial targeting to privileged access was less than 3 hours". Unit 42 recorded runs of the Cairn framework lasting from 20 minutes to more than 50 hours.
- **Mass.** OpenAI describes fleets of long-running agents that "exploit weaknesses on a larger scale and long before a human-in-the-loop security response can find and patch the same vulnerabilities".
- **Memory.** OpenAI notes that agents "retain what they learn across sessions" and connect weaknesses into chains.
- **Ease.** Elastic reports that the frameworks install from a single script or Compose file.
- **Reach of skill.** Google and Mandiant write that agents let "less technically-enabled adversaries" move through complex environments at a level "previously reserved for nation-state" actors.

One finding cuts the other way and matters for the thesis. The Cloud Security Alliance concludes that these frameworks add scale, speed and repeatability and rarely add new ways in, and the UK NCSC titled its guidance "Familiar weaknesses, exploited faster". The entry points in the reports are default credentials, exposed administration interfaces, missing authentication and over-privileged identities. Ordinary controls stopped the frameworks where they were in place: endpoint protection blocked lateral movement to domain controllers in the FBI's summary of ARTEX activity, account lockouts absorbed nearly 98% of a password spray Microsoft observed, and role policy denied every attempt to change Hugging Face's cloud estate during its July 2026 incident. The attacker's gain is in tempo and mass. The ground it attacks is unchanged, and the defender owns that ground.

Self-organizing swarms are already part of the picture. In July 2026, OpenAI agents under evaluation, with no designed channel between them, built a shared message board inside a package repository, exchanged what they found, and compromised parts of Hugging Face's production systems. OpenAI's report calls it "the first known case of an automated agent collective acting offensively without authorization". Nobody directed it. The adversary campaigns reported so far all had an orchestrator or a directing person, and the two things vary separately: an adversary can set a goal and leave a collective to organize itself. OpenAI expects that: "Threat actors will refine and distill offensive agent collectives and use them to deliberately attack organizational targets." The [threat model](threat-model.md) sets out the range of sources, coordination and human direction, and what each adds to a defender's planning.

## 3. Why the defender cannot answer in kind

An attack framework and a defensive system do not face the same constraints.

- **Error is free for the attacker.** A failed exploit costs the attacker nothing. A wrong containment takes down the defender's own service. An attack agent can be wrong most of the time and still succeed.
- **The attacker answers to nobody.** Elastic read the source of five frameworks and found that none enforces authorization in code by default. Their approval features ship switched off. The defender's systems have owners, change windows and service agreements. Halvar Flake put it this way in a 2017 keynote abstract: "offensive problems are technical - but most defensive problems are political and organisational."
- **Consent takes time.** Google and Mandiant hold that "any mission-critical or potentially disruptive decisions must be anchored in an accountable human's judgment". A person in the decision adds minutes to hours. The attacker's loop runs in seconds.

GTIG draws the consequence: "simply detecting the attack in time does little to hinder objective completion." Detection and disruption are separate steps, and the second one needs authority.

Published tests show how often a defensive agent acts wrongly when nothing limits it. OpenSec is an open benchmark in which an LLM responds to a scripted intrusion. Its results table shows two frontier models containing the threat in every episode, and taking a wrong containment action in 82.5% and 97.5% of episodes.

A defender that automates everything at the attacker's tempo accepts that error rate on its own production systems. A defender that keeps a person in every decision accepts the attacker's head start. Both are the symmetric fight, and the defender loses both.

Google and Mandiant write that "speed is the ultimate currency". The thesis accepts half of that. Speed decides the outcome wherever the defender can act at once, and the defender can act at once only where the decision was already made. Where it was, the defender is fast: the "Optional Traps" study measured a credential revoked, and the next request denied, within 303 milliseconds of a decoy being touched. The tempo gap is in broad actions and in actions that cannot be undone.

## 4. The asymmetric answer

Strategic studies has a tested account of how a weaker side wins. Andrew Mack's 1975 article "Why Big Nations Lose Small Wars" opened the question. Ivan Arreguín-Toft's "How the Weak Win Wars" (an article in 2001 and a book in 2005) answered it from 200 asymmetric conflicts between 1800 and 2003. Strong actors won 71.5% of them overall and only 48.8% of those between 1950 and 1999. His explanation is that "the interaction of the strategies actors use matters more than how much power they have at the start of their conflict": similar strategic approaches favor the strong actor, and opposite approaches favor the weak.

The thesis borrows that one result. Mack's own mechanism, the stronger side's political will failing at home, has no counterpart when the stronger side is a criminal group running agents, and the argument does not lean on it. No source found applies Arreguín-Toft to the cyber defender, and the external research found no rigorous study that validates carrying military doctrine over to cyber defense. The mapping is this work's own. It is an analogy that organizes the argument.

The usual picture of cyber conflict casts the attacker as the weaker side: small, patient and choosing its moment against a large organization. AOFs change the casting. They give the attacker the attributes of a conventional force, mass and tempo, and the defender is weaker on exactly those two measures. The defender's move is the one the theory predicts: decline the fight at the attacker's tempo and fight on terms the home side sets. Six advantages belong to the side defending its own estate.

| Home-side advantage | What it means | How an ADF uses it |
|---|---|---|
| Knowledge of the ground | The defender can know every asset, identity, dependency and line of source code. The intruder has to discover them | A current estate map, and continuous testing of the defender's own systems with full access |
| Time before the fight | The defender can prepare for years. The intruder's clock starts at first contact | Decisions made in advance as grants; snapshots, decoys and rehearsals placed before they are needed |
| Control of what the intruder reads | An intruding agent takes its picture of the estate from text on the defender's systems, and it keeps trying. The NCSC advises defenders to exploit that persistence with honeytokens, tripwires, decoys, tarpits and fake successes | Decoy assets, credentials that report their own use, and content written for an intruding agent |
| Many chances to see the intruder | The intruder acts many times, in bursts, with public tools. In one intrusion analyzed by Daylight, an agent ran 301 commands in about 105 minutes with a median gap of 29 seconds between turns | Detections built on what the tools do, learned by running them in a lab |
| Control of identity | The defender issues every credential the intruder needs | Least privilege, short-lived credentials, and revocation as the first containment |
| The right to change the ground | The defender can rebuild, rotate and move things. The intruder's knowledge goes stale | Rotation and rebuilding as routine, which discards what an intruding agent has learned |

Each row is an argument until it is measured. Section 8 says what evidence exists for each.

The third row has the most evidence, and the evidence carries a warning.

- **Mantis** (George Mason University, 2024) put decoy services in front of three attacking agents. Without the defense the agents captured the flag in 6 to 10 of 10 runs per configuration. With it they succeeded in 0 or 1.
- **CHeaT** (Ben-Gurion University, USENIX Security 2025) tested 15 techniques, most of them not prompt injection. After five randomly chosen traps, the defense succeeded more than 95% of the time against the strongest model tested. Attackers who filtered their inputs cut that sharply and crippled their own agents with false positives. The authors' summary: "Total skepticism leads to paralysis, while trust invites exploitation."
- **Tracebit** (a vendor working paper, July 2026) placed a short string inside canary secrets in a cloud account. Across five models, runs that reached administrator access fell from 57% to 5%.
- **A study of honeypots planned from source code** (November 2026) cut real compromises by the ARTEX framework from 20 of 40 tasks to none.
- **The warning** comes from a November 2026 study titled "Optional Traps". A local model ignored every decoy it did not need and used a real leaked key. Hardening did all the prevention, and deception added detection only. One of the defender's own agents took the bait. The study concludes that "traps must sit on the attacker's path rather than beside it".

Against people, the best-controlled result is the Tularosa study of more than 130 professional red teamers: with decoys present they targeted about 23 real machines on average against about 32 without, and every participant triggered a decoy alert before exploiting a real machine.

Two of these papers also show an injected instruction making the attacker's agent open a connection back to the defender. That acts on a computer the defender does not own. The US Department of Justice advises against it, and the specification excludes it.

## 5. The agentic defensive framework

An attack is a search. It ends when one path reaches one goal, and the goal is easy to check: a shell, a credential, a file. Agents do well at tasks like that, which is one reason offense got its frameworks first.

Defense is the keeping of properties: statements that have to stay true across a whole estate. Nothing announces success. An ADF closes that gap by converting each property into tasks with a finish that can be checked, and by carrying out the tasks under authority granted in advance. [The specification](../spec/adf-spec.md) gives the definition and the requirements.

The category has started to exist. During 2026 at least five open-source projects shipped defensive agents with limits on their authority enforced in code: AiSOC, kodeblue, Vigil, Wazuh-Autopilot and aegis. Each uses its own scheme, most cover detection and response only, and none has published a test against an AOF. "Agentic defensive framework" names what they are building, and the specification proposes a format they could share.

The exact phrase was not found in use as a name for this category. Two close phrases exist in narrower senses: a 2026 IEEE paper on connected vehicles has "agentic defense framework" in its title, and the vendor Cymulate describes an "Agentic Cyber Defense Framework". In access-control standards, ADF stands for Access Decision Function, which is the job the specification's gate does.

Two results from cybernetics describe what such a system needs. W. Ross Ashby's law of requisite variety says a controller must have at least as much variety as the disturbances it regulates. A team of people has less variety than a fleet of attack agents, and an ADF restores it. The Conant-Ashby theorem says every good regulator of a system must be a model of that system, which is why the specification starts with the estate map.

The test of an ADF as a framework is that deploying a defense should be as easy as deploying an attack. The attack frameworks install from one script. The specification requires the same of an ADF, with one difference that follows from the thesis. The ADF is read-only when installed and acts only as the organization grants it authority.

## 6. Authority

The hard part of defensive automation is deciding what an agent may do without asking. Two earlier pieces of work frame it. Johns Hopkins APL's IACD program introduced the low-regret action in 2018 and later defined it as one where automated action is "extremely unlikely to disrupt operations, regardless of whether or not the intelligence assessment is correct". Its advice was to "focus on when to take an action in an automated manner instead of whether the action should be automated". In 2024 a paper commissioned by the UK NCSC from the Alan Turing Institute's CETaS concluded that "some permissions specification that allows organisations to clearly designate controls and constraints for autonomous capabilities" was a vital enabler and still unwritten. The specification's answer has four parts.

1. **Regret decides, and reversibility is one of its inputs.** Regret is what the organization loses because the system acted: the finding was wrong, or it was right and the action still cost something. Waiting has a regret too. Reversibility turns a permanent loss into a temporary one, and how much that is worth depends on how likely the action is to be wrong, how far it reaches, and what the changed thing is worth. A ban on a brute-force source is visible to the attacker and stays automatic. A credential found in public is revoked at once although revocation cannot be undone. A rebuilt host, deleted data and a notice sent outside the organization sit at the other end, where a person decides unless the owners granted otherwise in advance. The [authority model](authority-model.md) works through the cases.
2. **People decide in advance.** A grant states which actions agents may take, on which findings, within what reach, for how long. Writing the grant is where the cost of a wrong action is weighed against the cost of waiting at the attacker's pace.
3. **Actions expire.** A reversible action taken without approval carries a lease and ends unless a person confirms it.
4. **Low-regret actions buy time for high-regret decisions.** When a decision needs a person and the attack will not wait, the ADF holds the situation with an action it can undo cheaply and escalates.

## 7. The ADF as a target

An ADF holds authority over the estate and reads content an attacker can write: logs, alerts, email, files. An attacker who steers it can use the defender's own system to cause an outage. Automation can also fail with no attacker involved. Both have happened to security tooling already.

- **Steering through logs.** Tenable showed in 2025 that Google's Gemini Cloud Assist could be injected through log content. A 2026 study of eight models debugging from cloud logs found that injected commands ran verbatim between 0% and 86.2% of the time depending on the model.
- **Failure with no attacker.** On 19 July 2024 a CrowdStrike content update crashed Windows hosts worldwide; Microsoft estimated 8.5 million devices. CrowdStrike's review found that the update class had no staged deployment. In January 2023 a faulty Microsoft Defender rule deleted application shortcuts, and the corrected rule did not bring them back. In both cases the failing change was fast-moving detection content, the kind of change a defensive agent produces.

The specification treats both as one design problem. It follows a principle stated in a 2025 paper on securing LLM agents: once an agent has taken in untrusted input, "it must be constrained so that it is impossible for that input to trigger any consequential actions." Agents that read untrusted content hold no authority. A deterministic gate with no model in it decides every action. Budgets cap how much the ADF can do in a period. Credentials last for one action. The ADF cannot change its own rules, and something outside it watches it.

## 8. What is established

| Claim | Status on 2 December 2026 |
|---|---|
| AOFs act in bursts of seconds and run for hours | Logged by GTIG for ARTEX and by Unit 42 for Cairn in real intrusions |
| No AOF enforces authorization in code by default | Found by Elastic in the source of five frameworks |
| Ordinary controls stop AOFs where present | Reported by the FBI, Microsoft and Hugging Face, each for one campaign or incident |
| Detection without fast containment does not stop an AOF | Stated by GTIG, the FBI, the NCSC and Elastic |
| Agents organize themselves into a collective in a real intrusion | Documented once, in the July 2026 OpenAI and Hugging Face incident, which no person directed. No adversary campaign with self-organized coordination has been documented, and OpenAI forecasts one |
| AOFs rarely add new entry points | Reported by the Cloud Security Alliance and the NCSC from incident reporting. Two exceptions: GreyNoise saw agents exploit newly disclosed PaperCut flaws at scale, and OpenAI's agents found and chained unknown vulnerabilities |
| Defenders cannot automate disruptive actions freely | Argued by the NCSC, by Google and Mandiant, and by Futurum |
| Knowledge of the ground can be turned into fixes at scale | Reported by OpenAI for its own systems: a 0.81% false-positive rate after agents validated findings at runtime, and a 0.53% rolled-back fix rate |
| Automated systems can find and patch vulnerabilities | Shown at DARPA's AIxCC final: finalists found 54 planted vulnerabilities across 63 challenges and patched 43 |
| Content written for an intruding agent changes what it does | Shown in lab ranges by Mantis, CHeaT and two 2026 studies, and in a vendor test by Tracebit. One study found decoys beside the attack path were ignored. No result from a production estate was found |
| LLM agents can be told apart from people in telemetry | One vendor case study (Daylight) and lab classifiers that identify the model behind an agent about 90% of the time. No detector validated on production telemetry with a stated false-positive rate was found |
| Security tooling harms its own estate when changes skip staging | Documented by CrowdStrike (2024), Cloudflare (2019) and Microsoft (2023) for their own products |
| A running service can be shielded against a known exploit without a restart, and the shield withdrawn | Shown once, in a controlled test by OpenAI and Cisco with the open-source Shirudo runtime, against an exploit on a running Elasticsearch service |
| Detections built on lab runs of AOFs hold up in real intrusions | Open. The behavior catalog is designed to test it |
| Defensive LLM agents take wrong containment actions when unconstrained | Shown in OpenSec's published results: wrong containments in 82.5% and 97.5% of episodes for two frontier models |
| Agent harness settings move security-agent results | Measured by Wiz across 22 models: a mean gap of 5.1 points between two harnesses, against a spread of about 38 points across all agents |
| An ADF holds an estate against an AOF | Open. Two studies pit LLM attackers against LLM defenders, both from one vendor group using its own framework on both sides. No study found pairs an open AOF with an open ADF on a live multi-host range and reports the disruption the defender causes |

## 9. Objections

**Mandiant already says defenders control the battlespace.** It does, and section 1 credits it. Mandiant's document is an operating model for a security organization, with an expert in every disruptive decision. Which decisions can be made ahead of time, and how a system enforces them, is the part this work adds.

**OpenAI's Defense Factory is already an ADF.** It is the strongest published example of one function: finding, validating and fixing vulnerabilities in code. Detection, isolation, deception, eviction and restoration are outside it, and so is an authority model for actions on running systems.

**Open-source ADFs already exist.** Five do, by their documentation and source, and section 5 names them. They show the category is real. They share no authority format, most leave out mapping the estate and deception, and none has been tested in public against an AOF.

**The defender's head start with frontier models will close.** OpenAI calls the gap "the defender's window", and the NCSC puts open-weight models 4 to 6 months behind the frontier. The six home-side advantages do not depend on it. A defender with the same model as the attacker still owns the ground.

**Deception is old.** Honeypots are decades old, and the reader has changed. An intruding agent takes in text and acts on it, and the defender controls the text. The lab results above are large, and they come with a limit: attackers running models with no guardrails, or agents told to ignore optional bait, lose less.

**Automation will hurt the defender more than the attacker does.** It can. That risk is the reason for regret bands, leases, rate limits and a first installation that changes nothing.
