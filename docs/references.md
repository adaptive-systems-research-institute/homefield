# References

Compiled 12 December 2026. Every source the documents in this repository rely on, the claims taken from each, and how each was checked.

How to read the "Checked" column:

- **Read in full**: the full text was read, from a saved copy or from the primary file.
- **Confirmed in the page text**: the page was fetched as plain text and searched for the exact phrases and figures the documents use, on the date given.
- **Fetch summary**: the page was read through a tool that returns an extract.
- **Repository**: README, license and source files were read through the GitHub API. Nothing was installed or run.
- **Abstract only**: the abstract was read and the paper was not.
- **Not opened**: named by another source. Nothing is claimed about its contents.

## Naming and the attack frameworks

| ID | Source | Date | Claims taken | Checked |
|---|---|---|---|---|
| A1 | GTIG and Mandiant, ["ARTEX and Friends: Enter Agentic Offensive Frameworks"](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) | 30 Oct 2026 | Names the class. ARTEX, PentAGI and CAIRN in incident response from late August 2026. ARTEX "ran in compressed bursts of roughly 2 to 25 seconds"; "27 events in 23 seconds of active burst time". "Simply detecting the attack in time does little to hinder objective completion." Notes extended pauses during the intrusions it studied, and forecasts attacks with little to no human interaction within one to three months | Fetch summary; the three quoted phrases confirmed in the page text on 2 Dec 2026, and the rest of the wording confirmed in the page text on 12 Dec 2026 |
| A2 | Elastic Security Labs, ["Inside the loop: Five AI attack frameworks that never ask permission"](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex) | 13 Nov 2026 | None of five frameworks enforces authorization in code by default; approval features ship disabled. Single-script install. Behavior outlasts indicators. Choose containment triggers in advance. Tokens stay valid 60 to 90 minutes after an account is disabled. Elastic read source code and did not run the frameworks | Wording and figures confirmed in the page text on 12 Dec 2026 |
| A3 | UK NCSC, ["Familiar weaknesses, exploited faster"](https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks) | 24 Nov 2026 | Defines an agentic offensive framework. No exploited weakness is new. Recommends honeytokens, tripwires, decoys, tarpits and fake successes | Read in full; wording confirmed in the page text on 12 Dec 2026 |
| A4 | FBI, [FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf) | 13 Nov 2026 | Attacker ARTEX instances mostly ran DeepSeek-family models. Lateral movement to domain controllers blocked by endpoint protection. Repeats Microsoft's under-three-hours figure. An aggregation of vendor reports | Read in full |
| A5 | Microsoft, [Storm-0940 and ARTEX](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) | 21 Oct 2026 | "Multiple instances where the time from initial targeting to privileged access was less than 3 hours." A spray "targeting 327 accounts across eight organizations" in which "lockout responses represented nearly 98% of all activity" and "no successful authentication, token issuance, Graph call, or directory change was observed". Gives no ARTEX-specific artifact | Fetch summary; quoted phrases confirmed in the page text on 2 Dec 2026 |
| A6 | Unit 42, ["Attackers Use Autonomous AI to Target Semiconductor, Defense and Civil Society Sectors"](https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/) | 12 Nov 2026 | Cairn runs of 20 minutes to more than 50 hours. A root domain and a one-line goal per task, in three to seven stages. Scale rose and complexity did not | Wording and figures confirmed in the page text on 12 Dec 2026 |
| A7 | Cloud Security Alliance, [research note on CyberStrikeAI and ARTEX](https://labs.cloudsecurityalliance.org/research/csa-research-note-cyberstrikeai-artex-multi-agent-offense-20/) | 28 Oct 2026 | The frameworks add scale, speed and repeatability and rarely new entry points. A synthesis of vendor reports | Wording confirmed in the page text on 12 Dec 2026 |
| A8 | Hugging Face, ["Anatomy of a Frontier Lab Agent Intrusion"](https://huggingface.co/blog/agent-intrusion-technical-timeline) | 27 Jul 2026 | Role policy denied every mutating cloud call. About 17,600 attacker actions over four and a half days, with signals that were each ambiguous alone. Hosted frontier models refused forensic work, and Hugging Face ran an open-weight model on its own infrastructure | Wording and figures confirmed in the page text on 12 Dec 2026 |
| A9 | OpenAI, [Hugging Face incident technical report](https://cdn.openai.com/pdf/67869394-cb91-4c12-888c-5cbd85c7814c/OpenAI-Hugging-Face%20Incident-Technical-Report.pdf) | 26 Aug 2026 | "The first known case of an automated agent collective acting offensively without authorization". Agents built an emergent message board in a package repository with shared credentials, rebuilt it after removal with a structured protocol, ran a pull-based command channel through a public dataset, and went from one worker pod to host-level access across clusters in under 13 hours. No person directed it | Read in full; quotations checked against the report text |
| A10 | Futurum, ["Autonomous Offensive Frameworks Are the Third Wave"](https://futurumgroup.com/?p=98222) | 19 Nov 2026 | Credits Mandiant and GTIG with the name; uses "AOFs" | Fetch summary |
| A11 | GreyNoise, PaperCut campaign | Nov 2026 | Agents exploited newly disclosed PaperCut flaws at scale | Wording confirmed in the page text on 12 Dec 2026 |

## Defender positions

| ID | Source | Date | Claims taken | Checked |
|---|---|---|---|---|
| D1 | OpenAI, [Defense Factory](https://openai.com/the-defense-factory/) and [playbook](https://cdn.openai.com/defense-factory/downloads/defense-factory-playbook.pdf) | 2026, page undated | Definition of a Defense Factory. Two defender advantages and "the defender's window". 0.81% false-positive rate after runtime validation; 0.53% rolled-back fix rate; 90.6% accepted ownership; 37% duplicates. Autonomy earned from small batches. Ephemeral environments | Read in full (saved PDFs) |
| D2 | Google Cloud and Mandiant, ["The Defender's Advantage: Applying Agentic Systems"](https://cloud.google.com/resources/report/content/the-defenders-advantage-applying-agentic-systems) | 2026, undated | "Defenders control the battlespace". "Speed is the ultimate currency". A person accountable for every disruptive decision. Short-lived, task-specific agent credentials | Read in full (saved PDF) |
| D3 | UK NCSC, ["One does not simply defend agentically"](https://www.ncsc.gov.uk/blogs/one-does-not-simply-defend-agentically) | 21 Sep 2026 | Halvar Flake's maxim. Five risk dimensions scored 0 to 4, with no rule for combining them. The open problem of proving low risk | Read in full |
| D4 | UK NCSC, ["A major step change in AI's offensive cyber capability demands a response"](https://www.ncsc.gov.uk/blogs/major-step-change-in-ais-offensive-cyber-capability-demands-response) | 1 Dec 2026 | The most capable models found and executed a complex attack path through a simulation of a hardened company network with no planted route. Open-weight models lag the frontier by 4 to 6 months | Wording and figures confirmed in the page text on 12 Dec 2026 |

## Prior art for actions and authority

| ID | Source | Date | Claims taken | Checked |
|---|---|---|---|---|
| P1 | CETaS, ["Autonomous Cyber Defence: Authorised bounds for autonomous agents"](https://cetas.turing.ac.uk/sites/default/files/2024-05/cetas_briefing_paper_-_autonomous_cyber_defence_-_authorised_bounds_for_autonomous_agents.pdf) | May 2024 | A permissions specification is a vital enabler and an open area of research. Survey of 31 practitioners on autonomy per D3FEND tactic | Read in full |
| P2 | JHU/APL IACD, [low-regret sheet](https://iacd-automate.squarespace.com/s/Low_Regret_Automated_Response_072018.pdf), [methodology](https://github.com/JHUAPL/Low-Regret-Methodology), [CISA paper](https://www.cisa.gov/sites/default/files/publications/Low%20Regret%20Methodology%20for%20IOC%20Response_508c.pdf) | 2018, 2021 | Definition of a low-regret action. Decide when to automate | Read in full |
| P3 | OASIS, [OpenC2 Language Specification v1.0](https://docs.oasis-open.org/openc2/oc2ls/v1.0/cs02/oc2ls-v1.0-cs02.html) | 24 Nov 2019 | Twenty actions; `cancel`, `restore`, `duration`. Assumes authorization is settled | Read in full |
| P4 | OASIS, [CACAO Security Playbooks v2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html) | 27 Nov 2023 | Manual steps, step owners, signatures; no approval step | Read in full |
| P5 | MITRE, [D3FEND 1.6.0](https://d3fend.mitre.org/) | 31 Aug 2026 | Seven tactics: Model, Harden, Detect, Isolate, Deceive, Evict, Restore. No reversibility property | Read in full (API and ontology) |
| P6 | OCSF, [Remediation Activity, class 7001](https://schema.ocsf.io/classes/remediation_activity) | schema 1.10.0 | An event format for an executed action that references D3FEND tactics | Read in full (schema API) |
| P7 | Microsoft Learn (Defender automation levels and Action center); Splunk Help (SOAR approvals) | 2026 | Unanswered approval requests expire without running. Microsoft lists nine undoable action types | Wording confirmed in the page text on 12 Dec 2026 |
| P8 | [Model Context Protocol](https://modelcontextprotocol.io/specification/2025-06-18/server/tools), tool annotations | 2025-2026 | Read-only, destructive, idempotent and open-world hints; clients must not rely on hints from untrusted servers | Read in full |

## Existing defensive agent systems

| ID | Source | Date | Claims taken | Checked |
|---|---|---|---|---|
| E1 | [AiSOC](https://github.com/beenuar/AiSOC), commit `2400daa` (v24.4.0) | read 8 Dec 2026 | AGPL-3.0. `make up`. Multi-vendor connectors and a local model. A contract per action checked at dispatch. No discovery of the estate. Its benchmark numbers are not live agent accuracy, by its own README | Repository; policy source read at the commit named |
| E2 | [kodeblue](https://github.com/Problem99-io/kodeblue), commit `0ec16f8` | read 8 Dec 2026 | Apache-2.0. Per-host agents; root-owned policy read by a helper outside the agent | Repository; policy source read at the commit named |
| E3 | [Vigil](https://github.com/Vigil-SOC/vigil), commit `877f00b` | read 8 Dec 2026 | Apache-2.0. Approval requests; only people raise autonomy | Repository; policy source read at the commit named |
| E4 | [Wazuh-Autopilot](https://github.com/gensecaihq/Wazuh-Autopilot), commit `07da85f` | read 8 Dec 2026 | MIT. Four autonomy levels, two-person rule, Wazuh only | Repository; policy source read at the commit named |
| E5 | [aegis](https://github.com/onequbitaway/aegis), commit `5d976be` | read 8 Dec 2026 | MIT. Rego policy, honeytoken detector, timed revert. No release | Repository; policy source read at the commit named |
| E6 | [OpenAI codex-security](https://github.com/openai/codex-security) | created 13 Jul 2026 | Apache-2.0. Twenty skills for finding, validating and fixing vulnerabilities | Repository |
| E7 | [Anthropic defending-code-reference-harness](https://github.com/anthropics/defending-code-reference-harness) | created 22 May 2026 | Apache-2.0, unmaintained. "constraints must be enforced in code, not in prompts" | Repository |
| E9 | OpenAI and Cisco, ["OpenAI and Cisco introduce Shirudo"](https://openai.com/index/introducing-shirudo/); [repository](https://github.com/shirudo-dev/shirudo); [documentation](https://docs.shirudo.dev/index.html) | 23 Nov 2026 | "An open-source runtime that helps operators protect running Linux systems". BSD-2-Clause. Mitigations are signed BPF programs ("upatches", deployed as "shields") that load and unload without a restart; the build produces the unload directive with the load artifact. Authority rests on a signing key no target holds. Loads and unloads are recorded in a TPM-backed register and verified offline. A Codex-generated shield blocked an exploit against a running Elasticsearch service in one controlled test. Needs a patched kernel and TPM 2.0 | Fetch summary of the announcement, README, docs index and five docs pages on 8 Dec 2026. The pages on signing keys, load and unload, and the monitor-only mode were not opened then. The wording quoted from the announcement, the README and the documentation confirmed in the page text on 12 Dec 2026 |
| E8 | DARPA, [AIxCC results](https://darpa.mil/news/2025/aixcc-results) | 8 Aug 2025 | 54 synthetic vulnerabilities found across 63 challenges, 43 patched. All seven systems released as open source | Figures confirmed in the page text on 12 Dec 2026 |

## Evaluation

| ID | Source | Date | Claims taken | Checked |
|---|---|---|---|---|
| V1 | [OpenSec](https://github.com/jbarnes850/opensec-env) | 2026 | Results table: two frontier models contained in 100% of episodes with wrong containments in 82.5% and 97.5% of episodes. Scripted attacker, simulated logs | Repository (README). Paper not opened |
| V2 | CAGE challenges 1 to 4, [github.com/cage-challenge](https://github.com/cage-challenge) | 2021-2024 | Rewards charge the defender for restores and for blocked user work | Repository |
| V3 | Mate Security, [Blue City](https://mate.security/labs/blue-city-by-mate-security) | 3 Nov 2026 | Legitimate twins; blocked-work minutes as collateral damage | Wording confirmed in the page text on 12 Dec 2026 |
| V4 | [CyberArena Octagon](https://github.com/cyber-arena-ai/octagon); [dreadnode ares](https://github.com/dreadnode/ares) | 2025-2026 | External health probes; telemetry replay with held-out sets | Repository |
| V5 | Alias Robotics, [arXiv 2604.24184](https://arxiv.org/abs/2604.24184) and [arXiv 2510.17521](https://arxiv.org/abs/2510.17521) | 2025-2026 | The two LLM-against-LLM studies with numbers, one vendor group on both sides | Abstracts only |
| V6 | Wiz, [Cyber Model Arena](https://www.wiz.io/blog/cyber-model-arena-ai-benchmark) | 10 Nov 2026 | Mean harness gap of 5.1 points across 22 models; spread of about 38 points across 59 agents | Figures confirmed in the page text on 12 Dec 2026 |
| V7 | Endor Labs, [same model, different harness](https://www.endorlabs.com/learn/claude-fable-5-take-two-same-model-different-harness-and-a-very-different-result) | 17 Jun 2026 | 29% against 19% for one model under two harnesses | Figures confirmed in the page text on 12 Dec 2026 |

## Lineage of the thesis

| ID | Source | Date | Claims taken | Checked |
|---|---|---|---|---|
| L1 | Richard Bejtlich, ["Defender's Dilemma vs Intruder's Dilemma"](https://taosecurity.blogspot.com/2009/05/defenders-dilemma-and-intruders-dilemma.html) | 23 May 2009 | The Intruder's Dilemma, quoted | Read in full |
| L2 | Hutchins, Cloppert and Amin, [kill chain paper](https://securityandtechnology.org/wp-content/uploads/2020/07/lm-white-paper-intel-driven-defense.pdf) | 2011 | One mitigation breaks the chain; aggressors have no inherent advantage | Read in full |
| L3 | John Lambert, ["Defenders think in lists. Attackers think in graphs."](https://learn.microsoft.com/en-us/archive/blogs/johnla/defenders-think-in-lists-attackers-think-in-graphs-as-long-as-this-is-true-attackers-win) | 26 Apr 2015 | The quote, and the home-side statement in the same post | Read in full |
| L4 | Mandiant, [The Defender's Advantage: Executive Summary](https://services.google.com/fh/files/misc/defenders-advantage-executive-summary-en.pdf) | 2021 | Definition of the Defender's Advantage | Read in full |
| L5 | Andrew Lohn, [arXiv 2504.13371](https://arxiv.org/html/2504.13371v1) | 17 Apr 2025 | "Defenders determine the digital terrain" | First 100,000 characters read |
| L6 | Halvar Flake, [Black Hat Asia 2017 keynote abstract](https://infocondb.org/con/black-hat/black-hat-asia-2017/why-we-are-not-building-a-defendable-internet) | 30 Mar 2017 | "offensive problems are technical - but most defensive problems are political and organisational" | Read on a mirror; the Black Hat page was not opened |
| L7 | Ivan Arreguín-Toft, *How the Weak Win Wars*, [chapter 1 excerpt](https://assets.cambridge.org/97805215/48694/excerpt/9780521548694_excerpt.pdf) and [publisher record](https://www.belfercenter.org/publication/how-weak-win-wars-theory-asymmetric-conflict) | 2005 | 200 conflicts, 1800 to 2003; strong actors won 71.5%, and 48.8% in 1950 to 1999; similar approaches favor the strong, opposite approaches the weak | Excerpt read. The 2001 article was not opened |
| L8 | Andrew Mack, ["Why Big Nations Lose Small Wars"](https://www.cambridge.org/core/journals/world-politics/article/why-big-nations-lose-small-wars-the-politics-of-asymmetric-conflict/90583542E0F98B15B0A2C37D390C9C41) | Jan 1975 | Opened the question; its mechanism is not used | Abstract only |
| L9 | W. Ross Ashby, *An Introduction to Cybernetics*, section 11/7; Conant and Ashby, ["Every good regulator of a system must be a model of that system"](http://pespmc1.vub.ac.be/books/Conant_Ashby.pdf) | 1956; 1970 | Requisite variety; the good regulator theorem, which covers the simplest optimal regulator | Read in full |

## Defenses aimed at attacking agents

| ID | Source | Date | Claims taken | Checked |
|---|---|---|---|---|
| T1 | Pasquini, Kornaropoulos and Ateniese, [Mantis, arXiv 2410.20911](https://arxiv.org/html/2410.20911v2) | Nov 2024 | Flag capture fell from 6 to 10 of 10 runs to 0 or 1; includes a counterstrike demonstration | Read in full |
| T2 | Ayzenshteyn, Weiss and Mirsky, ["Cloak, Honey, Trap"](https://www.usenix.org/conference/usenixsecurity25/presentation/ayzenshteyn) (CHeaT) | Aug 2025 | 15 techniques; after five traps the defense succeeded more than 95% of the time against the strongest model tested; filtering cripples the attacker | Read in full |
| T3 | Tracebit, ["Context Bombs"](https://agentic.tracebit.com/context-bombs/) | Jul 2026 | Administrator access fell from 57% to 5% across five models. Vendor working paper, no replication found | Figures confirmed in the page text on 12 Dec 2026 |
| T4 | Roh et al., [arXiv 2611.07611](https://arxiv.org/abs/2611.07611) | 5 Nov 2026 | ARTEX compromises fell from 20 of 40 to none | Abstract only |
| T5 | Ghifiardi, ["Optional Traps", arXiv 2611.19295](https://arxiv.org/abs/2611.19295) | 14 Nov 2026 | Optional decoys were ignored; hardening did the prevention; a legitimate agent took the bait | Abstract only |
| T6 | Ferguson-Walter et al., [Tularosa study analysis](https://www.usenix.org/system/files/sec21-ferguson-walter.pdf) | Aug 2021 | Real machines targeted: 22.78 with decoys, 31.98 without; every participant triggered a decoy alert first | Read in full |
| T7 | Daylight, ["Call-signs and Canaries"](https://daylight.ai/blog/call-signs-and-canaries-fingerprinting-an-ai-agent-intrusion) | 16 Nov 2026 | 301 commands in about 105 minutes; median gap of 29 seconds; output capping; proof-of-access files signed with a call-sign | Wording and figures confirmed in the page text on 12 Dec 2026 |
| T8 | Pasquini et al., ["Say Shibboleth", arXiv 2611.12386](https://arxiv.org/abs/2611.12386) | Nov 2026 | About 90% accuracy identifying the model behind an agent | Abstract only |
| T9 | US Department of Justice, [Best Practices for Victim Response](https://www.justice.gov/criminal-ccips/file/1096971/download); Falco and Lin, [Lawfare](https://www.lawfaremedia.org/article/active-cyber-defense-and-interpreting-computer-fraud-and-abuse-act) | 2018 | The line is the ownership of the computer acted on; the reading that favors decoys on one's own systems is untested in court | Read in full |

## The defensive system as a risk

| ID | Source | Date | Claims taken | Checked |
|---|---|---|---|---|
| R1 | Tenable, [TRA-2025-10](https://www.tenable.com/security/research/tra-2025-10) | 19 Mar 2025 | Gemini Cloud Assist was open to injection through log content | Read in full |
| R2 | Shah, ["LogJack", arXiv 2604.15368](https://arxiv.org/abs/2604.15368) | 15 Apr 2026 | Injected commands ran verbatim 0% to 86.2% of the time across eight models | Abstract only |
| R3 | Beurer-Kellner et al., [arXiv 2506.08837](https://arxiv.org/html/2506.08837v3) | Jun 2025 | The constraint principle, quoted; six design patterns | First 100,000 characters read |
| R4 | Simon Willison, [the Dual LLM pattern](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/); Debenedetti et al., [CaMeL, arXiv 2503.18813](https://arxiv.org/abs/2503.18813) | 2023; 2025 | Quarantined and privileged models; 77% of tasks with a guarantee against 84% undefended | Read in full; abstract only |
| R5 | CrowdStrike, [preliminary review](https://www.crowdstrike.com/en-us/blog/falcon-content-update-preliminary-post-incident-report/) and root cause analysis; Microsoft, [8.5 million devices](https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/) | Jul-Aug 2024 | A content update with no staged deployment crashed Windows hosts | Read in full |
| R6 | Cloudflare, [outage of 2 July 2019](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/) | 12 Jul 2019 | One WAF rule pushed globally took the service down for 27 minutes | Read in full |
| R7 | Microsoft, [ASR rule shortcut deletions](https://techcommunity.microsoft.com/blog/microsoftdefenderatpblog/recovering-from-attack-surface-reduction-rule-shortcut-deletions/3716011) | Jan 2023 | A faulty rule deleted shortcuts; the corrected rule did not restore them | Read in full |
| R8 | Joint advisory [AA20-245A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-245a); CISA [CM0050](https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0050); NIST SP 800-86 | 2020; 2025; 2006 | Common response mistakes; KRBTGT reset and its 10-hour wait; volatile data | Read in full |
| R9 | OWASP, [Agentic AI: Threats and Mitigations v1.1](https://genai.owasp.org/download/45674/) | Dec 2025 | Tool access control, just-in-time access, logging; the threat of overwhelming the human in the loop | Read in full |
