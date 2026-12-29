# Draft changes for ADF 0.2

These are proposals for the [specification's repository](https://github.com/adaptive-systems-research-institute/agentic-defensive-framework). Homefield still builds to the pinned 0.1.1 text. Nothing here is in force until it is accepted there and the [pin moves](architecture.md#when-the-implementation-finds-a-problem-in-the-specification).

The aim is less ceremony before a defender can act, with the authority model left as it is.

## Unchanged

- The gate is deterministic code with no model in it (section 8.7). An agent's text never changes a decision.
- Rules take effect only under a signature from a key the system does not hold (section 10, item 5).
- Regret bands, default levels, leases, rate limits, the pause switch and the evidence ledger.
- The separation of agents that read untrusted content from agents that request actions.

## Proposed

| Section | Today | Proposal | Reason |
|---|---|---|---|
| 10, item 8 | A new version, and anything pushed to many systems, runs in shadow mode on a small scope first | Require staging only for a change that reaches more than one system at once. For a single system, shadow mode is an option the owner can use | The cited outages came from content sent everywhere in one step. On one host the stage delays the owner's own signed decision |
| 12, install | The installation is read-only, and each document waits for a signature | An installer may show the starting policy and take one confirmation that signs every document in it. The defender can act from then on under that policy. An install without the confirmation stays read-only | The signature is the protection. Repeating it for each document adds steps and no authority |
| 12, first run | The first run starts shadow mode | The first run may start shadow mode | The owner has already signed the policy |
| 13 | Each profile includes the ones before it | A profile lists the functions an installation covers, in any combination | A system can isolate well without preparing fixes |
| Later, L2 and L11 | Optional | Move the hold after a person's reversal, and decoys, into the core | A defender should not repeat what its owner undid. Decoys are a main advantage of the home side |

## Questions to settle first

- L2 and L11 add fields and an action set to the core. Each needs conformance vectors, because the specification publishes none for the additions.
- Shirudo's announcement describes an operator approving each shield. Under the shipped defaults, whether a shield needs approval depends on its regret band. The action type for a shield has to declare its reach and undo truthfully for that to be safe.
