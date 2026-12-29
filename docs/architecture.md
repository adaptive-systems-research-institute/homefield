# Homefield architecture for implementation

The [design](implementation/architecture.md) specifies the binary and Cedar encoding. The [brief](implementation/implementation-brief.md) defines the implementation constraints and acceptance cases. This overview follows one request through the parts and names the code that holds each part. [What works today](status.md) says which parts the installed program uses.

## One request

A property check or reader reports a finding. For example, a registered rule observes repeated login failures. An agent asks to block the source. The gate resolves the address against the estate snapshot. In the pinned case it finds a partner gateway and a dependent billing service. That gives a reach of two and a highest criticality of two. The mechanical finding and moderate regret give A2. A protection for the partner caps the decision at A1. The owner has 30 minutes to respond. The same request in shadow mode records that decision and calls no adapter.

The [host defender](implementation/host-defender.md) runs this path from end to end on one Linux host. Its own rules raise the finding and make the request, so no agent is needed.

| Boundary | Responsibility | Code |
|---|---|---|
| Knowledge | Store dated assets, dependencies, identity and telemetry lineage. Keep signed policy revisions, findings, tasks and immutable evidence accessible by typed ID. | [`estate`](../src/estate/), [`ledger`](../src/ledger/), [`authority`](../src/authority/) |
| Sensing | Collect with read credentials. Recompute derived facts, schedule scoped checks and verify effects independently. | [`sensing`](../src/sensing/), [`properties`](../src/properties/), [`defend`](../src/defend/) for the SSH log |
| Reasoning | Separate readers of raw material from planners of typed actions. Route their tools through role-bound local MCP sessions. | [`mcp`](../src/mcp/), [`agents`](../agents/) |
| Authority | Validate signed inputs, compute facts, evaluate both passes and manage stops, limits, approvals and single-use claims. | [`gate`](../src/gate/), [`authority`](../src/authority/), [`catalog`](../src/catalog/), [`formats`](../src/formats/) |
| Actuation | Bind a short-lived credential to one adapter call. Track the result, lease, undo window, stop behavior and verified state. | [`actuation`](../src/actuation/), [`harden`](../src/harden/), [`defend`](../src/defend/) for nftables, SSH sessions and kernel shields |

## Decision and execution

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/gate-decision-dark.png">
  <img alt="The gate reads policy, validates the request, checks the pause switch, reads facts and checks preconditions. A failure refuses and a pause only advises. Cedar is then asked for A3, A2 and A1 in turn. A3 or A2 allows, A1 asks the owner and no level advises. A signed approval sends the request through the path again." src="diagrams/gate-decision-light.png">
</picture>

Before reading a request on either pass, the gate reads the catalog, defaults with locks and signer list. If any read fails, it refuses with `policy_unreadable` and null digests. Otherwise it validates the request against the catalog, requiring every declared argument and no others, before reading the pause switch. A valid paused request gets A0 advice without computed values. Otherwise the gate resolves the target and asset arguments, computes strength from counted findings and sensing rechecks, grades reach, reversibility and regret, validates facts and checks preconditions. False or unreadable preconditions refuse the request. Unknown reach excludes every grant.

For a grant, the gate counts a signature toward the threshold in defaults only if the grant names the signer and the key may sign rules. Rust compiles verified documents to a strict Cedar schema and policy set. The gate also enforces active restrictions. Permits cover their level and those below. For a state-changing type, a missing lease or declared restore of none excludes A2 alone. The gate queries A3, A2 and A1 in descending order. An errored forbid applies, a failed permit is absent and an unidentifiable error refuses the request. Candidate changes must pass Appendix C against the resulting policy.

Each decision has a unique ID inside its hash. The ledger signs a `decided` event containing the whole decision. The decision repeats the action type, target, arguments, finding IDs and requester. The request hash binds the first four. The gate validates the requester's time and records its own. Timely approvals for the asking decision trigger another pass with current policy and facts. At A1 or above, enough eligible approvals for the current band produce a one-use A1 allow naming the approval hashes. Otherwise the gate applies ordinary step 8. A new A1 request has its own deadline and requires fresh answers.

After an allow, the action follows a path of its own. An action with no lease, such as ending a session, stops after the check of its result.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/action-lifecycle-dark.png">
  <img alt="An allow is rechecked, spent once, carried out by one adapter and verified. When the lease expires, an unchanged target is undone, a changed target is left alone and an unreadable target is reported." src="diagrams/action-lifecycle-light.png">
</picture>

The broker credential expires by the allow's validity boundary. The lease starts at execution. If the undo window is shorter than the band's approval deadline, the owner gets the prompt at execution. Lease expiry runs under the original decision even during pause, without a new approval or count.

At expiry Homefield compares the attributes in `state_before` with the values it set. If all match, it runs the undo and checks the undo type's verification condition. Any difference stands and ends the action with `left` and `verified: true`. If Homefield cannot read the target, it skips undo, records `failed` and `unverifiable`, treats the action as still in force and notifies its approvers.

Shadow runs include evaluated proposals alongside effective policy in their digest and count allows at decision time in a separate history. Pure evaluation never opens the ledger or calls the network.

## Delivery boundaries

[The wave decision](decisions/0001-core-and-additions.md) keeps installation and observation ahead of any change to an estate. The Rust conformance runner, translators, controlled range and scoring tools are development outputs. The deployment installs only `homefield` and its supporting data, prompts and skills. OpenSymphony orchestrates implementation work. Homefield uses existing MCP-capable harnesses at runtime.

The [acceptance map](tasks/coverage.md) ties each requirement to tests. The [research questions](tasks/spec-questions.md) guide the studies in M24.
