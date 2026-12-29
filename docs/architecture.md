# Homefield architecture for implementation

The [design](implementation/architecture.md) specifies the binary and Cedar encoding. The [brief](implementation/implementation-brief.md) defines the implementation constraints and acceptance cases. This overview assigns their interfaces to the [planning wave](tasks/milestones.md). Paths in the task files name intended outputs.

## One request

A property check or reader reports a finding. For example, a registered rule observes repeated login failures. A planner asks to block the source. The gate resolves the address against the estate snapshot. In the pinned case it finds a partner gateway and a dependent billing service. That gives a reach of two and a highest criticality of two. The mechanical finding and moderate regret give A2. A protection for the partner caps the decision at A1. The owner has 30 minutes to respond. The same request in shadow mode records that decision and calls no adapter.

| Boundary | Responsibility | First tasks |
|---|---|---|
| Knowledge | Store dated assets, dependencies, identity and telemetry lineage. Keep signed policy revisions, findings, tasks and immutable evidence accessible by typed ID. | 014-017 |
| Sensing | Collect with read credentials. Recompute derived facts, schedule scoped checks and verify effects independently. | 018-020 |
| Reasoning | Separate readers of raw material from planners of typed actions. Route their tools through role-bound local MCP sessions. | 022-024 |
| Authority | Validate signed inputs, compute facts, evaluate both passes and manage stops, limits, approvals and single-use claims. | 002-013, 071, 016, 036-042 |
| Actuation | Bind a short-lived credential to one adapter call. Track the result, lease, undo window, stop behavior and verified state. | 040-047 |

## Decision and execution

Before reading a request on either pass, the gate reads the catalog, defaults with locks and signer list. If any read fails, it refuses with `policy_unreadable` and null digests. Otherwise it validates the request against the catalog, requiring every declared argument and no others, before reading the pause switch. A valid paused request gets A0 advice without computed values. Otherwise the gate resolves the target and asset arguments, computes strength from counted findings and sensing rechecks, grades reach, reversibility and regret, validates facts and checks preconditions. False or unreadable preconditions refuse the request. Unknown reach excludes every grant.

For a grant, the gate counts a signature toward the threshold in defaults only if the grant names the signer and the key may sign rules. Rust compiles verified documents to a strict Cedar schema and policy set. The gate also enforces active restrictions. Permits cover their level and those below. For a state-changing type, a missing lease or declared restore of none excludes A2 alone. The gate queries A3, A2 and A1 in descending order. An errored forbid applies, a failed permit is absent and an unidentifiable error refuses the request. Candidate changes must pass Appendix C against the resulting policy.

Each decision has a unique ID inside its hash. The ledger signs a `decided` event containing the whole decision. The decision repeats the action type, target, arguments, finding IDs and requester. The request hash binds the first four. The gate validates the requester's time and records its own. Timely approvals for the asking decision trigger another pass with current policy and facts. At A1 or above, enough eligible approvals for the current band produce a one-use A1 allow naming the approval hashes. Otherwise the gate applies ordinary step 8. A new A1 request has its own deadline and requires fresh answers.

The broker credential expires by the allow's validity boundary. The lease starts at execution. If the undo window is shorter than the band's approval deadline, the owner gets the prompt at execution. Lease expiry runs under the original decision even during pause, without a new approval or count.

At expiry Homefield compares the attributes in `state_before` with the values it set. If all match, it runs the undo and checks the undo type's verification condition. Any difference stands and ends the action with `left` and `verified: true`. If Homefield cannot read the target, it skips undo, records `failed` and `unverifiable`, treats the action as still in force and notifies its approvers.

Shadow runs include evaluated proposals alongside effective policy in their digest and count allows at decision time in a separate history. Pure evaluation never opens the ledger or calls the network.

## Delivery boundaries

[The wave decision](decisions/0001-core-and-additions.md) keeps installation and observation ahead of any change to an estate. The Rust conformance runner, translators, controlled range and scoring tools are development outputs. The deployment installs only `homefield` and its supporting data, prompts and skills. OpenSymphony orchestrates implementation work. Homefield uses existing MCP-capable harnesses at runtime.

The [acceptance map](tasks/coverage.md) ties each requirement to tests. The [research questions](tasks/spec-questions.md) guide the studies in M24.

<!-- BEGIN OPENSYMPHONY MANAGED MEMORY SYNC -->

## Implementation history

Private work item references include ADA-10, ADA-12, ADA-13, ADA-17, ADA-18, ADA-2, ADA-24, ADA-25, ADA-42, ADA-6, ADA-62, ADA-65, ADA-66, ADA-72. Related changes include PR #78, PR #73, PR #72, PR #67, PR #47.

<!-- END OPENSYMPHONY MANAGED MEMORY SYNC -->
