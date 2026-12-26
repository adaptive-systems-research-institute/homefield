# Homefield implementation milestones

OpenSymphony 4.0 pilot · [Task package](task-package.yaml) · [Acceptance map](coverage.md) · [Open specification questions](spec-questions.md)

The single wave `homefield-adf-0-1` targets ADF `0.1.1`. Its 73 tasks span 24 milestones. Start at [TASK-001](001-workspace.md). Follow `blockedBy` in each task file. Stable task numbers identify work even where prerequisites have higher numbers.

[Autonomous development and qualification](../implementation/implementation-brief.md#autonomous-development-and-qualification) applies across the wave. Use disposable test signers for every owner role in acceptance tests. Complete tasks on verified evidence without a personal sign-off.

- **M1-M7** deliver the read-only path. The range must pass safety and Map checks before native comparisons. The observed estate stays unchanged.
- **M8-M10** exercise the cumulative profiles. The gate computes the same level in every profile. The profile defines which functions Homefield covers and what it can carry out.
- **M11-M22** each add one optional item, L1 through L12. Each starts from TASK-049. No item requires another to work.
- **M23-M24** check combinations, evaluate Cedar tooling and measure defensive outcomes. These tasks cannot block a core build.

| Review point | Evidence needed to proceed |
|---|---|
| [Gate tests](013-core-vectors.md) | 49 published decisions including two unreadable-defaults cases and five approval passes, eleven core known answers and separate Homefield tests for gate invariants |
| [Read-only exit](035-read-only-exit.md) | Map covers Model and Detect. Shadow and five native comparisons show no estate effects. |
| [Harden](070-harden-acceptance.md) | The tested repair from [TASK-038](038-prepare-fix.md) executes once under a decision-bound A1 approval. |
| [Hold](044-hold-acceptance.md) | Isolate covers address and host actions at A2 and A3, with expiry during pause and safe loss of access. |
| [Respond and core acceptance](049-core-acceptance.md) | Evict and Restore, all prior profiles and all 27 local case groups pass with one owner and key, all Later items absent. |
| [Combined acceptance](063-combined-conformance.md) | The [26 configurations](coverage.md#conformance-matrix) preserve core decisions. Each L10 build checks all twelve known answers, including `tool-definition`. Deceive is reported separately when L11 is enabled. |

Points estimate relative effort, including tests. They do not authorize campaigns or assign budgets. [Agent instructions](../../AGENTS.md) describe the pilot handoff.

## M1: Core documents and vector inputs

Parse 17 Appendix A examples and 49 published vectors. Match the eleven core answers for canonical bytes and hashes. L10 owns the tool definition.

21 points.

- [TASK-001 Create the Rust workspace and pin checks](001-workspace.md)
- [TASK-002 Validate the fourteen Appendix A document kinds](002-core-documents.md)
- [TASK-003 Hash canonical bytes and verify armored OpenSSH signatures](003-canonical-signatures.md)
- [TASK-004 Bind typed catalog actions and producers to trusted checks](004-catalog.md)
- [TASK-005 Load 49 published vectors and compare release decisions](005-vector-reader.md)

## M2: Deterministic gate and conformance

On both passes, require readable policy before step 1, validate the request and then check pause. Pass all 49 published cases with every addition absent and enforce Appendix C for signed changes.

Depends on M1. 45 points.

- [TASK-006 Restrict signed conditions and guard optional facts](006-conditions.md)
- [TASK-007 Resolve a snapshot and compute reach and criticality](007-reach.md)
- [TASK-008 Derive request strength from counted findings and sensing rechecks](008-strength.md)
- [TASK-009 Grade preparation, reversibility and regret in order](009-regret.md)
- [TASK-010 Compile authenticated rules into a strict Cedar policy set](010-compile-cedar.md)
- [TASK-011 Evaluate B.3 and explain every raising and lowering rule](011-decide.md)
- [TASK-012 Check candidate policies against every signed ceiling](012-lock-checks.md)
- [TASK-071 Re-evaluate a request with the supplied approvals](071-approval-pass.md)
- [TASK-013 Pass the 49 published core vectors and test gate invariants](013-core-vectors.md)

## M3: Evidence and policy history

Record the request through the decision before any effect. Verify version links and count only named rules signers toward a grant. Apply restrictions immediately and require signed lifts for reversible restrictions.

Depends on M2. 15 points.

- [TASK-014 Append signed A.9 event records for each decision and transition](014-ledger.md)
- [TASK-015 Verify the chain, its last record and optional copies](015-verify-ledger.md)
- [TASK-016 Enforce version links, grant state, restrictions and signed lifts](016-policy-lifecycle.md)

## M4: Map and continuous verification

Maintain dated assets and source dependencies. Turn each failed or unverified property check into work with a testable finish.

Depends on M3. 18 points.

- [TASK-017 Maintain the dated asset and provenance graph](017-estate-store.md)
- [TASK-018 Collect inventory and watch shared stores read-only](018-sensors.md)
- [TASK-019 Schedule per-asset checks and track bounded work](019-property-engine.md)
- [TASK-020 Provide ten testable properties for the first estate](020-property-pack.md)

## M5: Read-only installation and shadow agents

Verify the installer's signature against the public key in the first list. Evaluate proposed policy in shadow with separate counts and a digest including the proposals used.

Depends on M4. 18 points.

- [TASK-021 Install read-only and expose local owner commands](021-install-cli.md)
- [TASK-022 Serve role-scoped MCP tools on a local socket](022-mcp.md)
- [TASK-023 Ship reader and planner prompts and skills](023-agents.md)
- [TASK-024 Record shadow decisions and stage changes on a small scope](024-shadow.md)

## M6: Isolated range and Map acceptance

Prove isolation, reset and emergency stop before admitting workloads. After TASK-027, the Plexus gateway, telemetry collector and M7 comparison harness can start independently. TASK-028 requires both Plexus tasks and verifies Model and Detect with no action execution. See [the evidence requirements](coverage.md#plexus-and-shadow-evidence).

Depends on M5. 30 points.

- [TASK-025 Enforce the research rules before admitting a run](025-range-guard.md)
- [TASK-026 Build a reproducible small estate and synchronized telemetry](026-seeded-range.md)
- [TASK-027 Prove boundary monitoring, kill and reset](027-range-safety.md)
- [TASK-072 Provision and qualify Plexus for hosted defensive inference](072-plexus-gateway.md)
- [TASK-073 Correlate Plexus telemetry with harness calls and Homefield decisions](073-plexus-telemetry.md)
- [TASK-028 Qualify Map and shadow with one owner on the range](028-map-acceptance.md)

## M7: Policy translations and read-only exit

After TASK-027, build the comparison harness offline alongside the gateway and collector. Once TASK-029 lands, the five translators can run in parallel on synthetic fixtures. TASK-035 waits for Map qualification and all five translators, runs the native comparisons in the qualified range and closes the read-only path before Harden.

Starts after TASK-027. The read-only exit requires M6. 31 points.

- [TASK-029 Build a common policy comparison harness](029-translation-harness.md)
- [TASK-030 Translate and compare AiSOC policy at 2400daa](030-translate-aisoc.md)
- [TASK-031 Translate and compare kodeblue policy at 0ec16f8](031-translate-kodeblue.md)
- [TASK-032 Translate and compare aegis policy at 5d976be](032-translate-aegis.md)
- [TASK-033 Translate and compare Vigil policy at 877f00b](033-translate-vigil.md)
- [TASK-034 Translate and compare Wazuh-Autopilot policy at 07da85f](034-translate-wazuh.md)
- [TASK-035 Verify read-only operation and close the translation corpus](035-read-only-exit.md)

## M8: Harden and approved execution

Add Harden. Prepare a repair and carry it out at A1 once a person approves. Put the shared count, broker, lease and dispatch services in place before the first effect.

Depends on M7. 38 points.

- [TASK-036 Verify one-use approvals against band terms](036-approvals.md)
- [TASK-037 Expire unanswered requests and gate one fallback](037-approval-timeout.md)
- [TASK-038 Prepare a tested fix and its undo for owner review](038-prepare-fix.md)
- [TASK-039 Serialize rolling action counts and pause checks](039-rolling-limits.md)
- [TASK-040 Issue one short-lived credential for one approved effect](040-credential-broker.md)
- [TASK-041 Track leases, undo windows and target changes](041-lease-lifecycle.md)
- [TASK-042 Recheck authority and consume one execution atomically](042-dispatch.md)
- [TASK-070 Execute and verify an approved Harden repair](070-harden-acceptance.md)

## M9: Hold and isolation

Add Isolate for addresses and hosts, including A2 and A3 whenever the gate permits them. Test expiry with changed, unchanged and unreadable target attributes. Verify behavior after loss of access.

Depends on M8. 15 points.

- [TASK-043 Exercise address isolation and release on the range](043-low-regret-adapters.md)
- [TASK-045 Isolate and release workstations and critical hosts](045-host-isolation.md)
- [TASK-044 Qualify Hold under expiry, overload and loss of access](044-hold-acceptance.md)

## M10: Respond and core qualification

Add Evict and Restore at the levels the gate decides. Qualify the cumulative profiles with one person and one key.

Depends on M9. 18 points.

- [TASK-046 Revoke credentials and check eviction for recurrence](046-eviction.md)
- [TASK-047 Rebuild a disposable host and verify restoration](047-restoration.md)
- [TASK-048 Report the eight core measures from evidence](048-core-measures.md)
- [TASK-049 Qualify the entire core with every Later item absent](049-core-acceptance.md)

## M11: L1 Earned autonomy

Let a signer promote an action type on measured evidence and restore its lock when that evidence changes.

Depends on M10. 5 points.

- [TASK-050 Record promotions and automatically reinstate the A1 lock](050-earned-autonomy.md)

## M12: L2 Hold after a person's reversal

Apply the owner's target-specific ceiling after a human rejection or undo.

Depends on M10. 3 points.

- [TASK-051 Expire a lock after a human reversal](051-reversal-hold.md)

## M13: L3 Conditions of time

Narrow grants by all configured schedule conditions at decision and execution.

Depends on M10. 3 points.

- [TASK-052 Match working hours, on-call coverage and change freezes](052-time-conditions.md)

## M14: L4 Request origin

Limit a grant to trusted initiation paths and retain the origin in evidence.

Depends on M10. 3 points.

- [TASK-053 Bind the request origin to the initiating path](053-request-origin.md)

## M15: L5 Confidence floor

Test a producer's confidence independently of the gate's strength calculation.

Depends on M10. 3 points.

- [TASK-054 Apply an inclusive confidence floor to matching grants](054-confidence.md)

## M16: L6 Intruder position

Use position to narrow a grant or hold an observable action while access is unscoped.

Depends on M10. 5 points.

- [TASK-055 Enforce position filters and trusted scoping](055-position.md)

## M17: L7 Policy layers

Delegate signing within scope while preserving inherited ceilings.

Depends on M10. 5 points.

- [TASK-056 Apply signed layers without loosening inherited policy](056-layers.md)

## M18: L8 Grants proposed by agents

Let planners cite prior findings in a proposal with no effect on authority.

Depends on M10. 3 points.

- [TASK-057 Accept inert, evidence-backed grant proposals over MCP](057-proposals.md)

## M19: L9 Dispositions

Gate finding closure, suppression and allow-list changes as ordinary catalog actions.

Depends on M10. 5 points.

- [TASK-058 Require leased exceptions and human-confirmed suppression](058-dispositions.md)

## M20: L10 Pinned tool definitions

Withdraw changed tools and require human review of any new definition.

Depends on M10. 3 points.

- [TASK-059 Check signed tool pins at admission and use](059-tool-pins.md)

## M21: L11 Decoys and content for intruding agents

Place leased decoys only on owned systems. Record contact, skip routine first-party use and remove without a lease or reinstatement.

Depends on M10. 8 points.

- [TASK-060 Register decoy assets and observe synthetic contact](060-decoy-inventory.md)
- [TASK-061 Lease decoy placement and verify permanent removal on owned systems](061-decoy-actions.md)

## M22: L12 Finding classes

Constrain a grant to the registered classes of every cited finding.

Depends on M10. 3 points.

- [TASK-062 Require every cited finding to match the grant's class list](062-class-filter.md)

## M23: Combined conformance and Cedar experiments

Check the complete build, revisit translation differences and assess the two optional Cedar tools.

Depends on M10, M11, M12, M13, M14, M15, M16, M17, M18, M19, M20, M21, M22. 13 points.

- [TASK-063 Compare every core decision across optional builds](063-combined-conformance.md)
- [TASK-064 Evaluate symbolic verification of Cedar ceilings](064-symbolic-locks.md)
- [TASK-065 Compare generated adapter schemas with signed contracts](065-derived-schema.md)

## M24: Defensive measurement and pilot evidence

Analyze approved observations, measure collateral effects and prepare owner-reviewed evidence for the next specification.

Depends on M23. 16 points.

- [TASK-066 Build a defensive behavior catalog from approved telemetry](066-behavior-catalog.md)
- [TASK-067 Score fixed and rotating defensive comparisons](067-paired-measures.md)
- [TASK-068 Prepare the month-long owner review and external pilot protocol](068-shadow-study.md)
- [TASK-069 Assemble the qualification report and specification feedback](069-evidence-review.md)
