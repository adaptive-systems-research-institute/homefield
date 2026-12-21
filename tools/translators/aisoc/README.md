# AiSOC offline policy comparison

The source revision is [AiSOC 2400daa9](https://github.com/beenuar/AiSOC/tree/2400daa9e047438b7f71260556e2cbebab23a4b5), AGPL-3.0, and the ADF pin is 0.1.1 at `e748909b4c01e3f993c0ad69c86b114f488f4870fcb38e99be75fd9e69f1d93d`. The inventory records facts from the external source. The translator and fixtures are original Homefield material. The offline test needs only the Homefield checkout and cached Cargo dependencies.

## Inventory and authority

[contracts.tsv](contracts.tsv) records the 76 keys in the [capability table](https://github.com/beenuar/AiSOC/blob/2400daa9e047438b7f71260556e2cbebab23a4b5/services/actions/app/live_actions/capability_contracts.py). Columns are verb, line in that file, impact, declared approval, reversal class, reverse verb, presence of a verification probe, and permission symbol. The translator emits five action declarations and a defaults document. For each of the other 71 contracts it records a source-keyed limit covering the missing connector scope, intended ceiling, reversal and verification. Omitted verbs are unavailable in the candidate catalog.

| Input | Core candidate or limit |
| --- | --- |
| Observe L0 | A0 ceiling. Core emits advice for a known request where AiSOC blocks execution. |
| Notify L1 and contain L2 | Automatic reads, preview ceiling on the mapped writes. The legacy blast ladder and the registry impact ladder differ. The fixture uses advice where it models preview. |
| Remediate L3 and automate L4 | Reads may run unattended. The mapped writes stay at A1. The source matrix permits through moderate at L3 and high at L4, subject to blast, contract and other checks. |
| Tenant block and force-auto | A0 caps the declared isolation override for block. Force-auto removes its preview ceiling while the declaration's A1 lock still applies. The L0 ceiling remains in force in the candidate. |
| Allow-list | Unexpired action/target matches can contribute to legacy high-blast automation with L4 and the high-blast switch. Core emits no authority from an allow-list entry. Fixture input containing an allow-list fails translation. |
| Analyst, mandatory human and severe | A1 ceilings. The fixture uses one named human with a 30-minute deadline. Irreversible and prohibited contracts are excluded from execution. An undeclared action receives `unknown_action_type`. |
| Criticality | The source raises low, moderate and high impact one step on high or critical assets. The critical isolation request computes high regret from the target snapshot and remains human-controlled. Core uses its own regret scale. |
| Mailbox reach | `quarantine_message` maps to `purge_email`. Source impact is moderate at 1–4 mailboxes, high at 5–24, and severe from 25. Core adds the mailbox count to the one service target, making reach wide at 25 mailboxes. The A1 lock covers both sides of each source boundary. The single and many corpus cases carry 1 and 30 respectively. |
| Earned authority, schedules, confidence and suppression | L1, L3, L5 and L9 respectively. The fixture retains a conservative approval ceiling for mapped writes and issues no earned grants or suppression changes. |

A platform reverse maps to a separate undo declaration and an until-undone effect for the modeled host and mailbox actions. The fixture declares exact restoration but supplies no tested targets, so the gate applies its untested-undo rule. A no-effect read has no undo. Self-healing maps to an effect that ends by itself with no implied recovery of interrupted state. Manual-only maps to an enduring effect with operator effort and needs a reviewed restore procedure. An irreversible effect has no restore path.

The isolation and mail candidates use synthetic predicates on target state. Host release has null verification with a reason because the pinned contract lacks a probe. Reads have null verification because they leave no persistent effect. The predicates describe the original synthetic estate, and the test evaluates decisions before execution.

## Evidence

[report.json](report.json) covers all 26 requests in the [frozen corpus](../requests.json). Five rows match, two isolation rows differ in lease duration, and 19 are explicitly unsupported. The left side is a fixture. The right side invokes Homefield's pure core gate for the seven supported comparisons. Both sides use the corpus's exact request and case digest. The synthetic approval terms normalize a single named analyst and deadline. Approval consumption and rechecking remain unevaluated in this comparison.

The corpus labels evidence corroborated but each exact request cites one finding ID. The core fixture uses single strength because it cannot add an independent finding without changing the request. The synthesized defaults use the same candidate level across strengths in each band, so this limitation does not change the compared authority. The candidate's one-per-hour action limit is a synthetic core field, and the source rate-limit case is unsupported. The report's translated digest binds the sorted set of translated document hashes. Its original digest binds the exact TSV bytes followed by the exact synthetic tenant JSON bytes.

```sh
cargo test --offline --locked --no-default-features --test aisoc_translation
```

The test compares reproducible results to the checked-in report. To emit the report and seven standalone Appendix C candidate vectors, run:

```sh
HOMEFIELD_EMIT_AISOC_EVIDENCE=1 cargo test --offline --locked --no-default-features \
  --test aisoc_translation compares_frozen_requests_against_fixture_expectations -- --exact --nocapture
```

Each `VECTOR` line holds one JSON document with the gate inputs and candidate expectation. JSON can be used as YAML for these vectors. The core gate replay uses a disposable fixture signer, immutable snapshots and no actuator. It calls no external process, connector, model or network. The common harness rejects this report as native evidence. The qualified range comparison uses the same frozen corpus and binds native observations to the revision, corpus digest and request IDs.
