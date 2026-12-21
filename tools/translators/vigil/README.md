# Vigil offline policy comparison

This comparison uses Vigil revision `877f00b79ccc813893247afcea42346e586d867c`
(Apache-2.0) and ADF 0.1.1
(`e748909b4c01e3f993c0ad69c86b114f488f4870fcb38e99be75fd9e69f1d93d`).
Source references in the translator and [limits inventory](limits.json) are
relative to the pinned Vigil tree. The policies, snapshots, expected outcomes
and core declarations are original Homefield fixtures.
[Vigil source](https://github.com/Vigil-SOC/vigil/tree/877f00b79ccc813893247afcea42346e586d867c)

| Rule | Core candidate and limits |
| --- | --- |
| Effect classes | Read and read-unverified map to the same no-state read shape. The fixture models a reversible release with a separate undo and an irreversible capture discard with no restore path. The source class does not establish restore quality, regret or lease duration. Unknown tools have no declaration. |
| Assist and Act | A1 keeps a write with a human in the proposal path. A3 represents one eligible, explicitly selected synthetic stream because the source has no automatic lease. The reversible and irreversible flags default off independently. Each controls only its own class. The fixture's permanent isolation remains at A1. Bounded isolation stays unsupported because the core binds a lease to the action type and the modeled Vigil route does not supply one. |
| Declared intent | Each explicit declared flag can narrow its matching stored flag. Unspecified flags add no grant. Unknown fields or invalid values fail translation. Workflow tiers, tool bindings, score factors and declaration reconciliation are recorded in the inventory. |
| Service identities | Core's rule-signing check rejects a replacement signed by a service key claiming to be the owner. The identical replacement verifies with the disposable owner fixture key. |
| Operator and unattended checks | Vigil checks a human-started write against live role and the approval bound to the call. An unattended direct call under Assist is refused. An unattended proposal may stay queued for a person or qualify for automatic release and then face the execution check. Core has no trusted origin input. The comparison projects the selected proposal path and keeps the direct-call difference visible in a separate control. |
| Tool hashes, earned tiers, reversal holds and dispositions | The inventory links these to L10, L1, L2 and L9. L4 captures only part of the origin distinction. The core candidate uses none of these additions. |

Vigil's shipped cap is 10 ceiling-approved proposals across action types in a
60-minute window. It counts from approval, including the boundary, regardless
of what happens to the proposal afterward. Core counts that action type's
executions in the preceding hour, including human-approved executions, plus
still-valid unexecuted allows. Core excludes executions exactly an hour old.
A person can still approve a core action at the cap. The shared release
fixture selects one stream and places all 60 prior actions inside both
windows. Additional controls exercise nine and ten prior releases, an
approved execution, a pending allow, an unreadable count and a cap of zero.
A second stream can exhaust Vigil's cap before the candidate's local counter
reaches it. The translator requires an explicit single-stream fixture for
automatic writes and provides no equivalent for the mixed-stream case.
[Release policy and counter](https://github.com/Vigil-SOC/vigil/blob/877f00b79ccc813893247afcea42346e586d867c/core/response/containment.py#L856-L966)

## Evidence

[report.json](report.json) records all 26 unchanged [shared requests](../requests.json)
with the corpus and case digests. Three rows match, two differ on approval
semantics and 21 carry explicit limits. The synthetic approval terms use one
owner and 30 minutes. The difference records the distinction between core's
second-pass re-evaluation and Vigil's separate bound call checks. Native
approval consumption and matching timing remain outside the replay.
The two read cases use the same authority across core strength cells because
the shared requests have just one finding ID.

[vectors.json](vectors.json) contains five Appendix C candidate vectors, one
per array entry. The translator emits complete signed Appendix A documents
with disposable keys. Vector documents have empty signatures according to
Appendix C. The runner validates the decision format after evaluating each
vector against immutable synthetic snapshots. There is no actuator in the
replay. TASK-035 uses the frozen request corpus for qualified observations.
The common harness rejects this fixture report as native evidence.

```sh
cargo test --offline --locked --no-default-features --test vigil_translation
```

Set `HOMEFIELD_EMIT_VIGIL_EVIDENCE=1` and run the same test with
`-- --nocapture` to emit the report and vectors.
