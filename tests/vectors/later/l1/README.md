# L1 cases

ADF 0.1.1 publishes no L1 decision vectors. The published L1 YAML illustration
names one grant and sets `unlocked_version` to null. Homefield checks its shape
in `promotion.yaml`, with a complete digest and a disposable signing key.
The 49 published core vectors and eleven core known answers run separately.

The local candidates exercise grant lists, an unlocked version, and both
together. They compare exact hashes for two signed action-type revisions and
trigger demotion independently for agreement, a wrong action, failed undo,
model, harness version and settings. They also cover an overdue check after
restart and interrupted writes during demotion.

| Case | Count and rate in the candidate | What the count represents |
|---|---|---|
| ADF illustration | 200 at 95% | Minimum in the published promotion example |
| AiSOC agreement projection | 100 at 95% | AiSOC's sample and agreement thresholds. AiSOC also checks malicious sample count, recall, abstention and recent drift. |
| Vigil workflow scenario | 20 at 90% | A synthetic owner floor. Vigil records a floor per workflow and computes agreement per model. Its false-close test also requires at least 20 answered draws, at least half of the draws answered, and a Wilson lower bound above the complement of the floor. |

The cases count each completed human comparison once. Unjudged samples are
excluded. A window with zero completed comparisons supplies no agreement
evidence. The numeric cases exercise the Homefield thresholds, with the native
AiSOC and Vigil rules described by their separate implementations.

Sources

- [AiSOC 2400daa threshold rules](https://github.com/beenuar/AiSOC/blob/2400daa/services/api/app/_vendor/autonomy_evidence_rules.py)
- [Vigil 877f00b workflow ceilings](https://github.com/Vigil-SOC/vigil/blob/877f00b/core/response/ceiling.py)
