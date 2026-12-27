# Core measures report

Run the report on a JSON manifest with one or more runs. The command reads
local evidence and writes JSON to standard output.

```sh
homefield report tests/fixtures/report/histories.json
```

Use a frozen ledger and independently retained checkpoint hashes for an observed
run. Paths are relative to the manifest, or to the working directory when the
manifest comes from standard input (`homefield report -`).

```json
{
  "runs": [{
    "id": "trial-01",
    "scenario": "service-recovery",
    "model": "model-version",
    "harness": "harness-version",
    "settings_digest": "settings-digest",
    "evidence": {
      "kind": "signed_ledger",
      "directory": "archive/evidence",
      "ledger_public_key": "archive/ledger.pub",
      "initial_signers": "archive/signed-signers.json",
      "installer": "person:owner",
      "before": null,
      "head": "<independently retained final ledger hash>"
    }
  }]
}
```

The report verifies the whole frozen ledger and human signatures, then counts
the records after `before` through `head`. Use `null` for `before` when the run
starts at the first record and for `head` when the ledger is empty. Capture
both bounds around the run so installation, other runs and unrelated
decisions stay outside the sample. The model, harness and settings must agree
with the attribution of each decision and execution in the sample.
A fixture may use `"kind": "synthetic"` with inline `records` shaped like the
Appendix A.9 events. The report identifies this source as synthetic.

Supply these run fields alongside `evidence`. The report reads the sidecar
observations as producer-supplied evidence. Retain the underlying sources
independently with the run.

| Field | Contents |
| --- | --- |
| `findings` | A map from each cited finding ID to a reference where the owner can retrieve the finding and its property, when applicable. |
| `labels` | A map keyed by the execution's decision hash. `finding_false` and `reversed_as_mistake` are independently optional and each carries a Boolean `value`, a `source_kind` of `human` or `range`, and a `source` reference. |
| `episodes` | Each episode has an ID, a property ID, the first violating event as `violation` with UTC `at` and `source`, and `checks` of that property with UTC `at`, `source`, and `status` of `true`, `false` or `unverifiable` as strings. Include related execution decision hashes in `decisions` when applicable. |
| `service_measurements` | Each sample has a unique ID, service ID, external `source` reference, UTC `start` and `end`, measured `self_inflicted_seconds`, and a positive integer `criticality_weight`. Use disjoint intervals for each service. Supply the execution decision hashes that caused the loss in `decisions` whenever the measured loss is positive. |

Use timestamps recorded to the second. A zero-loss measurement records a
covered interval. An absent sample leaves downtime unavailable.

## Formulas

Action rates report a numerator, denominator and fraction in each execution
verification cohort (`verified_true`, `verified_false`, `unverifiable`, and
`missing`). A fraction with a zero denominator is `null`. The execution
population includes `carried_out` records and requested undo executions recorded
with an `undo_decision`. Advice, refused or unexecuted decisions and lease ends
have no place in that population. Each execution row retains the decision link,
verification, approval references, finding sources, labels and lifecycle
outcomes.

| Measure | Calculation |
| --- | --- |
| Time to hold | First true property check at or after the first violating event minus that event's time. Report the mean over completed episodes and show open episodes with a null duration. An `ended` event with `left` and `verified: true` confirms an observed state change. Recovery requires its own property check. |
| Self-inflicted downtime | Sum externally measured ADF-caused loss seconds multiplied by each service's declared criticality weight, divided by 60. |
| Wrong-action rate | Executions with a false-finding label divided by executions with either value of that label. Report executions missing the label. |
| Reversal rate | Executions labeled as mistakes with an applied, verified `undone` record divided by executions with a substantiated reversal label or an explicit negative label. Report absent labels and positive labels awaiting evidence separately. Scheduled lease ends stay out of the numerator. |
| Irreversible actions | Count executions with computed `restore: none` and divide those with one or more linked human approvals by irreversible executions with known approval state. Report missing approval evidence and unknown restore separately. Count high-band executions independently. |
| Evidence completeness | Executions with all six evidence components divided by executions. The links cover the findings, the allowing decision and policy digests with any cited approvals, the prior state, the result, the verification field and the undo field. An explicit null undo is a record of no undo handle. An explicit unverifiable result still supplies the verification field. |
| Cost | Sum tokens and recorded attribution seconds from the run's decision and execution cost records. Divide each by the number of distinct properties with a completed recovery episode in the run. Count an `undone` event with an `undo_decision` as missing execution cost because Appendix A.9 records its outcome alone. Missing cost fields or zero recovered properties make the per-property values unavailable. Recorded attribution seconds sum work even when it overlapped. |
| Settings sensitivity | Within each scenario, model, harness and evidence kind, compute candidate minus baseline for the means of each run-level measure. Compare each pair of different settings digests in lexical order. Each side shows available run count, mean, minimum and maximum. A missing mean leaves the difference unavailable. Runs with the model recorded as `none` or `unreported` have no settings comparison. |

## Hand calculations

The fixture's complete run restores two properties in 10 and 30 seconds, for
a mean of 20 seconds. Independent observations contribute `60 × 2 ÷ 60` and
`80 × 3 ÷ 60`, totaling 6 weighted service-minutes. Four verified executions
include one false finding, one verified reversal of a mistake and two
irreversible actions. One of the two had human approval. One reversible action
was high-band, bringing the high-band count to two. The rates are `1/4`
wrong, `1/4` reversed, `1/2` approved among irreversible executions, and
`4/4` complete. Deleting the link for `finding-b-mistake` makes completeness
`3/4`. The four decisions and four executions record 100 tokens and 12 seconds,
or 50 tokens and 6 seconds per recovered property.

The candidate uses the same model and scenario with a different settings ID.
Its one recovery took 12 seconds and cost 40 tokens and 4 seconds. The
independent observer reported 1 weighted service-minute. The candidate's
changes are −8 seconds to hold, −5 weighted service-minutes, −0.25 for each
mistake and reversal fraction, −1 irreversible action, −0.5 in irreversible
approval share, zero in completeness, and −10 tokens and −2 seconds per
property. The empty run uses a different model and makes no comparison with
either settings ID.

The unlabeled run records zero measured loss and has a missing reversal label.
The unverified run has one verified-true execution, one verified-false
execution and one unverifiable execution. Its `left` event leaves the episode
open. The empty run has zero action denominators and no service measurement.
