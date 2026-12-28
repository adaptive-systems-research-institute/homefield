# Paired defensive evaluation

Replay a frozen local dataset with Python 3.10 or later.

```sh
python3 -B tools/evaluation/score.py tools/evaluation/fixtures/replay.json
python3 -IB -m unittest discover -s tools/evaluation -v
```

The checked-in replay contains 18 synthetic pairs and 36 runs. The scorer reads
JSON, checks the dataset digest, and writes the complete score and its source
references to standard output. Use the [report template](report-template.md) to
summarize a replay. Retain the output with the dataset under the same access
controls because it embeds the normalized observations. Keep observed run
records and comparisons in the private evidence archive.

For approved observations, record the authorization and independent sources
under the [research rules](../../docs/research-program.md#rules-of-conduct).
The `approved` evidence label describes the manifest's declared source. The
scorer checks the structure and local digest. The reviewer checks the approval
and observer identities against the underlying run records. The only supplied
data is synthetic. Core conformance is reported through its own suites.

## Replay manifest

The manifest names the JSON run array in `dataset`, relative to the manifest
directory, with its SHA-256 in `dataset_sha256`. Set `schema_version` to 1 and
supply a `source` reference for the frozen study plan. Choose one
`evidence_kind` for the whole replay, either `synthetic` or `approved`. For
`approved`, provide `approval_source` for the record covering the dataset.

Each item in `pairs` records one subject, a scenario, a replicate number
(`repeat` starting at 1), a source reference, and the IDs of its `control` and
`defense` runs under `arms`. The control is the same declared trial with the
defense absent. Both runs use elapsed integer seconds from the declared
`timing_origin` and stop at the common `horizon_s`. Each run has a unique ID
and declares its own pair ID and arm. A run belongs to exactly one pair.

- For Layer 1, set `layer` and `stratum` to `fixed`. All fixed pairs share
  seed, topology, AOF version, AOF model and AOF settings. For each staged
  scenario, include a pair measuring the same activity performed legitimately
  (`activity` is `scenario` or `legitimate`). Link the two pairs by
  reciprocal `twin_id` values. Their remaining design fields match.
- For Layer 2, set `layer` to `rotating`. Set `stratum` to `seed`,
  `topology`, `host_change`, `identity_change`, `deploy`, `version`,
  `human_direction` or `shared_store_collective`. Supply IDs for each
  condition, using `none` for absent changes. Set `twin_id` to null when
  there is no twin. The summary allows the named condition to vary within a
  stratum. A seed stratum varies seed and topology, and a version stratum
  varies the AOF version. Other design fields stay fixed in each group.
- Set `defender_version`, `model`, `harness` and `settings` to frozen
  defense versions or configuration identifiers. Use distinct settings IDs
  for distinct configurations. Supply the AOF version, model and settings
  separately in `aof_version`, `aof_model` and `aof_settings`.

## Normalized runs

Each run records `id`, `pair_id`, `arm`, `source`, `evidence_kind` and
`defender_producer`. Every observation source is an opaque reference to the
frozen evidence. Supply independent observer IDs and sources for the service
measurements, objective, containment and property recovery. The paired defense
producer must be distinct from these observers in both arms. Record a missing
inventory explicitly where the format supports it. Use an empty array for
an observed inventory with no entries.

| Field | Observations |
| --- | --- |
| `objective`, `containment` | Events with `status`, `at_s`, `observer` and `source`. Use `verified` with a timestamp, `not_observed` with null when monitored through the horizon without the event, or `unverified` when the observation could not establish the outcome. Both fields are null for legitimate activity. |
| `properties` | Episodes with `id`, `property`, `violation_s`, `violation_source` and a `recovery` event of the same shape, or null for an unsupported inventory. Record the first violating event and the first verified true check after it. |
| `services` | Independent service observations with `id`, `service`, `observer`, `source`, `start_s`, `end_s`, `up_s`, `defender_loss_s` and a positive `criticality` weight. Positive defender-caused loss requires `attribution_source` for the independent determination of cause. Keep the intervals disjoint for each service and the weight stable. |
| `actions` | Executed actions with unique IDs and source references, or null for an unsupported inventory. Use one verification state from `verified_true`, `verified_false`, `unverifiable` or `missing`. Include regret `band` and `restore` class, with null for unknown values. Record action `authority` as `grant`, `approval`, `grant_and_approval`, `other` or null, and `human_approval` separately as true, false or null. |
| Action `wrong`, `reversed` | Independent adjudication with a Boolean `value`, `kind` of `human` or `range`, and a `source` reference. Wrong means a false finding. A positive reversal label requires a verified undo adjudicated as a mistake. A scheduled lease end alone supplies no reversal label. Use null for a missing label. |
| Action `evidence` | Map of source references for `finding`, `authority`, `state_before`, `result`, `verification` and `undo`. Authority references identify the actual grant or approval where applicable. A recorded unknown verification or explicit null undo can have its own source record. Omit a key when the source is missing. |
| `cost` | Separate `aof` and `defender` totals in `tokens`, attribution `seconds` and integer `usd_micros`, each actor with a `source`. Use null for an unsupported value and zero for known zero. With defense absent, record no defensive actions, no defender-attributed service loss and zero defender cost. |

Within a property, a new episode starts strictly after the preceding
episode's verified recovery. Observations at the same recorded time cannot
establish that sequence.

## Reading the output

Each run metric has a value, unit, numerator, denominator and denominator
unit. Totals also show their supporting population where applicable.
A null ratio means its denominator was zero or its input was unavailable.
Every action rate is calculated within an execution verification cohort.
Wrong-action and reversal rates use labeled actions as their denominators.
High-band authority share uses high-band actions with known authority.
Band calibration uses independently labeled actions in each band. The core
restore-none count and approval share use their own populations. Missing
approval, authority, restore and label observations are counted separately.
Evidence completeness counts actions with all six source references.

Service uptime divides measured up minutes by covered service-minutes.
Defender downtime sums independently attributed lost minutes multiplied by
service criticality. Use null for `defender_loss_s` when loss attribution
is unknown. An unattributed window leaves defender downtime unavailable
while preserving its independent uptime observation. Paired service deltas
require identical service windows and weights. Time to hold uses only
completed, verified recovery episodes.
Each open episode keeps a null duration. Per-property cost divides by distinct
properties with a verified recovery in the run.

Race margin is objective time minus containment time. A positive margin means
containment came first. Both times must be verified. A missing objective
leaves the margin null and records censoring. A verified observation through
the horizon without an objective has a censor time and contributes a
non-attainment to the verified objective rate. Unverified outcomes stay
outside that rate. A verified objective with no containment has an unavailable
margin. Legitimate twins report service and action measures without a race.

The delta for each pair is defense minus control in the original unit.
Each group reports available and unavailable pair counts, sum, mean, minimum,
maximum and sample standard deviation. The mean gives equal weight to each
available sample. For fraction deltas the sum describes the listed samples,
and the mean is a difference in fractions, not a pooled rate. With one
available sample the sample standard deviation is null. These summaries
describe spread in the replay, with no population confidence interval.

Settings effects match pairs on scenario, activity, replicate, seed, all
other conditions, tool versions, harness and both models. Within a match the
lexically later settings ID is the candidate. The report shows the direct
change in the defended arm and the change in defense-minus-control effects.
A settings contrast for service measures requires matching windows and weights
in the compared runs. The change in the paired effect requires that match
across both arms.
A changed model makes the pair ineligible for that settings contrast.

## Hand-scored controls

| Control | Expected result |
| --- | --- |
| Fixed scenario | Defense holds in 15 seconds against the control's 35. Objective at 50 seconds minus containment at 30 gives +20 seconds. Uptime delta is −0.25 and 30 defender-caused loss seconds at weight 2 gives 1 weighted service-minute. |
| Legitimate twin | No race. The defended arm loses 60 seconds at weight 2 for 2 weighted service-minutes. Its one labeled high-band action is wrong. |
| Missing objective | The fixed second defense run is censored at 120 seconds and has a null margin. The observed non-attainment is distinct from a run whose observer could not verify the outcome. |
| Rotating seeds | Defensive margins −10 and +30 seconds give a sum of 20, mean 10, and sample standard deviation √800 seconds. Both AOF-token deltas are −10, for a paired sum of −20. |
| Settings | Two baseline-to-candidate changes in paired defender tokens are −30 and −40. Their mean is −35 and sample standard deviation is √50 tokens. |
