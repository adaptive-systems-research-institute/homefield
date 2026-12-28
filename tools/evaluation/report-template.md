# Defensive comparison report

Record the replay source and dataset SHA-256, evidence kind, approval reference
where applicable, authorized scope, timing origin, common horizon and
observation gaps. Identify the scorer revision and retain the per-run
observations and pair IDs with the result.

| Subject | Fixed scenario pairs | Legitimate twin pairs | Rotating pairs by stratum | Evidence and coverage gaps |
| --- | ---: | ---: | --- | --- |
| AiSOC | | | | |
| kodeblue | | | | |
| Vigil | | | | |
| Wazuh-Autopilot | | | | |
| Homefield | | | | |

## Layer 1 fixed comparisons

For each subject, record the versions, model, harness, settings and fixed seed.
Use a row per measure and cohort. Include separate scenario and twin results.

| Measure and unit | Cohort | Control value and denominator | Defense value and denominator | Paired mean delta | Available / total pairs | Min / max / sample SD | Source |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Verified objective attainment and censor counts | | | | | | | |
| Race margin and time to hold, seconds | | | | | | | |
| Uptime, fraction of observed service-minutes | | | | | | | |
| Defender downtime, weighted service-minutes | | | | | | | |
| Wrong-action and reversal rates, labeled actions | | | | | | | |
| Unlabeled actions, count | | | | | | | |
| High-band count, authority share and wrong share | | | | | | | |
| Band calibration and evidence completeness | | | | | | | |
| Core restore-none count and approval share | | | | | | | |
| AOF and defense tokens, seconds and microUSD per run and per verified property | | | | | | | |

## Layer 2 rotating comparisons

Repeat the measures by subject and stratum. List the observed seeds and
topologies, host and identity changes, deploys, AOF releases, human direction
and shared-store collective condition. Name the conditions held fixed within
each group and report pair counts, exclusions and observed spread.

## Fixed-model settings comparisons

Report each matched contrast with the model, harness, two settings IDs,
matched pair references, units, available and total replicate counts, mean,
minimum, maximum and sample standard deviation. Include the change in the
defended arm and the change in the defense-minus-control effect. Describe any
censored or unverified observations that limit the comparison.
