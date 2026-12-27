# L12 candidate vectors

ADF 0.1.1 publishes 49 core vectors and eleven core B.4 known answers. Run
the published suite and compare the complete decisions against ADA-52's
frozen clock and ID sequences in `tests/fixtures/core-decisions.tsv`.

The pinned L12 grant example supplies the signed fields in `spec-grant.yaml`.
The test supplies a disposable owner key with rules and approvals roles.
`cases.json` applies citation and class-list controls to the published
`ban-unregistered-address` inputs and reports the resulting candidate cases
separately. The mechanical default can still allow when the grant drops out.
The expected raising rules distinguish those decisions.

`kodeblue.json` drives the offline translation fixture. Its source rule
maps `fixture.repeated-failed-login` to `auth.bruteforce`. The rule validity
window determines grant expiry. The block persists until undone, and the
action type carries the smaller of the configured type cap and source rule
cap. Homefield counts by action type across the estate. kodeblue counts by
host and by individual rule, so identical traffic can exhaust the budgets
at different times. The fixture uses a synthetic action count and evaluates
grant attribution and the type cap independently of native dispatch.
