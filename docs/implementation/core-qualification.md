# Qualify the core build

Use the ADF version and commit in [the pin](../../adf-spec.toml). The reference
applies to the build with all twelve Later items absent. Run from the root of
a clean checkout.

```sh
cargo fetch --locked
env -u ADF_SPEC_SOURCE -u ADF_SPEC_COMMIT scripts/fetch-spec.sh
set -o pipefail
cargo test --offline --workspace --locked --no-default-features | tee core-tests.log
python3 scripts/check-core-coverage.py core-tests.log
```

The workspace CI job runs the same tests and checks the log for each required
pass. The [coverage map](../tasks/coverage.md) names the owner of each case.
The [case-to-test inventory](../../tests/fixtures/core-coverage.tsv) binds the
27 Homefield groups and 19 Appendix B.6 rows to their executable checks.
Ignored range tests have separate admission and evidence requirements.

The five translation references cover AI-SOC Labs, KodeBlue, Aegis, Vigil and
Wazuh. Check native comparisons against the verified read-only exit evidence.
The workspace checks the frozen reports without starting external projects.
[Translation corpus and differences](../../tools/translators/README.md)

## Decision reference

The [reference](../../tests/fixtures/core-decisions.tsv) records the published
vector ID, assigned decision ID and SHA-256 of the complete canonical decision
in three tab-separated columns. Each replay reads the clock from the vector
and assigns `d-0` through `d-48` in filename order. It checks the pin's expected
decision and the full decision schema before hashing. The workspace acceptance
target runs the replay twice. The concurrent ledger tests exercise normal
production ID allocation separately.

```sh
cargo test --offline --locked --no-default-features --test core_acceptance \
    published_decisions_match_the_core_reference -- --exact --nocapture
cargo test --offline --locked --no-default-features --test core_acceptance \
    missing_published_case_fails_qualification -- --exact
cargo test --offline --locked --no-default-features --lib \
    eleven_core_known_answers_match_exact_bytes_and_digests_twice
```

Use the `core-reference` lines to compare an optional build against the same
case IDs, clocks and generated IDs. Compare rows by vector ID and investigate
any changed digest against a replay of that case. Core acceptance requires
49 decisions, including five approval passes and two unreadable-defaults
refusals, plus eleven B.4 answers. Builds with L10 also check the tool-definition
answer under the L10 test plan.

## One-owner operation

Use one OpenSSH key held by the external owner signer. Install with its public
key, sign the first signer list and activate the reviewed defaults and catalog.
Use the local ledger, the owner as approver in every band and the shipped quorum
of one. Keep the owner key outside the state directory. Follow the commands
for installation, self-approval, pause, signed lift and audit.
[First run with one owner](first-run.md)

| Profile | Functions added | What to verify |
|---|---|---|
| Map | Model, Detect | Verify property findings and compare estate snapshots. Check that the actuator list is empty and that decisions create no effects. |
| Harden | Harden | Review the prepared change and undo. Sign the answer bound to its A1 decision. Verify the approved change, its postcondition and separately authorized undo. |
| Hold | Isolate | Verify A2 and A3 isolation, management availability, rate limits and the lease end or a separately approved release. |
| Respond | Evict, Restore | Verify revocation and recurrence checks, then restore the approved canary and verify the result. Recheck high-band authority and undo. |

With `l11`, the actuator can select [Respond with Deceive](l11-decoys.md).
Qualify L11 separately from the core profile results.

The installed CLI provides the Map operator flow. Use the installed executable
and the profile adapters exercised by the disconnected integration fixtures for
the range rehearsal. The combined `install range_core_owner` test uses a single
external owner key in one guest. It uses separate state directories for the
fixture episodes, with a local ledger in each. The controller admits the exact
test and synthetic inventory. Its verification binds the result to the tested
revision. The real-clock lease, broker expiry and failure-mode suites have
their own admitted tests. Retain the verified run IDs and index digests in the
private qualification report. [Range controls](../../tools/range/README.md)
