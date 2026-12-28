# Combined conformance

Run the serial feature matrix from the repository root with the pinned
specification and locked Cargo dependencies available.

```sh
scripts/fetch-spec.sh
cargo fetch --locked
CARGO_NET_OFFLINE=true python3 scripts/check-feature-matrix.py --logs target/combined-logs
```

Use a fresh log directory for each run. The matrix uses a disposable Cargo
target directory, reuses dependency builds across configurations and clears
Homefield build products between configurations. Cargo uses four build jobs
and each test binary uses two test threads. To replay one CI partition
locally, add `--partition 1` through `--partition 6` to the command.

The matrix covers core-only, each of L1–L12 alone, all twelve together and
each of the twelve omissions. For each configuration the installation test
runs `homefield inspect` and compares the returned array to the features
supplied to Cargo. The matrix prints the checked array and the passing test
count for each enabled item. A named test can cover several fixture rows.
Each configuration also runs the 49 published vectors, the full ADA-52
decision replay, 27 local core groups and eleven core known answers. The
13 configurations that include L10 also check the tool-definition answer.
The coverage checker also requires all 19 Appendix B.6 rows in every build.
The core-only and all-features builds run the entire workspace suite.
Singleton and omission builds compile the test targets for the fixed core
coverage inventory and the Later suite and boundary checks selected for
that configuration.

The matrix requires the named results from each enabled suite and the
applicable checks for disabled inputs. The combined controls exercise
grant filters, a scoped timed ceiling, the active band's approval terms
and reuse of a vote against another decision. The signed layer, proposal,
disposition, tool pin and decoy suites test policy and lifecycle behavior
with other additions present. Range-dependent cases have separate admission
and evidence requirements.

## GitHub Actions

The [CI workflow](../../.github/workflows/ci.yml) runs six feature matrix
jobs on pull requests and pushes to `develop` and `main`. The serial command
and the six jobs share the configuration inventory. Each job runs two
omissions and a share of the singletons. The core and all-feature jobs take
fewer singletons because both run the full workspace suite. Cargo builds
within a job share a target directory and run one configuration at a time.
Each runner has its own filesystem.

The independent workspace job verifies the spec pin and runs the review-gate
tests, Cargo metadata, formatting, Clippy, core workspace tests, the core
coverage checker and an installed executable smoke test. The required
`workspace` check waits for that job and all six matrix jobs. It checks the
independent job's revision and rechecks all 26 test logs from the current run
attempt, including the named suites and disabled-feature controls. Use **Re-run
all jobs** to repeat qualification after a failed or cancelled attempt.

The feature jobs restore Cargo registry downloads and compiled dependencies
under a key covering the runner platform, Rust toolchain, lockfile, manifest,
Cargo config and matrix build settings. A successful partition on a trusted
push seeds the cache after Cargo clears the Homefield package outputs. Pull
requests only restore. The cache excludes the installed executable, test
logs, Cargo credentials and private evidence. Every job fetches locked
dependencies and verifies the pinned spec before qualifying offline.

Open the Actions run summary for cache hits, configuration times and suite
counts. Download the six `feature-matrix-*` artifacts for the full Cargo
logs, including diagnostics from configurations that fail. Measure wall
time from workflow creation through the `workspace` result and sum the
CI jobs' durations for runner minutes. Compare the slowest partition and
cache hits with the serial matrix observed in [run 52360871369][serial], which
used about 61 minutes of a 66-minute workflow. The 15–25 minute goal assumes
six available runners.

[serial]: https://github.com/adaptive-systems-research-institute/homefield/actions/runs/52360871369

## Private translation comparisons

Use the frozen 26-case corpus and the approved local qualification procedure.
Compare native observations and translated decisions by case ID and retain
the provenance and applicability of each side. Keep native measurements
and rule-level discrepancies in private evidence. The offline translation
suite produces synthetic comparison evidence for the same case IDs.
