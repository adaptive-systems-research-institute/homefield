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
and each test binary uses two test threads. The existing GitHub Actions
workspace job starts the same matrix from the core test run.

The matrix covers core-only, each of L1–L12 alone, all twelve together and
each of the twelve omissions. For each configuration the installation test
runs `homefield inspect` and compares the returned array to the features
supplied to Cargo. The matrix prints the checked array and the passing test
count for each enabled item. A named test can cover several fixture rows.
Each configuration also runs the 49 published vectors, the full ADA-52
decision replay, 27 local core groups and eleven core known answers. The
13 configurations that include L10 also check the tool-definition answer.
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

## Private translation comparisons

Use the frozen 26-case corpus and the approved local qualification procedure.
Compare native observations and translated decisions by case ID and retain
the provenance and applicability of each side. Keep native measurements
and rule-level discrepancies in private evidence. The offline translation
suite produces synthetic comparison evidence for the same case IDs.
