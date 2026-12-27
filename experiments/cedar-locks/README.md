# Symbolic checks for Cedar lock ceilings

This standalone Rust experiment checks two compiler inputs from ADF 0.1.1
§8.3. One carries an A1 ceiling in defaults. The other carries an A1 ceiling
in an accepted, active restriction. Both use the pinned
`rebuild-lab-host-high-band-locked` vector and its high-band A3 grant. Each
control removes the corresponding lock from the synthetic inputs before
compilation. The restriction variant adds action, strength and scope
selectors to the original high-band selector.

## Reproduce

Run from the repository root with Rust 1.99.1 and cvc5 1.3.1. The experiment
locks Cedar to 4.15.0, the same version as the core lockfile, and SymCC to
0.9.1. The recorded cvc5 build reports git revision `ea1b484`. Its macOS
arm64 executable has SHA-256
`6b93983220a5aefe7ff80238b0312274aa6c51e442e8adbdc00f47979adc60a8`.

```sh
scripts/fetch-spec.sh
export CVC5=/absolute/path/to/cvc5
"$CVC5" --version
cargo run --locked --manifest-path experiments/cedar-locks/Cargo.toml
```

Append `-- defaults`, `-- restriction`, `-- drop-defaults`, or
`-- drop-restriction` to run one fixture. Each query gets a fresh solver and a
60-second solve and model-recovery deadline. The harness exits unsuccessfully
on an unresolved query, unexpected status, or replay mismatch. Use the
single-fixture command to reproduce a compiler error, solver unknown result
or timeout. The harness reports those as unresolved.

## Domain

The input documents come from the repository's ADF pin at
`e748909b4c01e3f993c0ad69c86b114f488f4870fcb38e99be75fd9e69f1d93d`.
The experiment signs synthetic documents in memory with the same
deterministic key pattern as the core conformance runner. The compiler
receives one active grant and, for the restriction case, one accepted
restriction with no lift. The vector fixes the evaluation time at
2026-12-12 14:31:09 UTC.

The projected Cedar schema has one `Agent` principal type, one `Asset`
resource type and one `Action::"policy"` request environment. It requires
the two consulted asset attributes, `tags: Set<String>` and
`criticality: Long`. The independent prohibited-request predicate in
[src/main.rs](src/main.rs) fixes their values to `["lab"]` and `0`, the
principal to `Agent::"agent:responder-1"` and the resource to
`Asset::"condition"`, Homefield's Cedar representation of the target. The
context fixes the requested action type to `rebuild_host`, band to high,
strength to corroborated, and reach to known. The `rebuild_host` rate limit
has not been reached. Other strings in the reached-limit set have no
effect in this policy. The finite projection has two candidate levels,
A2 and A3.

This domain exercises numeric ceiling and equality tests, a Boolean field,
string and set membership, and conjunctions over present attributes.
Missing and stale facts, evaluation diagnostics, other action types and
selectors, other estate snapshots, restriction lifecycles, approval passes,
leases and optional features remain outside this result. The gate computes
reach, regret and strength in the concrete replay. The solver takes those
values as inputs.

## Obligations and replay

Each query asks whether the policies under test and a separate permit
describing prohibited requests can both allow a request in the domain.

- **Full policy** uses every rule emitted by the production compiler.
- **Lock coverage** uses only forbids emitted for the intended lock's source
  document, plus a synthetic unconditional permit. This checks that the
  intended forbid alone covers the domain. Cedar gives a matching forbid
  precedence over every permit, so this obligation covers any grant that
  compiles to a permit under these assumptions.

UNSAT establishes disjointness on the projected schema. SAT returns a
request and entities. The harness authorizes that witness with Cedar,
replays its candidate level on the original snapshot through Homefield's
compiled-policy API, and runs the pure decision entry point on the same
synthetic ADF request. The lock coverage control can admit a candidate that
another forbid denies during replay. In particular, `rebuild_host` has
nothing to end at expiry, which independently forbids A2. The full-policy
control must replay a candidate allow and an A3 gate decision.

The experiment lives in its own Cargo workspace. Appendix C and the
operational binary use Homefield's root workspace and lockfile.

## Results

| Fixture | Full policy | Lock coverage | Homefield decision |
|:--|:--|:--|:--|
| Defaults lock | UNSAT | UNSAT | A1, require approval |
| Active restriction lock | UNSAT | UNSAT | A1, require approval |
| Drop defaults lock | SAT at A3 | SAT at A3 | A3, allow |
| Drop active restriction lock | SAT at A3 | SAT at A3 | A3, allow |

All four SAT witnesses replayed as an A3 candidate allow and an A3 gate
allow. Each witness used high regret, corroborated strength, known reach, an
empty reached-limit set, and the fixed lab resource and request. The run
returned four UNSAT and four SAT results with zero unresolved or skipped
obligations.

With `CVC5` unset, the published core decision test passed all 49 vectors,
including the matching A1 locked and A3 unlocked rebuild cases. The
compiler's sampled witness test
`locks_protections_and_limits_lower_only_where_applicable` also passed. It
exercises matching and nonmatching assets using a separate lock fixture.
The symbolic check covers both above-ceiling candidates in its fixed
fixture. The sampled tests exercise selector behavior across additional
concrete requests and policy inputs.

```sh
unset CVC5
cargo test --locked --no-default-features --test conformance published_core_decisions
cargo test --locked --no-default-features --test signatures locks_protections_and_limits_lower_only_where_applicable
```
