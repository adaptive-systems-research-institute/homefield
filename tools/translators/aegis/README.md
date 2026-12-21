# aegis offline policy comparison

This development translator covers a fixed synthetic projection of the shipped
policies at [aegis 5d976be](https://github.com/onequbitaway/aegis/tree/5d976be5328e50fe6f5f38c6681b0f7f1f21fc30).
The input is [upstream.tsv](upstream.tsv), ordered by repository path, with
one Git blob ID and path per line. Its SHA-256 digest identifies the reviewed
input set in [report.json](report.json). The report's translated digest comes
from the live-mode core gate evaluating synthetic inputs. All policy documents
carry disposable fixture signatures. There is no aegis runtime, external
model, dispatcher, actuator or estate connector in the test.

## Rule coverage

Each Rego example replaces the default policy when selected. The corpus
comparison selects the timed containment example with the shipped approval
settings. The other examples inform the following mappings and limits.

| Source at the pinned revision | Core mapping or limit |
| --- | --- |
| `policies/default.rego` and the shared fallback branches | An absent catalog type refuses. The dry-run branch maps to the separate, non-mutating `preview_isolation` type. The gated branch maps to A1, with named human approvers in defaults. The empty `always_gated` and `always_auto` sets confer no authority. A native auto tier requires an explicit action profile and scope to translate. |
| `policies/examples/contain_first_with_timed_revert.rego` | `contain_first` maps the synthetic high-severity host case to `isolate_host_10m`. The urgent condition is supplied by a typed synthetic fact and is required by that action. `isolate_host_permanent` has no lease and an A1 lock. Only the reviewed 600-second case is projected from the source interval of 1–14,400 seconds. Other lengths and actions need distinct reviewed entries. |
| Same example, `timed_revert` | The decision authorizing a core lease also covers its expiry. `release_host` is the separately evaluated requested undo, with its own type and A1 lock. A request cannot claim scheduler privileges in core. |
| `policies/examples/auto_contain_service_principals.rego` | Critical incident, service-principal identity and the named containment kinds require verified input and connector-specific action profiles. Unattended service-principal changes are outside this mapping. |
| `policies/examples/maintenance_window.rego` | The interval includes its start and excludes its end. Core does not translate the request-time predicate. An explicit operator restriction is the core mechanism for a planned window. The corpus business-hours flag does not supply the example's maintenance interval. |
| `policies/examples/protected_entities.rego` and `protected_entities.yaml` | The absent-list deny, exact kind and ID matching, deny for ordinary requesters, and gated incident-commander exception require a reviewed entity binding. Core protection alone caps at A1. The requester-role exception is recorded with the L4 origin gap. |
| `examples/offline-demo/policies/approval-rehearsal.rego` | The rehearsed service-principal kind reaches approval even when dry-run is set. A core equivalent needs a specific non-mutating rehearsal type capped at A1. No such native request appears in the corpus. |
| `deploy/compose/aegis.toml#approval` and `examples/offline-demo/aegis.toml#approval` | `humans_only` maps to core approval by named people. The fixture requester is an agent distinct from the named person. General `four_eyes` for a human requester remains a gap because core permits human self-approval. The other reviewed deployment examples supply no explicit approval stanza. |

The fixture assigns the gated native tier to permanent isolation and requested
undo. The named approver, 30-minute approval deadline, 20-per-hour limit,
severity, supported duration, host profile and evidence are synthetic inputs.
The supported lease is a catalog value. The corpus's duration field selects a
type during projection and never reaches core as an argument. Core keeps its
own regret and reach checks. Unknown or unreadable dependencies and critical
targets require approval here. Arbitrary Rego, custom action semantics,
unresolved origin fields and connector identities carry no translated authority.

## Corpus and lifecycle

The 26 exact requests remain in [the shared corpus](../requests.json). Its
digest and each case digest are in the report for ADA-37. The Rust projection
adds a second synthetic finding to express the corpus's corroboration scenario,
and converts the isolation type and argument as described above. The report
contains 14 matches, four differences and eight unsupported rows. The latter
cover unmapped reads, address and mailbox actions, and unresolved agent/fleet
mode policies. Confidence and general business-hours metadata supply no native
predicate in the selected example.

[Candidate vectors](vectors.json) hold initial expectations and separate
lifecycle fixtures. The approval rows enter the initial timed branch with no
reliance on an approval. The supplemental permanent case replays an exact
request with matching approval evidence, then checks the results with a wrong
request hash, evidence removed, and a pause applied after the initial request.
The gate replay receives only approval evidence eligible for that pass. It
does not test durable consumption at a dispatcher.

The dispatch fixture starts with an initial timed allow. A tightened source
policy is expected to deny at dispatch. The core replay applies a synthetic
pause and advises. Neither has dispatch authority after the recheck. At expiry
in the human-edit fixture, the administrator's different value stands. The
expected core end is `left`, with `verified: true` and no undo. The lease
end itself is exercised by ADA-43. L4 owns trusted origin distinctions such as
model drafts versus operator playbooks.

Run from the repository root with cached Cargo dependencies.

```sh
cargo test --offline --locked --no-default-features --test translation
```

The suite validates each gate output as a core Decision, checks deterministic
documents and reports, and confirms the report is ineligible as native range
evidence. Set `HOMEFIELD_PRINT_AEGIS_REPORT=1` and use
`-- --nocapture` to print a regenerated report for review.
