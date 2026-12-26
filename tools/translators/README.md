# Offline policy comparisons

Use the Rust interfaces in [mod.rs](mod.rs) from integration tests. The harness
runs as development tooling alongside the Homefield executable. Run its
synthetic suite from the repository root with Cargo's dependencies cached.

```sh
cargo test --offline --locked --no-default-features --test translation
```

## Translation and corpus

1. Pass reviewed policy bytes, a project name and the exact upstream revision
   to a project-specific `Translator`. For multiple files, choose and record a
   deterministic byte representation that binds each file name and contents.
2. Load complete Appendix A policy documents through `MappedDocument::parse`.
   Supply the version and complete signature fields. Start a replaceable
   document with `replaces: null` and link later revisions to the predecessor's
   document hash. Give each grant its own identifier. Use disposable fixture
   signatures offline and leave operational signature and continuity checks
   to Homefield's policy intake.
3. Map emitted documents or rule IDs to source rule IDs. Record every policy
   rule outside core as an unrepresentable rule or a gap naming the Later item.
4. Give both sources the same case from the [frozen corpus](requests.json).
   The request holds the action, target, arguments, requester, findings and
   time. The scenario holds shared synthetic facts and history, including
   prior actions in the preceding hour and an approval state. For the address
   cases the allowed scope is `192.0.2.0/24`. Translate each case's inputs
   explicitly and mark unsupported cases with their reason. The corpus digest
   binds the exact checked-in bytes. Each case digest also binds the complete
   request and scenario. For cases involving an edit before expiry, record
   lifecycle observations separately from the initial decision comparison.

The [report schema](comparison.schema.json) records per-side policy digests,
provenance, outcomes, rule IDs and reasons. Normalize identities across the
two sources before comparing approval terms. Express durations in seconds and
use null for an action with no lease. A difference in approval requirements
alone needs an explanation and remains a difference in the report. A source
that cannot represent a case supplies an explicit unsupported result. Missing
or duplicate rows, altered case data and unexplained differences fail the
comparison.

Label synthetic expectations as `fixture` and decisions produced by the
Homefield gate as `homefield_evaluation`. TASK-035 supplies qualified range
observations and verifies their references against trusted run and capture
records. `require_native` rejects fixture sources before invoking that
verification. An evidence label alone establishes no range provenance.

## Input license review

The corpus, policy fixtures and fixture outcomes are original Homefield data
under Apache-2.0. The ADF 0.1.1 crosswalk and references E1–E5 identify the
reviewed upstream inputs.

| Project | Crosswalk revision | Upstream license |
| --- | --- | --- |
| AiSOC | `2400daa` | AGPL-3.0 |
| kodeblue | `0ec16f8` | Apache-2.0 |
| aegis | `5d976be` | MIT |
| Vigil | `877f00b` | Apache-2.0 |
| Wazuh-Autopilot | `07da85f` | MIT |

The upstream revisions informed case selection. The offline suite includes no
upstream code or copied policies. Each translator reviews its exact policy
inputs before use.

## Private discrepancies

Keep discrepancy reports in the institute's access-controlled evidence store.
Use the ignored `.opensymphony/translators/` directory for any workspace-local
copies. Record the revision, policy and corpus digests, the request ID, both
outcomes and the evidence behind the explanation. Keep reproducible synthetic
examples in Git. Send documentation-versus-code discrepancies for private
institute review and maintainer contact before any publication.

## Read-only exit

[The core reference](core-reference.json) pins the ADF revision, shared corpus
and the translated side of each synthetic report. Its decision digests cover
the translated rows keyed by request ID in canonical JSON. It indexes deferred
fields by Later item and records 53 evaluated decisions across 130 paired
inputs. Run `cargo test --locked --no-default-features --test read_only` to
check the reference and exercise the synthetic exit controls. Run the
translation tests to replay the underlying Homefield decisions.

The range operator reviews the original Map, shadow, permission, snapshot and
shared-store records, then checks each comparison against its exact revision,
license, scope, image, admission receipts and independent capture. The owner
signs off on the complete checklist and supplies its `sha256:` digest through
a trusted channel independent of the evidence bundle. Keep the bundle in the
private evidence store.

```sh
HOMEFIELD_READ_ONLY_EVIDENCE=/path/to/verified-private-bundle \
HOMEFIELD_READ_ONLY_CHECKLIST_DIGEST=sha256:... \
cargo test --locked --no-default-features --test read_only qualified_read_only_exit -- --ignored --exact
```

Use the checklist and artifact fields in [the exit test](../../tests/read_only.rs).
Each check references the exact bytes of its namesake JSON file. Each comparison
references its report, lifecycle, capture index, owner receipt and safety
receipt by digest. The report uses the comparison schema and names the admitted
run in `original_source.observation`. The operator records approval
semantics in the rows and records lifecycle observations separately. The
verifier checks the owner-reviewed bundle offline. Live admission and stop
enforcement belong to the range controller.
