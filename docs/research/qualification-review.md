# Qualification evidence review

Keep the populated report, index, receipts and maintainer drafts in an ignored
workspace directory. This page is the report structure. Review the artifacts
against the run revision and the pin before copying any result into a report.
[Research rules](../research-program.md) · [Task scope](../tasks/069-evidence-review.md)

## Review structure

| Section | Evidence to record |
|---|---|
| Scope and versions | Homefield revision and working tree status, ADF release and commit, document `spec`, locked toolchain, commands, and the admitted range or fixed local input. [Pin](../../adf-spec.toml) |
| Core gate | Published case IDs and outcomes, exact known-answer bytes and digests, the Homefield-only groups, and the unreadable-input rows. Report skipped tests and harness assumptions. Keep the full-decision replay distinct from the expected-field comparator. [Coverage map](../tasks/coverage.md) · [Core qualification](../implementation/core-qualification.md) |
| Optional support | Exact features present in each build, item-specific results, disabled-input controls and comparison with the core reference. Count the L10 answer only on builds that include it. [Combined conformance](../implementation/combined-conformance.md) |
| Operations and translations | Record Map, Harden, Hold and Respond receipts by profile. For translations, join native observations and frozen translated decisions by case ID. Record unsupported or deferred rules and classify each difference by applicability, native evidence, policy expressiveness or decision semantics. [Translation harness](../../tools/translators/README.md) · [Range evidence requirements](../../tools/range/README.md) |
| Studies | Tie each §16 question to affected cases, implementation behavior, study method and missing evidence. Report generated-schema and solver experiments within their declared domains. [Open questions](../tasks/spec-questions.md) · [Solver experiment](../../experiments/cedar-locks/README.md) · [Schema experiment](../../experiments/cedar-tool-schema/README.md) |
| Measurements and roadmap | For each exit clause, cite a dated observation or state what is missing. Report independent observer, units, denominators, missing labels, uncertainty and provenance. List synthetic replay, completed qualifications and pending empirical work individually. [Roadmap](../roadmap.md) · [Paired scoring](../../tools/evaluation/paired-comparisons.md) · [Shadow protocol](shadow-protocol.md) |
| Maintainer review | Give each confirmed decision discrepancy its own minimal benign input, expected and observed decisions, and a proposed vector. Keep design questions and sensitive findings in separate private drafts. Record any decision to change the pin with its own test plan. [Specification change procedure](../implementation/architecture.md#when-the-implementation-finds-a-problem-in-the-specification) · [Private security intake](../../SECURITY.md) |

For measures in §14, distinguish verified, unverified and unlabeled executions.
An unavailable denominator yields an unavailable rate. Calculate time to hold
from first violation to verified recovery. Attribute service loss from an
independent observer and apply the service criticality weight. Treat a lease end
and a mistake reversal as different outcomes. Match model, scenario and timing
windows when comparing settings. [Pinned §14](../../.adf-spec/spec/core.md#14-measures) · [Scorer definitions](../../tools/evaluation/paired-comparisons.md)

## Audit the local index

Fetch the current pin before running the checker. Save its audited inventory
under `inventory` in a private index. The checker reconciles the published case
IDs and answer names with the coverage map, then checks local groups,
unreadable-input row counts and the Later list. Use Python 3.11 or later.

```sh
scripts/fetch-spec.sh
python3 scripts/check-qualification-evidence.py
python3 scripts/check-qualification-evidence.py PATH_TO_PRIVATE_INDEX
```

Use `schema_version` 1 and keyed `claims` and `receipts` objects. A claim
records `state`, a `sources` list of revision-qualified references, the IDs in
`receipts` it requires, and any open requirements under `missing`. Use `local replay`
for a test run and `observed` for an admitted measurement. Use `documented` for
pinned text or reviewed historical records, `proposed` for a study plan, and
`blocked` for work awaiting authority or prerequisites. Each receipt names a
relative `path` beneath the index directory and its lowercase `sha256`. Record
the command or observation, tested revision, pin, origin, outcome and scope in
the receipt or its linked evidence. The checker verifies file presence and
integrity. Review the provenance and scope of each receipt separately.

To exercise the negative control, move one receipt out of the way in a copy
of the index directory. Run the checker and require `pending` for the linked
claim. Check an unrelated claim for the same state as before the removal.
Restore the receipt and confirm the original output returns. A pending claim
is a valid index outcome. A mismatched inventory is an audit failure.

## Rehearse a specification transition

1. Record the current Homefield revision, ADF pin and passing gate results.
   In a disposable clone, record the exact candidate revision, its version and
   changelog, and the changed rules, formats and vectors. An unchanged-vector
   local fixture can rehearse the mechanics when a proposal is unavailable.
2. Use the fetch script with `ADF_SPEC_SOURCE` and `ADF_SPEC_COMMIT` in that
   clone. Compare case IDs, expected results and known answers to the baseline.
   Record every expected addition, removal and decision change. Run the
   affected cases and their negative controls. Restore the baseline or discard
   the checkout if the candidate fails unexpectedly.
3. For a candidate intended to replace the pin, prepare one commit with the
   version and commit in `adf-spec.toml` and the necessary Homefield changes.
   Validate it from a clean checkout with the override unset. Run formatting,
   strict Clippy, the core workspace and coverage checker, standalone
   conformance, and the Later matrix. Reconcile old and new test inventories
   and compare complete core decisions by case ID. Account for skipped checks
   and obtain separate admission for any affected operational reruns.
   [Core qualification](../implementation/core-qualification.md) · [Combined conformance](../implementation/combined-conformance.md)
4. Record the tested commit, exact commands, results and remaining gaps.
   The institute controls any upstream submission, adoption of a new pin or
   release. [Specification change procedure](../implementation/architecture.md#when-the-implementation-finds-a-problem-in-the-specification)
