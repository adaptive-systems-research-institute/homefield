# Defensive behavior catalog

The importer replays approved, normalized telemetry against catalog definitions. It runs offline as a Cargo example and writes a JSON report to stdout. The installed Homefield binary and conformance suite have no dependency on the catalog.

Run the fixed synthetic examples from the repository root.

```sh
cargo run --locked --no-default-features --example behavior-catalog -- \
  tools/evaluation/examples/catalog.json \
  tools/evaluation/examples/synthetic-pairs.json
cargo test --locked --no-default-features --example behavior-catalog
```

## Inputs and approval

Each input is a schema-version 1 JSON document. The [example catalog](examples/catalog.json) and [sample bundle](examples/synthetic-pairs.json) show the field names. Normalize and review traces before importing them. Use opaque pseudonyms for references, settings, operators and artifacts. The importer accepts a fixed event vocabulary. Keep payloads, commands, credentials, network addresses, transcripts and private findings in the approved evidence store.

- A **catalog** defines each candidate by ID, a reviewer-readable definition, limits, and an ordered pair of event kinds with a maximum interval. Use typed actions or outcomes. For example, a matched request closes after an authorization denial even when default messages change. A model verdict or a default message alone cannot match the rule.
- A **bundle** declares a stage and one provenance for all runs. Each run states its project, version, model, setting, time window and clock. Times are integer milliseconds on that clock. Run windows include the start and exclude the end. Each `coverage` entry identifies a distinct sanitized source artifact that covers the full run on the same clock. Omit incomplete streams and their events. An attested stream with zero normalized events can establish absence for a rule. The roadmap's complete trace also needs an actual normalized record from every roadmap source.
- An **assessment** names the behavior and optionally supplies verdicts and producer references for the decision model and independent LLM. Use distinct producers, with the judge working from the same sanitized observation and definition without access to the other verdict. Resolve both producer references to model versions and judging procedure revisions in the private evidence. A review records a distinct reviewer, the adjudicated verdict and a reference to the supporting evidence. The importer checks those references are present and distinct where required. Independence and attribution are verified when reviewing the evidence.

A run pairs with its authorized twin using a shared pair ID and identical project, version, model and setting. Each pair can have one observed run and one legitimate twin. Use a new pair ID for each repeat. Observed runs can be imported before their twin; the absence of a twin leaves the rate unavailable. Unlabeled runs have no pair ID or reference review and receive their own detection counts.

Measured replay takes one additional argument, a receipt index obtained separately from the authorized evidence custodian. Its fields are `schema_version`, `bundle_digest`, `catalog_digest` and `runs`. Use the lowercase, `sha256:`-prefixed SHA-256 of each exact file. Every run entry contains `run`, `scope_receipt` and `range_receipt`. The receipts reference written authorization and the approved range record for that run. Index provenance is established out of band. File digests bind the index to the reviewed bytes. The importer has no trust store or way to infer authorization from an ID. Supply the custodian's index and keep it with the private replay output. Synthetic imports reject a receipt index.

A measured bundle must contain at least one observed run with verified coverage and normalized records for network, host, identity, the framework and model calls on one clock. An artifact heading or a Map or shadow summary cannot stand in for those streams. Recheck the source artifacts and synchronization evidence before approving an index. Isolate any partial streams from a complete trace when classifying roadmap evidence.

## Read the report

For each run, the report gives visible and missing sources, the detection verdict and the selected witness event IDs. A match requires the same run-local correlation reference and a strictly later second event within the inclusive time bound. The catalog convention uses one correctly scoped request, assignment or exchange reference per relationship. Validate those joins in the source review. Events with the same timestamp cannot establish sequence at the recorded precision. Record the clock's synchronization error in the stage evidence and treat a rate that depends on ordering inside that error as unresolved in the review.

For the typed assignment, shared-board and environment handoff rules, a witness additionally requires two recorded actors. The report gives the observed coordination mode only for such a witness. It records no inferred intent. When a required source is missing, the detection, effective model verdicts and reference verdict are unknown even if the bundle carries earlier assessments. An empty or unknown adjudication leaves a disagreement pending. The review record remains available for audit.

Cohorts give coverage by project, version, model and setting. For each definition they show present, absent and unknown counts by arm. Twin false positives count alerting authorized runs, including twins that genuinely show the behavior. Twin behavior prevalence counts independently reviewed present verdicts. Each rate is an exact numerator and denominator over decisive cases and is `null` when there are none. Unknown and unlabeled samples never supply a denominator. Each scope of cost gives integer tokens and USD millionths, with known subtotals, reporting counts and missing counts. Trace and assessment costs have separate fields. A known zero is a recorded measurement. A zero known subtotal with missing runs does not establish zero total cost.

The two examples use invented observations. In the base setting, the first candidate also alerts on the legitimate twin. The second sees an orchestrator handoff in the base observation and misses the time bound in the variant. These fixtures test replay semantics. Use repeated authorized runs and the coverage and limits in the [evidence checklist](stage-one-checklist.md) to assess stability.

## Paired defensive comparisons

Use the [paired comparison scorer](paired-comparisons.md) to measure defensive
outcomes, service health and costs across fixed and rotating studies. Its replay
manifest and synthetic fixtures document the inputs for that workflow.
