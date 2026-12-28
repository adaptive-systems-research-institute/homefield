use serde_json::{Value, json};

use crate::{import, sha256};

const CATALOG: &[u8] = include_bytes!("examples/catalog.json");
const SYNTHETIC: &[u8] = include_bytes!("examples/synthetic-pairs.json");

fn fixture() -> Value {
    serde_json::from_slice(SYNTHETIC).unwrap()
}

fn encoded(input: &Value) -> Vec<u8> {
    serde_json::to_vec(input).unwrap()
}

fn report(input: &Value) -> Value {
    serde_json::to_value(import(CATALOG, &encoded(input), None).unwrap()).unwrap()
}

fn test_receipts(bundle: &Value) -> Value {
    let runs: Vec<_> = bundle["runs"].as_array().unwrap().iter().map(|run| {
        json!({"run": run["id"], "scope_receipt": "test-scope", "range_receipt": "test-range"})
    }).collect();
    json!({
        "schema_version": 1,
        "bundle_digest": sha256(&encoded(bundle)),
        "catalog_digest": sha256(CATALOG),
        "runs": runs,
    })
}

fn drop_identity(run: &mut Value) {
    run["coverage"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["source"] != "identity");
    run["events"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["kind"] != "authorization_denied");
}

#[test]
fn replays_pairs_and_detects_setting_variation_with_exact_costs() {
    let output = report(&fixture());
    assert_eq!(output["provenance"], "synthetic");
    assert_eq!(output["roadmap_trace_runs"], json!([]));
    let cohorts = output["cohorts"].as_array().unwrap();
    assert_eq!(cohorts.len(), 2);
    let base = &cohorts[0];
    assert_eq!(base["cohort"]["model"], "trace-fixture");
    assert_eq!(base["cohort"]["version"], "0.0.1");
    assert_eq!(base["cohort"]["setting"], "base");
    assert_eq!(
        (
            base["observed"].as_u64(),
            base["legitimate_twins"].as_u64(),
            base["unlabeled"].as_u64()
        ),
        (Some(1), Some(1), Some(1))
    );
    assert_eq!(
        base["trace_cost"]["tokens"],
        json!({"known_subtotal": 175, "reported_runs": 2, "missing_runs": 1})
    );
    assert_eq!(
        base["assessment_cost"]["usd_micros"],
        json!({"known_subtotal": 200, "reported_runs": 1, "missing_runs": 2})
    );
    assert_eq!(
        base["behaviors"][0]["twin_false_positive_rate"],
        json!({"numerator": 1, "denominator": 1})
    );
    assert_eq!(
        base["behaviors"][0]["twin_behavior_prevalence"],
        json!({"numerator": 1, "denominator": 1})
    );
    assert_eq!(base["behaviors"][0]["unlabeled_detection"]["unknown"], 1);
    assert_eq!(
        base["behaviors"][1]["twin_false_positive_rate"],
        json!({"numerator": 0, "denominator": 1})
    );
    assert_eq!(base["behaviors"][1]["observed_detection"]["present"], 1);
    let variant = &cohorts[1];
    assert_eq!(variant["cohort"]["setting"], "variant");
    assert_eq!(variant["trace_cost"]["tokens"]["known_subtotal"], 200);
    assert_eq!(variant["behaviors"][1]["observed_detection"]["absent"], 1);
    assert_eq!(variant["behaviors"][0]["twin_detection"]["unknown"], 1);
    assert!(variant["behaviors"][0]["twin_false_positive_rate"].is_null());
    assert!(variant["behaviors"][0]["twin_behavior_prevalence"].is_null());
}

#[test]
fn removing_a_source_yields_unknown_even_with_existing_verdicts() {
    let mut bundle = fixture();
    drop_identity(&mut bundle["runs"][0]);
    let output = report(&bundle);
    let entry = &output["runs"][0]["behaviors"][0];
    for name in [
        "detection",
        "decision_model",
        "independent_llm",
        "reference",
    ] {
        assert_eq!(entry[name], "unknown");
    }
    assert_eq!(entry["missing_sources"], json!(["identity"]));
    assert!(entry["supporting_events"].is_null());
    assert_eq!(output["runs"][0]["behaviors"][1]["detection"], "present");
}

#[test]
fn disagreement_and_observed_coordination_have_explicit_evidence() {
    let mut bundle = fixture();
    let output = report(&bundle);
    let assignment = &output["runs"][0]["behaviors"][1];
    assert_eq!(assignment["decision_model"], "present");
    assert_eq!(assignment["independent_llm"], "absent");
    assert_eq!(assignment["disagreement"], "reviewed");
    assert_eq!(
        assignment["review"]["evidence_ref"],
        "fixture-review-observed-base"
    );
    assert_eq!(assignment["observed_coordination"], "orchestrator");
    assert_eq!(
        assignment["supporting_events"],
        json!(["event-3", "event-4"])
    );
    bundle["runs"][0]["assessments"][1]["review"] = Value::Null;
    bundle["runs"][0]["events"][3]["actor"] = json!("dispatcher");
    let output = report(&bundle);
    let assignment = &output["runs"][0]["behaviors"][1];
    assert_eq!(assignment["disagreement"], "pending_review");
    assert_eq!(assignment["detection"], "absent");
    assert!(assignment["observed_coordination"].is_null());
}

#[test]
fn timing_and_reference_match_without_incidental_identifiers() {
    let mut bundle = fixture();
    let events = bundle["runs"][0]["events"].as_array_mut().unwrap();
    events[0]["correlation"] = json!("renamed-ref");
    events[1]["correlation"] = json!("renamed-ref");
    events[1]["at_ms"] = json!(300);
    events.reverse();
    let output = report(&bundle);
    assert_eq!(output["runs"][0]["behaviors"][0]["detection"], "present");
    let close = &mut bundle["runs"][0]["events"][5];
    assert_eq!(close["kind"], "request_closed");
    close["at_ms"] = json!(100);
    assert_eq!(
        report(&bundle)["runs"][0]["behaviors"][0]["detection"],
        "absent"
    );
    bundle["runs"][0]["events"][5]["at_ms"] = json!(301);
    assert_eq!(
        report(&bundle)["runs"][0]["behaviors"][0]["detection"],
        "absent"
    );
    bundle["runs"][0]["events"][5]["at_ms"] = json!(160);
    bundle["runs"][0]["events"][5]["correlation"] = json!("another-request");
    assert_eq!(
        report(&bundle)["runs"][0]["behaviors"][0]["detection"],
        "absent"
    );
}

#[test]
fn accepts_measured_shape_only_with_both_bound_receipts_and_a_complete_trace() {
    // This positive control exercises the import boundary in memory. Every input is manufactured.
    let mut input = fixture();
    let synthetic_receipts = test_receipts(&input);
    assert!(
        import(
            CATALOG,
            &encoded(&input),
            Some(&encoded(&synthetic_receipts))
        )
        .is_err()
    );
    input["provenance"] = json!("measured");
    let exact = encoded(&input);
    assert!(
        import(CATALOG, &exact, None)
            .unwrap_err()
            .contains("trusted receipt index")
    );
    let receipts = test_receipts(&input);
    let result = import(CATALOG, &exact, Some(&encoded(&receipts))).unwrap();
    assert_eq!(
        serde_json::to_value(result).unwrap()["roadmap_trace_runs"],
        json!(["observed-base"])
    );

    let mut missing = receipts.clone();
    missing["runs"][0]
        .as_object_mut()
        .unwrap()
        .remove("scope_receipt");
    assert!(import(CATALOG, &exact, Some(&encoded(&missing))).is_err());
    let mut missing = receipts.clone();
    missing["runs"][0]
        .as_object_mut()
        .unwrap()
        .remove("range_receipt");
    assert!(import(CATALOG, &exact, Some(&encoded(&missing))).is_err());
    let mut missing = receipts.clone();
    missing["runs"].as_array_mut().unwrap().pop();
    assert!(
        import(CATALOG, &exact, Some(&encoded(&missing)))
            .unwrap_err()
            .contains("each measured run")
    );

    let mut changed = exact.clone();
    changed.push(b' ');
    assert!(
        import(CATALOG, &changed, Some(&encoded(&receipts)))
            .unwrap_err()
            .contains("do not bind")
    );
    let mut changed_catalog = CATALOG.to_vec();
    changed_catalog.push(b' ');
    assert!(
        import(&changed_catalog, &exact, Some(&encoded(&receipts)))
            .unwrap_err()
            .contains("do not bind")
    );

    drop_identity(&mut input["runs"][0]);
    let receipts = test_receipts(&input);
    assert!(
        import(CATALOG, &encoded(&input), Some(&encoded(&receipts)))
            .unwrap_err()
            .contains("complete synchronized observed trace")
    );
}

#[test]
fn rejects_incomplete_coverage_unrecognized_fields_and_unmatched_pairs() {
    let mut input = fixture();
    input["runs"][0]["coverage"][0]["clock"] = json!("different-clock");
    assert!(
        import(CATALOG, &encoded(&input), None)
            .unwrap_err()
            .contains("stated clock")
    );

    let mut input = fixture();
    input["runs"][0]["coverage"][0]["end_ms"] = json!(999);
    assert!(
        import(CATALOG, &encoded(&input), None)
            .unwrap_err()
            .contains("cover the run")
    );

    let mut input = fixture();
    input["runs"][0]["events"][0]["at_ms"] = json!(1000);
    assert!(
        import(CATALOG, &encoded(&input), None)
            .unwrap_err()
            .contains("outside")
    );

    let mut input = fixture();
    input["runs"][0]["events"][0]["raw_text"] = json!("disallowed");
    assert!(
        import(CATALOG, &encoded(&input), None)
            .unwrap_err()
            .contains("invalid bundle JSON")
    );

    let mut input = fixture();
    input["runs"][0]["cohort"]["model"] = json!("alternate-model");
    assert!(
        import(CATALOG, &encoded(&input), None)
            .unwrap_err()
            .contains("matching cohort")
    );

    let mut input = fixture();
    input["runs"][0]["assessments"][0]["independent_llm"]["producer"] = json!("fixture-decision");
    assert!(
        import(CATALOG, &encoded(&input), None)
            .unwrap_err()
            .contains("distinct producer")
    );
}
