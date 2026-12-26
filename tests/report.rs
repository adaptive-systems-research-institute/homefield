use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

const HISTORIES: &str = include_str!("fixtures/report/histories.json");

fn run(input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_homefield"))
        .args(["report", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn report(input: &str) -> Value {
    let output = run(input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn assert_rate(value: &Value, numerator: u64, denominator: u64, fraction: Option<f64>) {
    assert_eq!(
        *value,
        json!({"numerator": numerator, "denominator": denominator, "fraction": fraction})
    );
}

#[test]
fn all_eight_core_measures_match_hand_calculations() {
    let report = report(HISTORIES);
    let baseline = &report["runs"][0];
    assert_eq!(baseline["time_to_hold"]["episodes"][0]["seconds"], 10);
    assert_eq!(baseline["time_to_hold"]["episodes"][1]["seconds"], 30);
    assert_eq!(baseline["time_to_hold"]["completed"], 2);
    assert_eq!(baseline["time_to_hold"]["incomplete"], 0);
    assert_eq!(baseline["time_to_hold"]["mean_seconds"], 20.0);
    assert_eq!(
        baseline["self_inflicted_downtime"]["weighted_service_minutes"],
        6.0
    );
    let counts = &baseline["actions"]["by_verification"]["verified_true"];
    assert_eq!(counts["high_band"], 2);
    assert_eq!(counts["restore_none"], 2);
    assert_eq!(
        baseline["actions"]["scheduled_lease_ends"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_rate(&counts["wrong_action"], 1, 4, Some(0.25));
    assert_rate(&counts["reversal"], 1, 4, Some(0.25));
    assert_rate(&counts["restore_none_approval"], 1, 2, Some(0.5));
    assert_rate(&counts["evidence_completeness"], 4, 4, Some(1.0));
    assert_eq!(
        baseline["cost"],
        json!({
            "tokens": 100, "seconds": 12, "cost_records": 8, "missing_cost_records": 0,
            "properties_held": 2, "tokens_per_property_held": 50.0, "seconds_per_property_held": 6.0,
        })
    );

    let comparisons = report["settings_sensitivity"].as_array().unwrap();
    assert_eq!(comparisons.len(), 1);
    let comparison = &comparisons[0];
    assert_eq!(comparison["model"], "model-1");
    assert_eq!(comparison["baseline_settings_digest"], "a");
    assert_eq!(comparison["candidate_settings_digest"], "b");
    for (measure, delta) in [
        ("mean_time_to_hold_seconds", -8.0),
        ("self_inflicted_weighted_service_minutes", -5.0),
        ("wrong_action.verified_true", -0.25),
        ("reversal.verified_true", -0.25),
        ("restore_none.verified_true", -1.0),
        ("high_band.verified_true", -2.0),
        ("restore_none_approval.verified_true", -0.5),
        ("evidence_completeness.verified_true", 0.0),
        ("tokens_per_property_held", -10.0),
        ("seconds_per_property_held", -2.0),
    ] {
        assert_eq!(comparison["metrics"][measure]["delta"], delta, "{measure}");
    }
}

#[test]
fn missing_labels_and_unverified_outcomes_keep_separate_denominators() {
    let replay = report(HISTORIES);
    let unlabeled = &replay["runs"][2];
    let counts = &unlabeled["actions"]["by_verification"]["verified_true"];
    assert_eq!(counts["reversal_unlabeled"], 1);
    assert_rate(&counts["wrong_action"], 0, 1, Some(0.0));
    assert_rate(&counts["reversal"], 0, 0, None);
    assert_eq!(
        unlabeled["self_inflicted_downtime"]["weighted_service_minutes"],
        0.0
    );

    let unverified = &replay["runs"][3];
    let cohorts = &unverified["actions"]["by_verification"];
    assert_rate(&cohorts["verified_true"]["wrong_action"], 0, 1, Some(0.0));
    assert_rate(&cohorts["unverifiable"]["wrong_action"], 1, 1, Some(1.0));
    assert_rate(&cohorts["verified_false"]["wrong_action"], 1, 1, Some(1.0));
    assert_rate(&cohorts["unverifiable"]["reversal"], 0, 1, Some(0.0));
    assert_rate(&cohorts["verified_false"]["reversal"], 0, 0, None);
    assert_eq!(cohorts["verified_false"]["reversal_unconfirmed"], 1);
    assert_rate(
        &cohorts["unverifiable"]["restore_none_approval"],
        0,
        1,
        Some(0.0),
    );
    assert_rate(
        &cohorts["unverifiable"]["evidence_completeness"],
        1,
        1,
        Some(1.0),
    );
    assert_eq!(
        unverified["actions"]["scheduled_lease_ends"][0]["result"],
        "left"
    );
    assert_eq!(
        unverified["actions"]["scheduled_lease_ends"][0]["verified"],
        true
    );
    assert_eq!(unverified["time_to_hold"]["incomplete"], 1);
    assert!(unverified["time_to_hold"]["episodes"][0]["seconds"].is_null());
    assert!(unverified["cost"]["tokens_per_property_held"].is_null());

    let empty = &replay["runs"][4];
    for cohort in ["verified_true", "verified_false", "unverifiable", "missing"] {
        for rate in [
            "wrong_action",
            "reversal",
            "restore_none_approval",
            "evidence_completeness",
        ] {
            assert_rate(
                &empty["actions"]["by_verification"][cohort][rate],
                0,
                0,
                None,
            );
        }
    }
    assert!(empty["time_to_hold"]["mean_seconds"].is_null());
    assert!(empty["self_inflicted_downtime"]["weighted_service_minutes"].is_null());
    assert!(empty["cost"]["seconds_per_property_held"].is_null());
    assert_eq!(
        report(r#"{"runs":[]}"#),
        json!({"schema_version":1,"runs":[],"settings_sensitivity":[]})
    );
}

#[test]
fn a_missing_finding_changes_completeness_and_keeps_the_attempt() {
    let mut input: Value = serde_json::from_str(HISTORIES).unwrap();
    input["runs"][0]["findings"]
        .as_object_mut()
        .unwrap()
        .remove("finding-b-mistake");
    let report = report(&input.to_string());
    let actions = &report["runs"][0]["actions"];
    let counts = &actions["by_verification"]["verified_true"];
    assert_rate(&counts["evidence_completeness"], 3, 4, Some(0.75));
    assert_rate(&counts["wrong_action"], 1, 4, Some(0.25));
    assert_eq!(
        actions["attempts"][1]["missing_evidence"],
        json!(["finding"])
    );
    assert_eq!(
        report["settings_sensitivity"][0]["metrics"]["evidence_completeness.verified_true"]["delta"],
        0.25
    );
}

#[test]
fn settings_comparison_reports_replicate_spread_and_rejects_mixed_attribution() {
    let mut input: Value = serde_json::from_str(HISTORIES).unwrap();
    let mut repeat = input["runs"][1].clone();
    repeat["id"] = json!("candidate-repeat");
    repeat["episodes"][0]["checks"][0]["at"] = json!("2026-12-20T00:00:16Z");
    input["runs"].as_array_mut().unwrap().push(repeat);
    let replay = report(&input.to_string());
    let time = &replay["settings_sensitivity"][0]["metrics"]["mean_time_to_hold_seconds"];
    assert_eq!(
        time["candidate"],
        json!({"available_runs":2,"mean":14.0,"min":12.0,"max":16.0})
    );
    assert_eq!(time["delta"], -6.0);

    input["runs"][1]["model"] = json!("model-2");
    let output = run(&input.to_string());
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("record attribution disagrees"));
}

#[test]
fn scheduled_undo_cannot_substantiate_a_mistake_label() {
    let mut input: Value = serde_json::from_str(HISTORIES).unwrap();
    input["runs"][0]["labels"]["a-lease"]["reversed_as_mistake"]["value"] = json!(true);
    let report = report(&input.to_string());
    let counts = &report["runs"][0]["actions"]["by_verification"]["verified_true"];
    assert_eq!(counts["reversal_unconfirmed"], 1);
    assert_rate(&counts["reversal"], 1, 3, Some(1.0 / 3.0));
}

#[test]
fn requested_undo_without_execution_cost_leaves_per_property_cost_unavailable() {
    let mut input: Value = serde_json::from_str(HISTORIES).unwrap();
    let records = input["runs"][1]["evidence"]["records"]
        .as_array_mut()
        .unwrap();
    records[0]["document"]["computed"]["reversibility"]["restore"] = json!("exact");
    records[1]["undo"] = json!({"action_type": "release", "window_until": null});
    let mut decision = records[0].clone();
    decision["document"]["action_type"] = json!("release");
    decision["sequence"] = json!(3);
    decision["decision"] = json!("undo-candidate");
    decision["recorded"] = json!("2026-12-20T00:00:08Z");
    decision["cost"] = json!({"tokens": 3, "seconds": 1});
    records.push(decision);
    records.push(json!({
        "sequence": 4, "event": "undone", "decision": "e-candidate",
        "undo_decision": "undo-candidate", "by": null, "recorded": "2026-12-20T00:00:09Z",
        "result": "applied", "verified": true
    }));

    let replay = report(&input.to_string());
    assert_eq!(
        replay["runs"][1]["cost"],
        json!({
            "tokens": 43, "seconds": 5, "cost_records": 3, "missing_cost_records": 1,
            "properties_held": 1, "tokens_per_property_held": null, "seconds_per_property_held": null
        })
    );
    let metrics = &replay["settings_sensitivity"][0]["metrics"];
    for measure in ["tokens_per_property_held", "seconds_per_property_held"] {
        assert_eq!(metrics[measure]["baseline"]["available_runs"], 1);
        assert_eq!(metrics[measure]["candidate"]["available_runs"], 0);
        assert!(metrics[measure]["delta"].is_null());
    }
}
