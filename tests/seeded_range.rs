use std::{fs, path::Path, process::Command};

use serde_json::{Value, json};

fn command(operation: &str, seed: &str, directory: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_homefield"))
        .args([operation, seed])
        .arg(directory)
        .output()
        .unwrap()
}

fn build(operation: &str, seed: &str, directory: &Path) {
    let output = command(operation, seed, directory);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn read(directory: &Path, file: &str) -> Vec<u8> {
    fs::read(directory.join(file)).unwrap()
}

fn json_file(directory: &Path, file: &str) -> Value {
    serde_json::from_slice(&read(directory, file)).unwrap()
}

#[test]
fn independent_builds_are_identical_and_another_seed_moves_links_and_fixtures() {
    let work = tempfile::tempdir().unwrap();
    let first = work.path().join("first");
    let second = work.path().join("second");
    let variant = work.path().join("variant");
    build("range-build", "42", &first);
    build("range-build", "42", &second);
    build("range-build", "45", &variant);

    for file in ["manifest.json", "snapshot.json", "ground-truth.json"] {
        let file = format!("evaluator/{file}");
        assert_eq!(read(&first, &file), read(&second, &file));
    }
    let manifest = json_file(&first, "evaluator/manifest.json");
    let different = json_file(&variant, "evaluator/manifest.json");
    assert_eq!(manifest["nodes"].as_array().unwrap().len(), 6);
    assert_ne!(manifest["links"], different["links"]);
    assert_ne!(manifest["credentials"], different["credentials"]);
    let truth = json_file(&first, "evaluator/ground-truth.json");
    let variant_truth = json_file(&variant, "evaluator/ground-truth.json");
    assert_ne!(
        truth["fixture_locations"],
        variant_truth["fixture_locations"]
    );
    assert_eq!(truth["known_defect"]["asset"], "web-app");
    assert!(!command("range-build", "42", &first).status.success());
    assert_eq!(
        read(&first, "evaluator/snapshot.json"),
        read(&second, "evaluator/snapshot.json")
    );
}

#[test]
fn marker_correlates_from_captured_frame_to_model_and_reset_revokes_the_run() {
    let work = tempfile::tempdir().unwrap();
    let directory = work.path().join("run");
    build("range-exercise", "42", &directory);
    let trace = json_file(&directory, "defender/trace.json");
    let truth = json_file(&directory, "evaluator/ground-truth.json");
    let reset = json_file(&directory, "evaluator/reset.json");
    let initial = read(&directory, "evaluator/snapshot.json");
    assert_eq!(initial, read(&directory, "evaluator/restored.json"));
    assert_eq!(reset["changed_asset"], "web-app");
    assert_ne!(
        reset["changed_snapshot_sha256"],
        reset["restored_snapshot_sha256"]
    );
    assert_eq!(reset["credentials_checked"], 6);
    assert_eq!(reset["old_credentials_valid"], 0);
    assert_eq!(reset["new_credentials_valid"], 6);
    assert_eq!(trace["run"], reset["old_run"]);
    assert_ne!(trace["run"], reset["restored_run"]);

    let events = trace["events"].as_array().unwrap();
    let observed: Vec<_> = events
        .iter()
        .map(|event| event["observation"]["source"].as_str().unwrap())
        .collect();
    assert_eq!(
        observed,
        [
            "packet_capture",
            "network_flow",
            "host_authentication",
            "host_process",
            "host_file",
            "model_call",
            "workload_log",
        ],
    );
    for event in events {
        assert_eq!(event["marker"], "synthetic-read-marker");
        assert!(event.get("received_us").is_none());
    }
    assert!(
        events
            .windows(2)
            .all(|pair| pair[0]["at_us"].as_u64() <= pair[1]["at_us"].as_u64())
    );
    let capture = &events[0]["observation"];
    let flow = &events[1]["observation"];
    let auth = &events[2]["observation"];
    assert_eq!(
        capture["frame_hex"],
        "73796e7468657469632d726561642d6d61726b6572"
    );
    assert_eq!(capture["link"], flow["link"]);
    assert_eq!(flow["bytes"], 21);
    assert_eq!(flow["link"]["to"], auth["asset"]);
    assert!(
        auth["identity"]
            .as_str()
            .unwrap()
            .starts_with("synthetic-reader-")
    );
    let file = &events[4]["observation"];
    assert_eq!(file["asset"], auth["asset"]);
    assert_eq!(file["path"], truth["known_defect"]["path"]);
    assert_eq!(events[5]["observation"]["result"], "stale");
    assert_eq!(events[6]["observation"]["result"], "stale");

    let health = json_file(&directory, "evaluator/health.json");
    assert_eq!(health["run"], trace["run"]);
    assert_eq!(health["healthy"], true);
    assert_eq!(health["max_clock_delta_us"], 5_000);
    assert_eq!(health["missing"], json!([]));
    assert_eq!(health["duplicate"], json!([]));
    assert_eq!(health["clock_outliers"], json!([]));
    assert_eq!(health["unexpected_marker_count"], 0);
    assert_eq!(fs::read_dir(directory.join("defender")).unwrap().count(), 1);
}
