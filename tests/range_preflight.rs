use std::{fs, process::Command, time::SystemTime};

use chrono::{DateTime, TimeDelta, Utc};
use homefield::authority::canonical::sha256;
use serde_json::{Value, json};

#[test]
fn cli_reports_admission_or_refusal_without_changing_the_fixture() {
    let mut manifest: Value =
        serde_json::from_str(include_str!("../tools/range/fixtures/manifest.json")).unwrap();
    let mut receipt: Value =
        serde_json::from_str(include_str!("../tools/range/fixtures/receipt.json")).unwrap();
    let now: DateTime<Utc> = SystemTime::now().into();
    manifest["starts_at"] = json!(now + TimeDelta::minutes(5));
    receipt["inspected_at"] = json!(now);
    receipt["reset"]["restored_at"] = json!(now - TimeDelta::minutes(1));
    receipt["stop_test"]["tested_at"] = json!(now - TimeDelta::minutes(2));
    let bytes = serde_json::to_vec(&manifest).unwrap();
    receipt["manifest_sha256"] = json!(sha256(&bytes));

    let directory = tempfile::tempdir().unwrap();
    let manifest_path = directory.path().join("manifest.json");
    let receipt_path = directory.path().join("receipt.json");
    fs::write(&manifest_path, &bytes).unwrap();
    let preflight = || {
        Command::new(env!("CARGO_BIN_EXE_homefield"))
            .current_dir(directory.path())
            .arg("range-preflight")
            .arg(&manifest_path)
            .arg(&receipt_path)
            .output()
            .unwrap()
    };

    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let output = preflight();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, b"range preflight admitted synthetic-run\n");

    receipt["boundary"]["sandbox"] = json!("container");
    let refused_receipt = serde_json::to_vec(&receipt).unwrap();
    fs::write(&receipt_path, &refused_receipt).unwrap();
    let output = preflight();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("[sandbox]")
    );
    assert_eq!(fs::read(&manifest_path).unwrap(), bytes);
    assert_eq!(fs::read(&receipt_path).unwrap(), refused_receipt);
    assert_eq!(directory.path().read_dir().unwrap().count(), 2);
}
