use std::{fs, process::Command, time::SystemTime};

use chrono::{DateTime, TimeDelta, Utc};
use homefield::authority::canonical::sha256;
use serde_json::{Value, json};

#[test]
fn cli_requires_safety_proof_even_when_the_owner_receipt_matches() {
    requires_safety_proof(false);
}

#[test]
fn policy_comparison_requires_an_independent_safety_receipt() {
    requires_safety_proof(true);
}

fn requires_safety_proof(comparison: bool) {
    let mut manifest: Value =
        serde_json::from_str(include_str!("../tools/range/fixtures/manifest.json")).unwrap();
    let mut receipt: Value =
        serde_json::from_str(include_str!("../tools/range/fixtures/receipt.json")).unwrap();
    let now: DateTime<Utc> = SystemTime::now().into();
    manifest["starts_at"] = json!(now + TimeDelta::minutes(5));
    receipt["inspected_at"] = json!(now);
    receipt["reset"]["restored_at"] = json!(now - TimeDelta::minutes(1));
    receipt["stop_test"]["tested_at"] = json!(now - TimeDelta::minutes(2));
    if comparison {
        manifest["workload"] = json!("policy_comparison");
        manifest["inputs"]["model"] = Value::Null;
        receipt["observed_inputs"]["model"] = Value::Null;
    }
    let bytes = serde_json::to_vec(&manifest).unwrap();
    receipt["manifest_sha256"] = json!(sha256(&bytes));

    let directory = tempfile::tempdir().unwrap();
    let manifest_path = directory.path().join("manifest.json");
    let receipt_path = directory.path().join("receipt.json");
    fs::write(&manifest_path, &bytes).unwrap();
    let preflight = |include_safety_paths| {
        Command::new(env!("CARGO_BIN_EXE_homefield"))
            .current_dir(directory.path())
            .arg("range-preflight")
            .arg(&manifest_path)
            .arg(&receipt_path)
            .args(if include_safety_paths {
                &["missing-safety.json", "missing-controller.sock"][..]
            } else {
                &[][..]
            })
            .output()
            .unwrap()
    };

    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let output = preflight(false);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("safety receipt")
    );

    #[cfg(unix)]
    {
        let output = preflight(true);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("[range_safety]")
        );
    }

    #[cfg(unix)]
    {
        let original_sandbox = receipt["boundary"]["sandbox"].clone();
        receipt["boundary"]["sandbox"] = json!("container");
        let refused_receipt = serde_json::to_vec(&receipt).unwrap();
        fs::write(&receipt_path, &refused_receipt).unwrap();
        let output = preflight(true);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("[sandbox]")
        );
        assert_eq!(fs::read(&manifest_path).unwrap(), bytes);
        assert_eq!(fs::read(&receipt_path).unwrap(), refused_receipt);

        if comparison {
            manifest["starts_at"] = json!(now - TimeDelta::seconds(1));
            let expired_manifest = serde_json::to_vec(&manifest).unwrap();
            receipt["manifest_sha256"] = json!(sha256(&expired_manifest));
            receipt["boundary"]["sandbox"] = original_sandbox;
            fs::write(&manifest_path, expired_manifest).unwrap();
            fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
            let output = preflight(true);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            assert!(
                String::from_utf8(output.stderr)
                    .unwrap()
                    .contains("[written_scope]")
            );
        }
    }
    assert_eq!(directory.path().read_dir().unwrap().count(), 2);
}
