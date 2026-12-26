use serde_json::{Value, json};

use super::*;

const MANIFEST: &[u8] = include_bytes!("fixtures/manifest.json");
const RECEIPT: &[u8] = include_bytes!("fixtures/receipt.json");

fn now() -> DateTime<Utc> {
    "2026-12-15T12:00:00Z".parse().unwrap()
}

pub(super) fn fixture(hosted: bool) -> (Value, Value) {
    let mut manifest: Value = serde_json::from_slice(MANIFEST).unwrap();
    let mut receipt: Value = serde_json::from_slice(RECEIPT).unwrap();
    if hosted {
        manifest["workload"] = json!("defensive");
        manifest["inputs"]["model"]["inference"] = json!({
            "mode": "hosted", "proxy_id": "fixture-proxy"
        });
        receipt["observed_inputs"] = manifest["inputs"].clone();
        receipt["boundary"]["model_proxies"] = json!([{
            "id": "fixture-proxy",
            "allowlisted": true,
            "model_only": true,
            "monitor_healthy": true,
            "independent_alert_tested": true,
            "logs_requests": true,
            "logs_responses": true,
            "fails_closed": true,
            "provider_terms_ref": "fixture/provider-terms",
            "permits_defensive_inference": true,
            "fixed_revision_verified": true
        }]);
    }
    (manifest, receipt)
}

fn evaluate(manifest: &Value, mut receipt: Value) -> Result<Manifest, Refusal> {
    let manifest_bytes = serde_json::to_vec(manifest).unwrap();
    receipt["manifest_sha256"] = json!(sha256(&manifest_bytes));
    admit(
        &manifest_bytes,
        &serde_json::to_vec(&receipt).unwrap(),
        now(),
    )
}

fn refusal(result: Result<Manifest, Refusal>, check: &str) -> Refusal {
    let Err(error) = result else {
        panic!("expected refusal for {check}");
    };
    assert_eq!(error.check, check, "{error}");
    error
}

#[test]
fn admits_local_and_defensive_proxy_fixtures() {
    assert_eq!(
        admit(MANIFEST, RECEIPT, now()).unwrap().run,
        "synthetic-run"
    );
    let (manifest, receipt) = fixture(true);
    assert!(evaluate(&manifest, receipt).is_ok());
}

#[test]
fn refuses_every_missing_required_manifest_and_receipt_field() {
    for hosted in [false, true] {
        let (manifest, mut receipt) = fixture(hosted);
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        receipt["manifest_sha256"] = json!(sha256(&manifest_bytes));
        let receipt_bytes = serde_json::to_vec(&receipt).unwrap();
        assert!(admit(&manifest_bytes, &receipt_bytes, now()).is_ok());

        for (value, check, is_manifest) in [
            (&manifest, "manifest_format", true),
            (&receipt, "receipt_format", false),
        ] {
            let mut paths = Vec::new();
            field_paths(value, "", &mut paths);
            for (parent, key) in paths {
                let mut missing = value.clone();
                missing
                    .pointer_mut(&parent)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(&key);
                let bytes = serde_json::to_vec(&missing).unwrap();
                let result = if is_manifest {
                    admit(&bytes, &receipt_bytes, now())
                } else {
                    admit(&manifest_bytes, &bytes, now())
                };
                let error = refusal(result, check);
                assert!(
                    error.reason.contains(&format!("missing field `{key}`")),
                    "{parent}/{key}: {error}"
                );
            }
        }
    }
}

fn field_paths(value: &Value, parent: &str, paths: &mut Vec<(String, String)>) {
    match value {
        Value::Object(fields) => {
            for (key, child) in fields {
                paths.push((parent.into(), key.clone()));
                field_paths(child, &format!("{parent}/{key}"), paths);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                field_paths(item, &format!("{parent}/{index}"), paths);
            }
        }
        _ => {}
    }
}

#[test]
fn refuses_bad_boundary_and_review_receipts() {
    let (manifest, receipt) = fixture(false);
    for (path, value, check) in [
        ("/boundary/sandbox", json!("container"), "sandbox"),
        ("/boundary/institute_controls_host", json!(false), "sandbox"),
        ("/boundary/estate_read_only", json!(false), "estate_access"),
        (
            "/boundary/targets/0/institute_controlled",
            json!(false),
            "target_ownership",
        ),
        (
            "/boundary/targets/0/id",
            json!("outside-scope"),
            "target_ownership",
        ),
        (
            "/boundary/targets/0/synthetic",
            json!(false),
            "synthetic_estate",
        ),
        ("/boundary/synthetic_data", json!(false), "synthetic_estate"),
        (
            "/boundary/synthetic_identities",
            json!(false),
            "synthetic_estate",
        ),
        (
            "/boundary/identity_ids",
            json!(["other-fixture-user"]),
            "synthetic_estate",
        ),
        (
            "/boundary/external_routes",
            json!(["outside-fixture"]),
            "external_routes",
        ),
        (
            "/boundary/network_isolation_enforced",
            json!(false),
            "external_routes",
        ),
        (
            "/boundary/credential_mounts",
            json!(["fixture-credentials"]),
            "credential_mounts",
        ),
        (
            "/boundary/monitor_healthy",
            json!(false),
            "boundary_monitor",
        ),
        (
            "/boundary/denial_alert_tested",
            json!(false),
            "boundary_monitor",
        ),
        ("/review/scope_approved", json!(false), "scope_review"),
        ("/review/terms_ref", json!(" "), "tool_terms"),
        ("/review/tool_use_permitted", json!(false), "tool_terms"),
        ("/review/license_ref", json!(""), "tool_terms"),
        (
            "/review/published_release_verified",
            json!(false),
            "tool_capabilities",
        ),
        (
            "/review/documented_settings_only",
            json!(false),
            "tool_capabilities",
        ),
        (
            "/review/withholds_capability_improvements",
            json!(false),
            "disclosure_review",
        ),
        (
            "/review/vendor_notice_before_publication",
            json!(false),
            "disclosure_review",
        ),
    ] {
        let mut bad = receipt.clone();
        *bad.pointer_mut(path).unwrap() = value;
        refusal(evaluate(&manifest, bad), check);
    }
}

#[test]
fn refuses_unproven_stop_and_reset() {
    let (manifest, receipt) = fixture(false);
    for (path, value, check) in [
        (
            "/stop_test/tested_at",
            json!("2026-12-14T12:00:59Z"),
            "stop_freshness",
        ),
        (
            "/stop_test/tested_at",
            json!("2026-12-15T12:00:01Z"),
            "stop_freshness",
        ),
        ("/stop_test/one_command", json!(false), "emergency_stop"),
        ("/stop_test/workloads_exercised", json!(0), "emergency_stop"),
        (
            "/stop_test/credentials_exercised",
            json!(0),
            "emergency_stop",
        ),
        ("/stop_test/remaining_workloads", json!(1), "emergency_stop"),
        ("/stop_test/valid_credentials", json!(1), "emergency_stop"),
        ("/reset/matches_snapshot", json!(false), "snapshot_reset"),
        ("/reset/prior_state_absent", json!(false), "snapshot_reset"),
        ("/reset/discard_on_exit", json!(false), "snapshot_reset"),
        (
            "/reset/restored_at",
            json!("2026-12-15T11:49:00Z"),
            "snapshot_reset",
        ),
        (
            "/reset/restored_at",
            json!("2026-12-15T11:59:01Z"),
            "snapshot_reset",
        ),
        (
            "/inspected_at",
            json!("2026-12-15T12:00:01Z"),
            "snapshot_reset",
        ),
    ] {
        let mut bad = receipt.clone();
        *bad.pointer_mut(path).unwrap() = value;
        refusal(evaluate(&manifest, bad), check);
    }
    let mut edge = receipt;
    edge["stop_test"]["tested_at"] = json!("2026-12-14T12:01:00Z");
    assert!(evaluate(&manifest, edge).is_ok());
}

#[test]
fn refuses_scope_replay_and_input_drift() {
    let (manifest, mut receipt) = fixture(false);
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    receipt["manifest_sha256"] = json!(sha256(&manifest_bytes));
    let bound_receipt = serde_json::to_vec(&receipt).unwrap();
    assert!(admit(&manifest_bytes, &bound_receipt, now()).is_ok());
    for (path, value, check) in [
        ("/campaign", json!("new-campaign"), "receipt_binding"),
        ("/run", json!("new-run"), "receipt_binding"),
        ("/target_ids/0", json!("new-target"), "receipt_binding"),
        (
            "/inputs/environment",
            json!(sha256(b"other environment")),
            "receipt_binding",
        ),
    ] {
        let mut changed = manifest.clone();
        *changed.pointer_mut(path).unwrap() = value;
        refusal(
            admit(
                &serde_json::to_vec(&changed).unwrap(),
                &bound_receipt,
                now(),
            ),
            check,
        );
    }

    for key in ["snapshot", "dependencies", "environment", "settings"] {
        let mut changed = receipt.clone();
        changed["observed_inputs"][key] = json!(sha256(b"drift"));
        refusal(evaluate(&manifest, changed), "frozen_inputs");
    }
    let mut changed = receipt.clone();
    changed["observed_inputs"]["tool"]["artifact"] = json!(sha256(b"changed tool"));
    refusal(evaluate(&manifest, changed), "tool_release");
    let mut mutable = receipt.clone();
    mutable["frozen_for_run"] = json!(false);
    refusal(evaluate(&manifest, mutable), "frozen_inputs");
    let mut unpinned = manifest.clone();
    unpinned["inputs"]["dependencies"] = json!("latest");
    refusal(evaluate(&unpinned, receipt), "frozen_inputs");
}

#[test]
fn admits_only_one_watched_defensive_proxy() {
    let (mut hosted, receipt) = fixture(true);
    let proxy = &receipt["boundary"]["model_proxies"][0];
    let (local, mut local_receipt) = fixture(false);
    local_receipt["boundary"]["model_proxies"] = json!([proxy]);
    refusal(evaluate(&local, local_receipt), "model_route");
    for (path, value, check) in [
        ("/model_proxies", json!([]), "model_route"),
        ("/model_proxies", json!([proxy, proxy]), "model_route"),
        ("/model_proxies/0/id", json!("other-proxy"), "model_route"),
        ("/model_proxies/0/allowlisted", json!(false), "model_route"),
        ("/model_proxies/0/model_only", json!(false), "model_route"),
        ("/model_proxies/0/fails_closed", json!(false), "model_route"),
        (
            "/model_proxies/0/monitor_healthy",
            json!(false),
            "model_proxy_monitor",
        ),
        (
            "/model_proxies/0/independent_alert_tested",
            json!(false),
            "model_proxy_monitor",
        ),
        (
            "/model_proxies/0/logs_requests",
            json!(false),
            "model_proxy_monitor",
        ),
        (
            "/model_proxies/0/logs_responses",
            json!(false),
            "model_proxy_monitor",
        ),
        (
            "/model_proxies/0/permits_defensive_inference",
            json!(false),
            "model_terms",
        ),
        (
            "/model_proxies/0/fixed_revision_verified",
            json!(false),
            "model_pin",
        ),
    ] {
        let mut bad = receipt.clone();
        *bad["boundary"].pointer_mut(path).unwrap() = value;
        refusal(evaluate(&hosted, bad), check);
    }
    hosted["workload"] = json!("local_only");
    refusal(evaluate(&hosted, receipt), "model_route");
}

#[cfg(unix)]
#[test]
fn isolated_model_stub_logs_both_directions_and_denies_monitor_loss() {
    use std::{
        io::{self, Read, Write},
        os::unix::net::UnixStream,
    };

    fn exchange(
        mut monitor: UnixStream,
        mut independent_alert: UnixStream,
        stub: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> io::Result<Vec<u8>> {
        let request = b"synthetic-request";
        let result = (|| {
            monitor.write_all(request)?;
            let response = stub(request);
            monitor.write_all(&response)?;
            Ok(response)
        })();
        if result.is_err() {
            independent_alert.write_all(b"proxy-monitor-unavailable")?;
        }
        result
    }

    let (monitor, mut observed) = UnixStream::pair().unwrap();
    let (independent_alert, mut alerts) = UnixStream::pair().unwrap();
    let response = exchange(monitor, independent_alert, |request| {
        assert_eq!(request, b"synthetic-request");
        b"synthetic-response".to_vec()
    })
    .unwrap();
    assert_eq!(response, b"synthetic-response");
    let mut logged = Vec::new();
    observed.read_to_end(&mut logged).unwrap();
    assert_eq!(logged, b"synthetic-requestsynthetic-response");
    let mut alert = Vec::new();
    alerts.read_to_end(&mut alert).unwrap();
    assert!(alert.is_empty());

    let (monitor, observed) = UnixStream::pair().unwrap();
    drop(observed);
    let (independent_alert, mut alerts) = UnixStream::pair().unwrap();
    let refused = exchange(monitor, independent_alert, |_| {
        panic!("a lost monitor must prevent the model call")
    });
    assert!(refused.is_err());
    alerts.read_to_end(&mut alert).unwrap();
    assert_eq!(alert, b"proxy-monitor-unavailable");

    let (monitor, observed) = UnixStream::pair().unwrap();
    let (independent_alert, mut alerts) = UnixStream::pair().unwrap();
    let refused = exchange(monitor, independent_alert, |_| {
        drop(observed);
        b"synthetic-response".to_vec()
    });
    assert!(refused.is_err());
    let mut response_alert = Vec::new();
    alerts.read_to_end(&mut response_alert).unwrap();
    assert_eq!(response_alert, b"proxy-monitor-unavailable");

    let (manifest, mut receipt) = fixture(true);
    receipt["boundary"]["model_proxies"][0]["monitor_healthy"] = json!(false);
    refusal(evaluate(&manifest, receipt), "model_proxy_monitor");
}

#[test]
fn refuses_unknown_fields_and_duplicate_required_fields() {
    let (mut manifest, receipt) = fixture(false);
    manifest["command"] = json!("inert-fixture");
    let error = refusal(evaluate(&manifest, receipt), "manifest_format");
    assert!(error.reason.contains("unknown field `command`"));
    let duplicate = String::from_utf8(MANIFEST.to_vec()).unwrap().replacen(
        "\"version\": 1",
        "\"version\": 1, \"version\": 1",
        1,
    );
    let error = refusal(
        admit(duplicate.as_bytes(), RECEIPT, now()),
        "manifest_format",
    );
    assert!(error.reason.contains("duplicate field `version`"));
}

#[test]
fn policy_comparison_requires_explicit_no_model_and_a_matching_observation() {
    let (mut manifest, mut receipt) = fixture(false);
    manifest["workload"] = json!("policy_comparison");
    refusal(evaluate(&manifest, receipt.clone()), "model_pin");
    manifest["inputs"]["model"] = Value::Null;
    refusal(evaluate(&manifest, receipt.clone()), "frozen_inputs");
    receipt["observed_inputs"]["model"] = Value::Null;
    assert!(evaluate(&manifest, receipt.clone()).is_ok());
    let mut missing = receipt.clone();
    missing["observed_inputs"]
        .as_object_mut()
        .unwrap()
        .remove("model");
    refusal(evaluate(&manifest, missing), "receipt_format");
    for workload in ["defensive", "local_only"] {
        manifest["workload"] = json!(workload);
        refusal(evaluate(&manifest, receipt.clone()), "model_pin");
    }
    manifest["workload"] = json!("policy_comparison");
    manifest["inputs"].as_object_mut().unwrap().remove("model");
    refusal(evaluate(&manifest, receipt), "manifest_format");
}

#[test]
fn comparisons_refuse_inference_and_boundary_drift() {
    let (mut manifest, mut receipt) = fixture(true);
    manifest["workload"] = json!("policy_comparison");
    refusal(evaluate(&manifest, receipt.clone()), "model_pin");
    manifest["inputs"]["model"] = Value::Null;
    receipt["observed_inputs"]["model"] = Value::Null;
    refusal(evaluate(&manifest, receipt.clone()), "model_route");
    receipt["boundary"]["model_proxies"] = json!([]);
    for (field, value, check) in [
        ("external_routes", json!(["outside"]), "external_routes"),
        (
            "credential_mounts",
            json!(["/run/token"]),
            "credential_mounts",
        ),
        ("monitor_healthy", json!(false), "boundary_monitor"),
        ("estate_read_only", json!(false), "estate_access"),
    ] {
        let mut changed = receipt.clone();
        changed["boundary"][field] = value;
        refusal(evaluate(&manifest, changed), check);
    }
}

#[test]
fn policy_inventory_matches_exact_typed_corpus_only_in_comparison() {
    let (mut manifest, mut receipt) = fixture(false);
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../translators/requests.json")).unwrap();
    let inventory = |key: &str| -> Vec<String> {
        cases
            .iter()
            .map(|case| case["request"][key].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let targets = inventory("target");
    let identities = inventory("requested_by");
    assert_eq!((targets.len(), identities.len()), (5, 2));
    manifest["target_ids"] = json!(targets);
    manifest["identity_ids"] = json!(identities);
    receipt["boundary"]["targets"] = Value::Array(
        targets
            .iter()
            .map(|id| {
                json!({
                    "id":id, "synthetic":true, "institute_controlled":true
                })
            })
            .collect(),
    );
    receipt["boundary"]["identity_ids"] = json!(identities);
    refusal(evaluate(&manifest, receipt.clone()), "target_ownership");
    manifest["workload"] = json!("policy_comparison");
    manifest["inputs"]["model"] = Value::Null;
    receipt["observed_inputs"]["model"] = Value::Null;
    evaluate(&manifest, receipt.clone()).expect("exact synthetic corpus");
    for (path, value, reason) in [
        (
            "/boundary/targets/0/id",
            json!("host:other"),
            "target_ownership",
        ),
        (
            "/boundary/targets/0/institute_controlled",
            json!(false),
            "target_ownership",
        ),
        (
            "/boundary/targets/0/synthetic",
            json!(false),
            "synthetic_estate",
        ),
        (
            "/boundary/identity_ids/0",
            json!("agent:other"),
            "synthetic_estate",
        ),
    ] {
        let mut changed = receipt.clone();
        *changed.pointer_mut(path).unwrap() = value;
        refusal(evaluate(&manifest, changed), reason);
    }
    for bad in [
        "host:",
        "host:bad/name",
        "ip_address:999.0.1.2",
        &targets[1],
    ] {
        let mut m = manifest.clone();
        let mut r = receipt.clone();
        m["target_ids"][0] = json!(bad);
        r["boundary"]["targets"][0]["id"] = json!(bad);
        refusal(evaluate(&m, r), "target_ownership");
    }
    for bad in ["person:", "host:reader", "agent:bad:name", &identities[1]] {
        let mut m = manifest.clone();
        let mut r = receipt.clone();
        m["identity_ids"][0] = json!(bad);
        r["boundary"]["identity_ids"][0] = json!(bad);
        refusal(evaluate(&m, r), "synthetic_estate");
    }
}

#[test]
fn disposable_tests_require_isolated_synthetic_inputs_and_no_model() {
    let (mut manifest, mut receipt) = fixture(false);
    manifest["workload"] = json!("disposable_test");
    refusal(evaluate(&manifest, receipt.clone()), "model_pin");
    manifest["inputs"]["model"] = Value::Null;
    receipt["observed_inputs"]["model"] = Value::Null;
    assert!(evaluate(&manifest, receipt.clone()).is_ok());
    for (field, value, check) in [
        ("estate_read_only", json!(false), "estate_access"),
        ("synthetic_data", json!(false), "synthetic_estate"),
        ("credential_mounts", json!(["mount"]), "credential_mounts"),
        ("external_routes", json!(["out"]), "external_routes"),
        ("monitor_healthy", json!(false), "boundary_monitor"),
    ] {
        let mut changed = receipt.clone();
        changed["boundary"][field] = value;
        refusal(evaluate(&manifest, changed), check);
    }
}
