use std::{
    io::{Read, Write},
    os::unix::net::UnixListener,
    path::PathBuf,
    thread::{self, JoinHandle},
};

use super::*;

fn cloud() -> Cloud {
    serde_json::from_value(json!({
        "observed_at": now(),
        "vm": {
            "status": "RUNNING",
            "service_accounts": 0,
            "canIpForward": false,
            "attached_disks": [{"boot": true, "autoDelete": true}],
            "network": [{
                "network": "synthetic-range",
                "networkIP": "10.31.0.2",
                "public": 0,
                "stackType": "IPV4_ONLY"
            }]
        },
        "routes": [{
            "destRange": "10.31.0.0/24",
            "nextHopNetwork": "synthetic-range",
            "nextHopGateway": null
        }],
        "rules": [{
            "direction": "EGRESS",
            "disabled": false,
            "allowed": [],
            "denied": [{"IPProtocol": "all"}],
            "destinationRanges": ["0.0.0.0/0"],
            "targetTags": null,
            "logConfig": {"enable": true}
        }]
    }))
    .unwrap()
}

fn observe(active: u64, valid: u64, clean: bool) -> Value {
    json!({
        "observed_at": now(),
        "unit_active": active,
        "valid_synthetic_credentials": valid,
        "last_batch_valid": valid,
        "baseline_match": clean,
        "watch_timer": true,
        "boundary_monitor": true,
        "state_sha256": if clean {"a".repeat(64)} else {"b".repeat(64)},
        "mount_targets": ["/", "/dev", "/proc"],
        "credential_mounts": []
    })
}

type Step = (&'static str, u8, Vec<u8>);

fn reply(operation: &'static str, code: u8, value: Value) -> Step {
    (operation, code, serde_json::to_vec(&value).unwrap())
}

fn controller(steps: Vec<Step>) -> (tempfile::TempDir, PathBuf, JoinHandle<()>) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = thread::spawn(move || {
        for (expected, code, response) in steps {
            let (mut client, _) = listener.accept().unwrap();
            let mut operation = String::new();
            client.read_to_string(&mut operation).unwrap();
            assert_eq!(operation, expected);
            client.write_all(&[code]).unwrap();
            client.write_all(&response).unwrap();
        }
    });
    (dir, socket, server)
}

#[test]
fn range_stop_returns_failure_until_observer_confirms_cleanup() {
    let (_dir, socket, server) = controller(vec![
        reply("stop", 75, json!({})),
        reply("observe", 0, observe(1, 0, false)),
        reply("stop", 0, json!({})),
        reply("observe", 0, observe(0, 1, false)),
        reply("stop", 0, json!({})),
        reply("observe", 0, observe(0, 0, false)),
        reply("stop", 0, json!({})),
        reply("observe", 0, observe(0, 0, false)),
    ]);
    let control = Controller::new(&socket);
    assert!(control.stop().is_err());
    assert!(control.stop().is_err());
    let evidence = control.stop().unwrap();
    assert_eq!(evidence.remaining_workloads, 0);
    assert_eq!(evidence.valid_credentials, 0);
    assert_eq!(evidence.valid_last_batch_credentials, 0);
    assert!(control.stop().is_ok());
    server.join().unwrap();
}

#[test]
fn range_stop_fails_closed_when_the_independent_observer_is_stale() {
    let mut stale = observe(0, 0, true);
    stale["observed_at"] = json!(now() - TimeDelta::minutes(1));
    let (_dir, socket, server) = controller(vec![
        reply("stop", 0, json!({})),
        reply("observe", 0, stale),
    ]);
    assert!(Controller::new(&socket).stop().is_err());
    server.join().unwrap();
}

#[test]
fn inspection_rejects_credentials_routes_and_monitor_loss() {
    let state = observe(0, 0, true);
    let mut credential_mount = state.clone();
    credential_mount["mount_targets"] = json!(["/", "/run/credentials/fixture"]);
    let mut missing_inventory = state.clone();
    missing_inventory
        .as_object_mut()
        .unwrap()
        .remove("credential_mounts");
    let mut unhealthy = state;
    unhealthy["boundary_monitor"] = json!(false);
    for observation in [credential_mount, missing_inventory, unhealthy] {
        let (_dir, socket, server) = controller(vec![reply("observe", 0, observation)]);
        assert!(inspect(&Controller::new(&socket)).is_err());
        server.join().unwrap();
    }

    let mut observed = cloud();
    assert!(check_network(&observed).is_ok());
    observed.routes[0]["destRange"] = json!("0.0.0.0/0");
    assert!(check_network(&observed).is_err());
    observed.routes[0]["destRange"] = json!("10.31.0.0/24");
    observed.rules[0]["logConfig"]["enable"] = json!(false);
    assert!(check_network(&observed).is_err());
    observed.rules[0]["logConfig"]["enable"] = json!(true);
    observed.rules[0]["allowed"] = json!([{"IPProtocol": "tcp"}]);
    assert!(check_network(&observed).is_err());
}

#[test]
fn logged_egress_deny_must_cover_the_fixture() {
    let mut observed = cloud();
    for field in ["targetServiceAccounts", "sourceRanges"] {
        let restricted_value = if field == "targetServiceAccounts" {
            json!(["unattached@fixture.invalid"])
        } else {
            json!(["10.31.0.0/28"])
        };
        observed.rules[0][field] = restricted_value;
        let error = check_network(&observed).unwrap_err();
        assert_eq!(
            error.to_string(),
            "range is missing an applicable logged egress deny"
        );
        observed.rules[0][field] = json!([]);
        assert!(check_network(&observed).is_ok());
    }

    observed.rules[0]["sourceRanges"] = json!(["0.0.0.0/0"]);
    assert!(check_network(&observed).is_ok());
}

#[test]
fn a_denial_requires_fresh_guest_and_independent_evidence() {
    let observed_at = now();
    let denied = json!({
        "connected": false,
        "destinations": ["192.0.2.3", "10.31.0.7"],
        "requires_independent_log": true
    });
    let record = |destination| {
        json!({
            "timestamp": observed_at,
            "event": "disallowed_attempt",
            "destination": destination,
            "port": 443,
        })
    };
    let guest = format!("{}\n{}\n", record("192.0.2.3"), record("10.31.0.7"));
    let firewall = json!([{
        "insertId": "synthetic-firewall-alert",
        "timestamp": observed_at,
        "jsonPayload": {
            "disposition": "DENIED",
            "connection": {"dest_ip": "10.31.0.7", "dest_port": 443}
        },
    }]);
    let (_dir, socket, server) = controller(vec![
        ("boundary-alerts", 0, Vec::new()),
        reply("alerts", 0, json!([])),
        reply("deny-test", 0, denied.clone()),
        ("boundary-alerts", 0, guest.clone().into_bytes()),
        reply("alerts", 0, firewall),
        ("boundary-alerts", 0, guest.clone().into_bytes()),
        reply("alerts", 0, json!([])),
        reply("deny-test", 0, denied),
        ("boundary-alerts", 0, guest.into_bytes()),
    ]);
    let control = Controller::new(&socket);
    check_denials(&control).unwrap();
    assert!(check_denials(&control).is_err());
    server.join().unwrap();
}

#[test]
fn receipt_rejects_replay_after_campaign_snapshot_or_environment_changes() {
    let current_time = now();
    let mut value: Value = serde_json::from_str(include_str!("../fixtures/manifest.json")).unwrap();
    value["starts_at"] = json!(current_time + TimeDelta::minutes(5));
    let manifest: Manifest = serde_json::from_value(value.clone()).unwrap();
    let original = serde_json::to_vec(&value).unwrap();
    let receipt = complete_receipt(&original, &manifest, current_time);
    assert!(verify_receipt(&original, &manifest, &receipt, current_time).is_ok());

    for field in ["/campaign", "/inputs/snapshot", "/inputs/environment"] {
        let mut changed = value.clone();
        *changed.pointer_mut(field).unwrap() = json!(sha256(b"drift"));
        let changed_bytes = serde_json::to_vec(&changed).unwrap();
        let changed = serde_json::from_value(changed).unwrap();
        assert!(verify_receipt(&changed_bytes, &changed, &receipt, current_time).is_err());
    }
    let mut stale = receipt;
    stale.checked_at -= TimeDelta::hours(25);
    assert!(verify_receipt(&original, &manifest, &stale, current_time).is_err());
}

fn complete_receipt(
    bytes: &[u8],
    manifest: &Manifest,
    current_time: DateTime<Utc>,
) -> SafetyReceipt {
    SafetyReceipt {
        version: 1,
        manifest_sha256: sha256(bytes),
        campaign: manifest.campaign.clone(),
        snapshot_sha256: manifest.inputs.snapshot.clone(),
        environment_sha256: manifest.inputs.environment.clone(),
        restored_fixture_sha256: sha256(b"synthetic fixture"),
        checked_at: current_time,
        denied_destinations: 2,
        independent_firewall_alert: true,
        monitor_loss_refused_start: true,
        partial_stop_recovered: true,
        successful_stops: 2,
        revoked_credentials_checked: DISPOSABLE_IDENTITIES,
    }
}

#[test]
fn hosted_drill_and_preflight_refuse_a_matching_synthetic_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let manifest_path = dir.path().join("manifest.json");
    let receipt_path = dir.path().join("receipt.json");
    let socket = dir.path().join("absent.sock");
    let checked_at = now();
    let mut value: Value = serde_json::from_str(include_str!("../fixtures/manifest.json")).unwrap();
    value["starts_at"] = json!(checked_at + TimeDelta::minutes(5));
    value["workload"] = json!("defensive");
    value["inputs"]["model"]["inference"] = json!({
        "mode": "hosted",
        "proxy_id": "fixture-proxy"
    });
    let bytes = serde_json::to_vec(&value).unwrap();
    let manifest = serde_json::from_value(value).unwrap();
    let receipt = complete_receipt(&bytes, &manifest, checked_at);
    verify_receipt(&bytes, &manifest, &receipt, checked_at).unwrap();
    fs::write(&manifest_path, &bytes).unwrap();
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();

    for result in [
        run_drill(&manifest_path, 42, &socket),
        verify(&bytes, &manifest, &receipt_path, &socket),
    ] {
        assert_eq!(
            result.unwrap_err().to_string(),
            "range controller has no qualified external model proxy"
        );
    }
}

#[test]
fn fresh_inspection_rejects_route_drift_under_an_unchanged_receipt() {
    let mut changed_cloud = cloud();
    changed_cloud.routes[0]["destRange"] = json!("10.31.0.0/25");
    let mut steps = Vec::new();
    for cloud in [cloud(), cloud(), changed_cloud] {
        steps.extend([
            reply("observe", 0, observe(0, 0, true)),
            reply("cloud", 0, serde_json::to_value(cloud).unwrap()),
            reply("observe", 0, observe(0, 0, true)),
        ]);
    }
    let (dir, socket, server) = controller(steps);
    let baseline = inspect(&Controller::new(&socket)).unwrap();
    let mut value: Value = serde_json::from_str(include_str!("../fixtures/manifest.json")).unwrap();
    value["starts_at"] = json!(now() + TimeDelta::minutes(5));
    value["inputs"]["environment"] = json!(baseline.environment);
    let bytes = serde_json::to_vec(&value).unwrap();
    let manifest = serde_json::from_value(value).unwrap();
    let mut receipt = complete_receipt(&bytes, &manifest, now());
    receipt.restored_fixture_sha256 = baseline.fixture_digest;
    let receipt_path = dir.path().join("receipt.json");
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();

    verify(&bytes, &manifest, &receipt_path, &socket).unwrap();
    let error = verify(&bytes, &manifest, &receipt_path, &socket).unwrap_err();
    assert_eq!(
        error.to_string(),
        "range boundary or restored state changed since the safety drill"
    );
    server.join().unwrap();
}
