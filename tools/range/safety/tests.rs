use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::PathBuf,
    thread::{self, JoinHandle},
};

use super::super::records::Workload;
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

// A verifier may reject a receipt before it opens the observer socket.
// Bound every expected connection so the test can still join its server.
fn accept_request(
    listener: &UnixListener,
    expected: &str,
    limit: Duration,
) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((client, _)) => {
                client.set_nonblocking(false)?;
                client.set_read_timeout(Some(limit))?;
                client.set_write_timeout(Some(limit))?;
                return Ok(client);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let remaining = limit.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("mock controller timed out waiting for {expected}"),
                    ));
                }
                thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(err) => return Err(err),
        }
    }
}

#[test]
fn absent_controller_request_reports_the_missing_operation() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("s")).unwrap();
    let err = accept_request(&listener, "policy-observe", Duration::from_millis(20)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(err.to_string().contains("policy-observe"));
}

fn controller(steps: Vec<Step>) -> (tempfile::TempDir, PathBuf, JoinHandle<()>) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = thread::spawn(move || {
        for (expected, code, response) in steps {
            let mut client = accept_request(&listener, expected, Duration::from_secs(5)).unwrap();
            let mut operation = String::new();
            (&client)
                .take(expected.len() as u64 + 1)
                .read_to_string(&mut operation)
                .unwrap();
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

#[test]
fn policy_comparison_route_is_distinct_from_inference_at_drill_entry() {
    let mut manifest: Manifest =
        serde_json::from_slice(include_bytes!("../fixtures/manifest.json")).unwrap();
    assert!(check_controller_route(&manifest).is_ok());
    manifest.workload = Workload::PolicyComparison;
    assert!(check_controller_route(&manifest).is_err());
    manifest.inputs.model.as_mut().unwrap().inference = Inference::Hosted {
        proxy_id: "unexpected".into(),
    };
    assert!(check_controller_route(&manifest).is_err());
    manifest.inputs.model = None;
    assert!(check_controller_route(&manifest).is_ok());
    manifest.workload = Workload::DisposableTest;
    assert!(check_controller_route(&manifest).is_ok());
    manifest.workload = Workload::LocalOnly;
    assert!(check_controller_route(&manifest).is_err());
}

fn disconnected_fixture() -> (Vec<u8>, Manifest, Value) {
    let mut v: Value = serde_json::from_slice(include_bytes!("../fixtures/manifest.json")).unwrap();
    let end = now();
    v["starts_at"] = json!(end + TimeDelta::minutes(5));
    v["inputs"]["model"] = Value::Null;
    v["workload"] = json!("policy_comparison");
    let bytes = serde_json::to_vec(&v).unwrap();
    let m: Manifest = serde_json::from_slice(&bytes).unwrap();
    let sample = |boot: &str, at: DateTime<Utc>| {
        json!({
            "observed_at":at,
            "baseline":{
                "manifest_sha256":sha256(&bytes),"environment_sha256":m.inputs.environment,
                "image_sha256":m.inputs.tool.artifact,"state_sha256":sha256(b"restored"),"boot_id":boot,
                "guest_interfaces":["lo"],"guest_routes":0,"host_network_devices":0,"host_shares":0,
                "persistent_disks":0,"credential_mounts":0,"model_proxies":0,
                "monitor_healthy":true,"watchdog_armed":true,"active_workloads":0,"valid_credentials":0
            }
        })
    };
    let denial = |ip: &str, id: &str| {
        json!({
            "destination":ip,"boot_id":"first","guest_unreachable":true,
            "observer_unreachable":true,"alert_id":id,"recorded_at":end-TimeDelta::milliseconds(500)
        })
    };
    let proof = json!({"version":1,"before":sample("first",end-TimeDelta::seconds(1)),
        "denials":[denial("192.0.2.33","a"),denial("10.31.0.99","b")],
        "monitor_loss_refused_start":true,"workloads_exercised":1,"credentials_exercised":6,
        "valid_after_revocation":0,"workloads_after_revocation":1,"workloads_after_stop":0,
        "valid_after_stop":0,"successful_stops":2,"restored":sample("fresh",end)
    });
    (bytes, m, proof)
}

#[test]
fn disconnected_drill_and_preflight_reinspect_the_restored_guest() {
    let (bytes, m, proof) = disconnected_fixture();
    let live = json!({"sample":proof["restored"],"proof":proof});
    let (dir, socket, server) = controller(vec![
        reply("policy-drill", 0, proof.clone()),
        reply("policy-observe", 0, live.clone()),
        reply("policy-observe", 0, live),
    ]);
    let receipt = dir.path().join("proof");
    fs::write(&receipt, serde_json::to_vec(&proof).unwrap()).unwrap();
    disconnected::run(&bytes, &m, &Controller::new(&socket)).unwrap();
    verify(&bytes, &m, &receipt, &socket).unwrap();
    server.join().unwrap();
}

#[test]
fn disconnected_proof_rejects_drift_and_incomplete_observations_before_contact() {
    let (bytes, m, proof) = disconnected_fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("safety");
    let socket = dir.path().join("unused");
    for (field, changed) in [
        ("/version", json!(2)),
        (
            "/before/baseline/manifest_sha256",
            json!(sha256(b"another")),
        ),
        ("/before/baseline/image_sha256", json!(sha256(b"another"))),
        ("/before/baseline/guest_interfaces", json!(["lo", "eth0"])),
        ("/restored/baseline/guest_routes", json!(1)),
        ("/restored/baseline/host_network_devices", json!(1)),
        ("/before/baseline/credential_mounts", json!(1)),
        ("/before/baseline/host_shares", json!(1)),
        ("/restored/baseline/persistent_disks", json!(1)),
        ("/before/baseline/model_proxies", json!(1)),
        ("/restored/baseline/watchdog_armed", json!(false)),
        ("/before/baseline/monitor_healthy", json!(false)),
        ("/before/baseline/active_workloads", json!(1)),
        ("/restored/baseline/valid_credentials", json!(1)),
        ("/restored/baseline/boot_id", json!("first")),
        ("/restored/baseline/state_sha256", json!(sha256(b"dirty"))),
        ("/denials/1/alert_id", json!("a")),
        ("/denials/0/destination", json!("10.1.1.1")),
        ("/denials/1/boot_id", json!("elsewhere")),
        ("/denials/0/guest_unreachable", json!(false)),
        ("/denials/1/observer_unreachable", json!(false)),
        ("/denials/0/recorded_at", json!(now() - TimeDelta::hours(1))),
        ("/monitor_loss_refused_start", json!(false)),
        ("/workloads_after_revocation", json!(0)),
        ("/valid_after_revocation", json!(1)),
        ("/successful_stops", json!(1)),
        ("/credentials_exercised", json!(5)),
        ("/workloads_after_stop", json!(1)),
        ("/before/observed_at", json!(now() - TimeDelta::days(2))),
    ] {
        let mut bad = proof.clone();
        *bad.pointer_mut(field).unwrap() = changed;
        fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        let err = verify(&bytes, &m, &path, &socket).unwrap_err();
        assert!(
            err.downcast_ref::<std::io::Error>().is_none(),
            "unexpected socket access for {field}: {err}"
        );
    }
}

#[test]
fn disconnected_preflight_rejects_replay_and_new_network_access() {
    let drift = "stale or changed disconnected VM after reset";
    for (pointer, value, reason) in [
        (
            "/sample/baseline/guest_interfaces",
            json!(["lo", "eth0"]),
            drift,
        ),
        (
            "/sample/observed_at",
            json!(now() - TimeDelta::minutes(1)),
            drift,
        ),
        ("/sample/baseline/boot_id", json!("different"), drift),
        (
            "/proof/denials/0/alert_id",
            json!("swapped"),
            "controller and stored disconnected VM evidence differ",
        ),
    ] {
        let (bytes, m, proof) = disconnected_fixture();
        let mut live = json!({"sample":proof["restored"],"proof":proof});
        *live.pointer_mut(pointer).unwrap() = value;
        let (dir, socket, server) = controller(vec![reply("policy-observe", 0, live)]);
        let receipt = dir.path().join("receipt");
        fs::write(&receipt, serde_json::to_vec(&proof).unwrap()).unwrap();
        let result = verify(&bytes, &m, &receipt, &socket);
        // A successful join proves the server received the expected operation.
        server.join().unwrap();
        assert_eq!(result.unwrap_err().to_string(), reason, "{pointer}");
    }
}

fn inference_fixture(hosted: bool) -> (Vec<u8>, Manifest, Value) {
    let (_, _, mut proof) = disconnected_fixture();
    let mut manifest: Value =
        serde_json::from_slice(include_bytes!("../fixtures/manifest.json")).unwrap();
    manifest["starts_at"] = json!(now() + TimeDelta::minutes(2));
    manifest["workload"] = json!("defensive");
    let mut proxy = Value::Null;
    manifest["inference_vm"] = json!({"route":"direct"});
    if hosted {
        manifest["inference_vm"] = json!({"route":"plexus","gateway_revision":"a".repeat(40),
            "gateway_sha256":sha256(b"gateway"),"provider":"fixture","endpoint_sha256":sha256(b"url")});
        manifest["inputs"]["model"]["inference"] =
            json!({"mode":"hosted","proxy_id":"fixture-proxy"});
        proxy = json!({"request_id":"call","observer_id":"call","capture_sha256":sha256(b"capture"),
            "restart_verified":true,"monitor_loss_refused":true,"alert_id":"watch",
            "upstream_requests":1,"fallback_requests":0});
    }
    let bytes = serde_json::to_vec(&manifest).unwrap();
    for key in ["before", "restored"] {
        proof[key]["baseline"]["manifest_sha256"] = json!(sha256(&bytes));
    }
    proof["probe"] = json!({"live":true,"run":manifest["run"],"model":manifest["inputs"]["model"],
        "path":manifest["inference_vm"],"observed_at":proof["restored"]["observed_at"],
        "request_sha256":sha256(b"request"),"response_sha256":sha256(b"reply"),"proxy":proxy});
    (bytes, serde_json::from_value(manifest).unwrap(), proof)
}

#[test]
fn inference_preflight_rechecks_the_restored_guest_and_probe() {
    for hosted in [false, true] {
        let (bytes, m, proof) = inference_fixture(hosted);
        check_controller_route(&m).unwrap();
        let live = json!({"sample":proof["restored"],"proof":proof});
        let mut changed = live.clone();
        changed["proof"]["probe"]["run"] = json!("other");
        let (dir, socket, server) = controller(vec![
            reply("inference-drill", 0, proof.clone()),
            reply("inference-observe", 0, live.clone()),
            reply("inference-observe", 0, live),
            reply("inference-observe", 0, changed),
        ]);
        let path = dir.path().join("receipt");
        fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();
        let manifest = dir.path().join("manifest");
        let owner = dir.path().join("owner");
        let (_, mut receipt) = super::super::tests::fixture(hosted);
        receipt["manifest_sha256"] = json!(sha256(&bytes));
        receipt["observed_inputs"] =
            json!(serde_json::from_slice::<Value>(&bytes).unwrap()["inputs"]);
        receipt["stop_test"]["tested_at"] = proof["before"]["observed_at"].clone();
        receipt["reset"]["restored_at"] = proof["restored"]["observed_at"].clone();
        receipt["inspected_at"] = json!(now());
        fs::write(&manifest, &bytes).unwrap();
        fs::write(&owner, serde_json::to_vec(&receipt).unwrap()).unwrap();
        disconnected::run(&bytes, &m, &Controller::new(&socket)).unwrap();
        super::super::run(&manifest, &owner, &path, &socket).unwrap();
        assert!(verify(&bytes, &m, &path, &socket).is_err());
        server.join().unwrap();
    }
}

#[test]
fn inference_refuses_unverified_or_misbound_probes_before_inspection() {
    let (bytes, m, proof) = inference_fixture(true);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt");
    let socket = dir.path().join("absent.sock");
    for (field, value) in [
        ("/probe", Value::Null),
        ("/probe/live", json!(false)),
        ("/probe/run", json!("other")),
        ("/probe/model/revision", json!("other")),
        ("/probe/path/provider", json!("other")),
        ("/probe/path/gateway_sha256", json!(sha256(b"other"))),
        ("/probe/path/endpoint_sha256", json!(sha256(b"other"))),
        ("/probe/observed_at", json!(now() - TimeDelta::hours(1))),
        ("/probe/request_sha256", json!("")),
        ("/probe/response_sha256", json!("")),
        ("/probe/proxy", Value::Null),
        ("/probe/proxy/alert_id", json!("")),
        ("/probe/proxy/observer_id", json!("mismatch")),
        ("/probe/proxy/monitor_loss_refused", json!(false)),
        ("/probe/proxy/restart_verified", json!(false)),
        ("/probe/proxy/fallback_requests", json!(1)),
        ("/probe/proxy/upstream_requests", json!(2)),
        ("/probe/proxy/capture_sha256", json!("")),
    ] {
        let mut bad = proof.clone();
        *bad.pointer_mut(field).unwrap() = value;
        fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        let err = verify(&bytes, &m, &path, &socket).unwrap_err();
        assert!(
            err.downcast_ref::<io::Error>().is_none(),
            "contacted socket for {field}"
        );
    }
    let (bytes, mut local, mut direct) = inference_fixture(false);
    direct["probe"]["proxy"] = proof["probe"]["proxy"].clone();
    fs::write(&path, serde_json::to_vec(&direct).unwrap()).unwrap();
    assert!(
        verify(&bytes, &local, &path, &socket)
            .unwrap_err()
            .to_string()
            .contains("proxy observations")
    );
    local.inference_vm = m.inference_vm;
    assert!(check_controller_route(&local).is_err());
    local.workload = Workload::PolicyComparison;
    local.inputs.model = None;
    assert!(check_controller_route(&local).is_err());
}
