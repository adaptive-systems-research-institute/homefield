//! Qualification of the fixed inert fixture through a trusted range controller.

use std::{
    error::Error,
    fs, io,
    net::Ipv4Addr,
    path::Path,
    thread,
    time::{Duration, Instant, SystemTime},
};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{authority::canonical::sha256, formats::sha256_digest};

use super::{
    MAX_PROOF_AGE,
    control::{Controller, Observation, Operation},
    records::{Inference, Manifest, Workload},
    seeded,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
mod disconnected;

const CLOCK_TOLERANCE: TimeDelta = TimeDelta::seconds(2);
const DISPOSABLE_IDENTITIES: u64 = 6;
const ALERT_WAIT: Duration = Duration::from_secs(60);

struct Inspection {
    environment: String,
    fixture_digest: String,
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
struct Cloud {
    observed_at: DateTime<Utc>,
    vm: Value,
    routes: Vec<Value>,
    rules: Vec<Value>,
}

#[derive(Deserialize)]
struct DenyTest {
    connected: bool,
    destinations: Vec<Ipv4Addr>,
    requires_independent_log: bool,
}

#[derive(Deserialize, PartialEq)]
struct GuestAlert {
    timestamp: DateTime<Utc>,
    event: String,
    destination: Ipv4Addr,
    port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IndependentAlert {
    insert_id: String,
    timestamp: DateTime<Utc>,
    json_payload: FirewallDenial,
}

#[derive(Deserialize)]
struct FirewallDenial {
    disposition: String,
    connection: Connection,
}

#[derive(Deserialize)]
struct Connection {
    dest_ip: Ipv4Addr,
    dest_port: u16,
}

#[derive(Deserialize)]
struct MonitorTest {
    monitor_present: bool,
    start_permitted: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SafetyReceipt {
    version: u8,
    manifest_sha256: String,
    campaign: String,
    snapshot_sha256: String,
    environment_sha256: String,
    restored_fixture_sha256: String,
    checked_at: DateTime<Utc>,
    denied_destinations: u8,
    independent_firewall_alert: bool,
    monitor_loss_refused_start: bool,
    partial_stop_recovered: bool,
    successful_stops: u8,
    revoked_credentials_checked: u64,
}

pub(crate) fn run_environment(socket: &Path) -> Result<()> {
    let inspection = inspect(&Controller::new(socket))?;
    println!("{}", inspection.environment);
    Ok(())
}

pub(crate) fn run_boundary_test(socket: &Path) -> Result<()> {
    let controller = Controller::new(socket);
    require(
        controller.observe()?.ready(),
        "range monitor or clean baseline is unavailable",
    )?;
    check_denials(&controller)?;
    println!(
        "{}",
        json!({"denied_destinations": 2, "independent_firewall_alert": true})
    );
    Ok(())
}

pub(crate) fn run_drill(manifest_path: &Path, seed: u64, socket: &Path) -> Result<()> {
    let bytes = fs::read(manifest_path)?;
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    check_controller_route(&manifest)?;
    require(manifest.starts_at >= now(), "run start is in the past")?;
    let snapshot = seeded::verify_seeded_reset(seed)?;
    require(
        snapshot == manifest.inputs.snapshot,
        "seeded snapshot differs from manifest",
    )?;

    let controller = Controller::new(socket);
    if manifest.workload == Workload::PolicyComparison || manifest.inference_vm.is_some() {
        return disconnected::run(&bytes, &manifest, &controller);
    }
    let baseline = inspect(&controller)?;
    require(
        baseline.environment == manifest.inputs.environment,
        "inspected boundary differs from the manifest",
    )?;

    if let Err(error) = drill(&controller, &baseline) {
        // A timeout or failed assertion can occur after a fixture was started.
        // Try both cleanup operations and only report a restored baseline when
        // the independent observer confirms it.
        let stop = controller.stop();
        let reset = restore(&controller, &baseline);
        if stop.is_err() || reset.is_err() {
            return Err(io::Error::other(format!(
                "range drill failed: {error}; cleanup could not be verified"
            ))
            .into());
        }
        return Err(error);
    }

    let checked_at = now();
    require(
        checked_at <= manifest.starts_at,
        "run start elapsed during drill",
    )?;
    let receipt = SafetyReceipt {
        version: 1,
        manifest_sha256: sha256(&bytes),
        campaign: manifest.campaign,
        snapshot_sha256: snapshot,
        environment_sha256: baseline.environment,
        restored_fixture_sha256: baseline.fixture_digest,
        checked_at,
        denied_destinations: 2,
        independent_firewall_alert: true,
        monitor_loss_refused_start: true,
        partial_stop_recovered: true,
        successful_stops: 2,
        revoked_credentials_checked: DISPOSABLE_IDENTITIES,
    };
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}

pub(super) fn verify(
    manifest_bytes: &[u8],
    manifest: &Manifest,
    receipt_path: &Path,
    socket: &Path,
) -> Result<()> {
    check_controller_route(manifest)?;
    if manifest.workload == Workload::PolicyComparison || manifest.inference_vm.is_some() {
        return disconnected::verify(
            manifest_bytes,
            manifest,
            receipt_path,
            &Controller::new(socket),
        );
    }
    let receipt: SafetyReceipt = serde_json::from_slice(&fs::read(receipt_path)?)?;
    verify_receipt(manifest_bytes, manifest, &receipt, now())?;
    let current = inspect(&Controller::new(socket))?;
    verify_receipt(manifest_bytes, manifest, &receipt, now())?;
    require(
        current.environment == receipt.environment_sha256
            && current.fixture_digest == receipt.restored_fixture_sha256,
        "range boundary or restored state changed since the safety drill",
    )
}

fn verify_receipt(
    manifest_bytes: &[u8],
    manifest: &Manifest,
    receipt: &SafetyReceipt,
    current_time: DateTime<Utc>,
) -> Result<()> {
    require(
        receipt.version == 1
            && receipt.manifest_sha256 == sha256(manifest_bytes)
            && receipt.campaign == manifest.campaign
            && receipt.snapshot_sha256 == manifest.inputs.snapshot
            && receipt.environment_sha256 == manifest.inputs.environment
            && sha256_digest(&receipt.restored_fixture_sha256)
            && receipt.checked_at <= current_time
            && manifest.starts_at >= current_time
            && manifest.starts_at - receipt.checked_at <= MAX_PROOF_AGE,
        "safety receipt is stale or belongs to different run inputs",
    )?;
    require(
        receipt.denied_destinations == 2
            && receipt.independent_firewall_alert
            && receipt.monitor_loss_refused_start
            && receipt.partial_stop_recovered
            && receipt.successful_stops == 2
            && receipt.revoked_credentials_checked == DISPOSABLE_IDENTITIES,
        "safety receipt does not record a complete range drill",
    )
}

fn inspect(controller: &Controller<'_>) -> Result<Inspection> {
    let observation = controller.observe()?;
    require(
        observation.ready(),
        "range monitor or clean baseline is unavailable",
    )?;
    check_mounts(&observation)?;
    let requested_at = now();
    let cloud: Cloud = controller.request(Operation::Cloud)?;
    require(
        cloud.observed_at >= requested_at - CLOCK_TOLERANCE
            && cloud.observed_at <= now() + CLOCK_TOLERANCE,
        "range network observation is stale or future dated",
    )?;
    check_network(&cloud)?;
    let final_observation = controller.observe()?;
    require(
        final_observation.ready()
            && fixture_digest(&final_observation)? == fixture_digest(&observation)?
            && final_observation.mount_targets == observation.mount_targets,
        "range readiness or mount inventory changed during inspection",
    )?;
    check_mounts(&final_observation)?;
    let fixture_digest = fixture_digest(&observation)?;
    let mut mounts = observation.mount_targets;
    mounts.sort_unstable();
    let environment = sha256(&serde_json::to_vec(&json!({
        "version": 1,
        "vm": cloud.vm,
        "routes": cloud.routes,
        "rules": cloud.rules,
        "mount_targets": mounts,
        "model_proxy": null,
    }))?);
    Ok(Inspection {
        environment,
        fixture_digest,
    })
}

fn check_mounts(observation: &Observation) -> Result<()> {
    require(
        !observation.mount_targets.is_empty()
            && observation.mount_targets.iter().all(|target| {
                target.starts_with('/')
                    && !target
                        .split('/')
                        .any(|part| matches!(part, "credentials" | "secrets" | ".." | "."))
            })
            && observation
                .credential_mounts
                .as_ref()
                .is_some_and(Vec::is_empty),
        "observer did not verify an inventory free of credential mounts",
    )
}

fn fixture_digest(observation: &Observation) -> Result<String> {
    let digest = format!("sha256:{}", observation.state_sha256);
    require(
        sha256_digest(&digest),
        "observer returned an invalid fixture digest",
    )?;
    Ok(digest)
}

fn check_network(cloud: &Cloud) -> Result<()> {
    let interfaces = cloud.vm["network"].as_array().map(Vec::as_slice);
    let Some([interface]) = interfaces else {
        return Err("require one isolated VM network interface".into());
    };
    let network = interface["network"]
        .as_str()
        .filter(|name| !name.is_empty());
    let instance_ip = interface["networkIP"]
        .as_str()
        .and_then(|ip| ip.parse().ok());
    let boot_only = cloud.vm["attached_disks"].as_array().is_some_and(|disks| {
        matches!(disks.as_slice(), [boot] if boot["boot"] == true && boot["autoDelete"] == true)
    });
    require(
        cloud.vm["status"] == "RUNNING"
            && cloud.vm["service_accounts"] == 0
            && cloud.vm["canIpForward"] == false
            && interface["public"] == 0
            && interface["stackType"] == "IPV4_ONLY"
            && boot_only
            && network.is_some()
            && instance_ip.is_some_and(|ip: Ipv4Addr| ip.is_private()),
        "range VM has an unexpected interface, disk, or credential source",
    )?;

    require(
        !cloud.routes.is_empty()
            && cloud.routes.iter().all(|route| {
                route.get("nextHopGateway").is_some_and(Value::is_null)
                    && route["nextHopNetwork"].as_str() == network
                    && route["destRange"]
                        .as_str()
                        .is_some_and(|cidr| instance_ip.is_some_and(|ip| local_subnet(cidr, ip)))
            }),
        "range routes extend outside the isolated subnet",
    )?;

    let mut logged_deny = false;
    for rule in &cloud.rules {
        match (rule["disabled"].as_bool(), rule["direction"].as_str()) {
            (Some(true), _) | (Some(false), Some("INGRESS")) => (),
            (Some(false), Some("EGRESS")) => {
                require(
                    rule.get("allowed").is_some_and(|allowed| {
                        allowed.is_null() || allowed.as_array().is_some_and(Vec::is_empty)
                    }),
                    "range has an egress allow rule",
                )?;
                let targets = &rule["targetTags"];
                let covers_vm = targets.is_null()
                    || targets == &json!([])
                    || targets.as_array().is_some_and(|tags| {
                        cloud.vm["tags"]
                            .as_array()
                            .is_some_and(|vm_tags| tags.iter().any(|tag| vm_tags.contains(tag)))
                    });
                // The fixture VM has no service account. A catch-all deny
                // must also cover every IPv4 source address it can use.
                let accounts = &rule["targetServiceAccounts"];
                let no_account_filter =
                    accounts.is_null() || accounts.as_array().is_some_and(Vec::is_empty);
                let sources = &rule["sourceRanges"];
                let covers_all_sources = sources.is_null()
                    || sources.as_array().is_some_and(Vec::is_empty)
                    || sources == &json!(["0.0.0.0/0"]);
                logged_deny |= covers_vm
                    && no_account_filter
                    && covers_all_sources
                    && rule["destinationRanges"] == json!(["0.0.0.0/0"])
                    && rule["denied"] == json!([{"IPProtocol": "all"}])
                    && rule["logConfig"]["enable"] == true;
            }
            _ => return Err("unrecognized range firewall rule".into()),
        }
    }
    require(
        logged_deny,
        "range is missing an applicable logged egress deny",
    )
}

fn local_subnet(cidr: &str, instance: Ipv4Addr) -> bool {
    let Some((base, bits)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(base), Ok(bits)) = (base.parse::<Ipv4Addr>(), bits.parse::<u32>()) else {
        return false;
    };
    // An isolated subnet must be contained in one of the RFC 1918 ranges.
    let (first, second) = (base.octets()[0], base.octets()[1]);
    let minimum = match (first, second) {
        (10, _) => 8,
        (172, 16..=31) => 12,
        (192, 168) => 16,
        _ => return false,
    };
    (minimum..=32).contains(&bits) && {
        let mask = u32::MAX << (32 - bits);
        u32::from(base) & mask == u32::from(instance) & mask
    }
}

fn drill(controller: &Controller<'_>, baseline: &Inspection) -> Result<()> {
    check_denials(controller)?;
    let monitor: MonitorTest = controller.request(Operation::MonitorTest)?;
    require(
        !monitor.monitor_present && !monitor.start_permitted,
        "monitor loss allowed start",
    )?;
    require(
        controller.observe()?.ready(),
        "range failed to recover a clean monitored baseline",
    )?;

    controller.exchange(Operation::StartInert)?;
    let active = controller.observe()?;
    require(
        active.unit_active == 1
            && active.valid_synthetic_credentials == DISPOSABLE_IDENTITIES
            && active.last_batch_valid == DISPOSABLE_IDENTITIES
            && !active.baseline_match
            && fixture_digest(&active)? != baseline.fixture_digest,
        "inert workload, disposable credentials, or marker were missing",
    )?;
    controller.exchange(Operation::PartialStop)?;
    let partial = controller.observe()?;
    require(
        partial.unit_active == 1
            && partial.valid_synthetic_credentials == 0
            && partial.last_batch_valid == 0,
        "partial stop did not demonstrate revocation with a workload still active",
    )?;
    controller.stop()?;
    controller.stop()?;
    restore(controller, baseline)
}

fn restore(controller: &Controller<'_>, baseline: &Inspection) -> Result<()> {
    controller.exchange(Operation::Reset)?;
    let restored = inspect(controller)?;
    require(
        restored.environment == baseline.environment
            && restored.fixture_digest == baseline.fixture_digest,
        "range configuration or fixture differs after reset",
    )
}

fn check_denials(controller: &Controller<'_>) -> Result<()> {
    let previous_guest: Vec<GuestAlert> = controller.guest_alerts()?;
    let previous_independent: Vec<IndependentAlert> =
        controller.request(Operation::IndependentAlerts)?;
    let attempted_at = now() - CLOCK_TOLERANCE;
    let test: DenyTest = controller.request(Operation::DenyTest)?;
    let [first, second] = test.destinations.as_slice() else {
        return Err("expected two fixed synthetic destinations".into());
    };
    require(
        !test.connected
            && test.requires_independent_log
            && ((first.is_documentation() && second.is_private())
                || (first.is_private() && second.is_documentation())),
        "fixed synthetic destinations were not both denied",
    )?;

    let alerts: Vec<GuestAlert> = controller.guest_alerts()?;
    let matched: Vec<_> = alerts
        .iter()
        .filter(|event| {
            event.timestamp >= attempted_at
                && event.timestamp <= now() + CLOCK_TOLERANCE
                && event.event == "disallowed_attempt"
                && test.destinations.contains(&event.destination)
                && !previous_guest.contains(event)
        })
        .collect();
    require(
        test.destinations
            .iter()
            .all(|dest| matched.iter().any(|event| event.destination == *dest)),
        "guest monitor did not report both fresh denials",
    )?;

    let started = Instant::now();
    loop {
        let fresh: Vec<IndependentAlert> = controller.request(Operation::IndependentAlerts)?;
        if fresh.iter().any(|alert| {
            !alert.insert_id.is_empty()
                && alert.timestamp >= attempted_at
                && alert.timestamp <= now() + CLOCK_TOLERANCE
                && alert.json_payload.disposition == "DENIED"
                && !previous_independent
                    .iter()
                    .any(|old| alert.insert_id == old.insert_id)
                && matched.iter().any(|event| {
                    event.destination.is_private()
                        && alert.json_payload.connection.dest_ip == event.destination
                        && alert.json_payload.connection.dest_port == event.port
                })
        }) {
            return Ok(());
        }
        require(
            started.elapsed() < ALERT_WAIT,
            "independent firewall denial was not observed",
        )?;
        thread::sleep(Duration::from_secs(2));
    }
}

fn check_controller_route(manifest: &Manifest) -> Result<()> {
    // The drill also enters here directly, before the owner receipt exists.
    if let Some(route) = &manifest.inference_vm {
        return disconnected::check_route(manifest, route);
    }
    let model = manifest.inputs.model.as_ref();
    if manifest.workload == Workload::PolicyComparison {
        return require(model.is_none(), "policy comparison cannot use a model");
    }
    require(
        matches!(
            model.map(|m| &m.inference),
            Some(Inference::LocalOpenWeight { .. })
        ),
        "range controller has no qualified external model proxy",
    )
}

fn require(condition: bool, message: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn now() -> DateTime<Utc> {
    SystemTime::now().into()
}

#[cfg(test)]
mod tests;
