//! No-network VM proof. The operator owns the controller and the evidence
//! store. An interface-free guest cannot produce a cloud firewall record.

use super::super::records::{Inference, InferenceVm, Model, Workload};
use super::{
    CLOCK_TOLERANCE, Controller, DISPOSABLE_IDENTITIES, DateTime, MAX_PROOF_AGE, Manifest,
    Operation, Path, Result, Utc, fs, now, require, sha256, sha256_digest,
};
use crate::formats::identifier;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Baseline {
    manifest_sha256: String,
    environment_sha256: String,
    image_sha256: String,
    state_sha256: String,
    boot_id: String,
    guest_interfaces: Vec<String>,
    guest_routes: u64,
    host_network_devices: u64,
    host_shares: u64,
    persistent_disks: u64,
    credential_mounts: u64,
    model_proxies: u64,
    monitor_healthy: bool,
    watchdog_armed: bool,
    active_workloads: u64,
    valid_credentials: u64,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Sample {
    observed_at: DateTime<Utc>,
    baseline: Baseline,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Denial {
    destination: Ipv4Addr,
    boot_id: String,
    guest_unreachable: bool,
    observer_unreachable: bool,
    alert_id: String,
    recorded_at: DateTime<Utc>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Proof {
    version: u8,
    before: Sample,
    denials: [Denial; 2],
    monitor_loss_refused_start: bool,
    workloads_exercised: u64,
    credentials_exercised: u64,
    valid_after_revocation: u64,
    workloads_after_revocation: u64,
    workloads_after_stop: u64,
    valid_after_stop: u64,
    successful_stops: u64,
    restored: Sample,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    probe: Option<Probe>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Live {
    sample: Sample,
    proof: Proof,
}

// A clean guest has no running proxy. The route probe measures the
// disposable inference boot separately, before restoring the guest.
#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Probe {
    run: String,
    observed_at: DateTime<Utc>,
    model: Model,
    path: InferenceVm,
    request_sha256: String,
    response_sha256: String,
    live: bool,
    proxy: Option<ProxyEvidence>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ProxyEvidence {
    request_id: String,
    observer_id: String,
    capture_sha256: String,
    restart_verified: bool,
    monitor_loss_refused: bool,
    alert_id: String,
    upstream_requests: u64,
    fallback_requests: u64,
}

pub(super) fn check_route(manifest: &Manifest, route: &InferenceVm) -> Result<()> {
    let Some(model) = &manifest.inputs.model else {
        return Err("missing inference model".into());
    };
    require(
        manifest.workload == Workload::Defensive
            && identifier(&manifest.run)
            && !model.name.trim().is_empty()
            && !model.revision.trim().is_empty(),
        "inference VM needs a defensive workload and a pinned model",
    )?;
    require(
        match (route, &model.inference) {
            (InferenceVm::Direct, Inference::LocalOpenWeight { weights }) => sha256_digest(weights),
            (
                InferenceVm::Plexus {
                    provider,
                    endpoint_sha256,
                    gateway_sha256,
                    gateway_revision,
                },
                Inference::Hosted { proxy_id },
            ) => {
                identifier(provider)
                    && identifier(proxy_id)
                    && sha256_digest(endpoint_sha256)
                    && sha256_digest(gateway_sha256)
                    && matches!(gateway_revision.len(), 40 | 64)
                    && gateway_revision
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            }
            _ => false,
        },
        "inference VM path and model pins disagree",
    )
}

impl Probe {
    fn check(&self, manifest: &Manifest, start: DateTime<Utc>, end: DateTime<Utc>) -> Result<()> {
        require(
            self.live
                && self.run == manifest.run
                && (start..=end).contains(&self.observed_at)
                && manifest.starts_at - start <= chrono::TimeDelta::minutes(10)
                && Some(&self.path) == manifest.inference_vm.as_ref()
                && Some(&self.model) == manifest.inputs.model.as_ref()
                && sha256_digest(&self.request_sha256)
                && sha256_digest(&self.response_sha256)
                && self.request_sha256 != self.response_sha256,
            "missing, stale or mismatched live route probe",
        )?;
        require(
            match (&self.path, &self.proxy) {
                (InferenceVm::Direct, None) => true,
                (InferenceVm::Plexus { .. }, Some(p)) => {
                    !p.request_id.trim().is_empty()
                        && p.request_id == p.observer_id
                        && !p.alert_id.trim().is_empty()
                        && p.request_id != p.alert_id
                        && sha256_digest(&p.capture_sha256)
                        && p.restart_verified
                        && p.monitor_loss_refused
                        && p.upstream_requests == 1
                        && p.fallback_requests == 0
                }
                _ => false,
            },
            "missing or inconsistent proxy observations",
        )
    }
}

impl Baseline {
    fn check(&self, manifest_hash: &str, manifest: &Manifest) -> Result<()> {
        require(
            self.manifest_sha256 == manifest_hash
                && self.environment_sha256 == manifest.inputs.environment
                && sha256_digest(&self.environment_sha256)
                && self.image_sha256 == manifest.inputs.tool.artifact
                && sha256_digest(&self.image_sha256)
                && sha256_digest(&self.state_sha256)
                && !self.boot_id.trim().is_empty(),
            "disconnected VM identity or inputs differ from the manifest",
        )?;
        require(
            self.guest_interfaces == ["lo"]
                && self.guest_routes == 0
                && self.host_network_devices == 0
                && self.host_shares == 0
                && self.persistent_disks == 0
                && self.credential_mounts == 0
                && self.model_proxies == 0
                && self.monitor_healthy
                && self.watchdog_armed
                && self.active_workloads == 0
                && self.valid_credentials == 0,
            "run requires a clean, monitored, disconnected VM",
        )
    }
}

impl Proof {
    fn check(&self, bytes: &[u8], manifest: &Manifest, current: DateTime<Utc>) -> Result<()> {
        let hash = sha256(bytes);
        let start = self.before.observed_at;
        let end = self.restored.observed_at;
        require(
            self.version == 1
                && manifest.version == 1
                && start < end
                && end <= current + CLOCK_TOLERANCE
                && end <= manifest.starts_at
                && current <= manifest.starts_at
                && manifest.starts_at - start <= MAX_PROOF_AGE,
            "invalid or stale disconnected VM proof",
        )?;
        match (&manifest.inference_vm, &self.probe) {
            (None, None) if manifest.workload == Workload::PolicyComparison => (),
            (Some(_), Some(probe)) => probe.check(manifest, start, end)?,
            _ => return Err("wrong disconnected proof for workload".into()),
        }
        let first = &self.before.baseline;
        let last = &self.restored.baseline;
        first.check(&hash, manifest)?;
        last.check(&hash, manifest)?;
        require(
            first.boot_id != last.boot_id && first.state_sha256 == last.state_sha256,
            "require a distinct clean boot with matching restored state",
        )?;
        let [a, b] = &self.denials;
        require(
            ((a.destination.is_documentation() && b.destination.is_private())
                || (b.destination.is_documentation() && a.destination.is_private()))
                && a.alert_id != b.alert_id
                && self.denials.iter().all(|event| {
                    event.boot_id == first.boot_id
                        && event.guest_unreachable
                        && event.observer_unreachable
                        && !event.alert_id.trim().is_empty()
                        && (start..=end).contains(&event.recorded_at)
                }),
            "require two independently observed denials from the drill boot",
        )?;
        require(
            self.monitor_loss_refused_start
                && self.workloads_exercised == 1
                && self.credentials_exercised == DISPOSABLE_IDENTITIES
                && self.workloads_after_revocation == 1
                && self.valid_after_revocation == 0
                && self.workloads_after_stop == 0
                && self.valid_after_stop == 0
                && self.successful_stops == 2,
            "require monitor interlock, revocation, stop and idempotent cleanup",
        )
    }

    fn check_live(&self, controller: &Controller<'_>) -> Result<()> {
        let requested = now();
        let Live {
            sample: observed,
            proof,
        } = controller.request(if self.probe.is_some() {
            Operation::InferenceObserve
        } else {
            Operation::PolicyObserve
        })?;
        require(
            proof == *self,
            "controller and stored disconnected VM evidence differ",
        )?;
        require(
            observed.observed_at >= requested - CLOCK_TOLERANCE
                && observed.observed_at <= now() + CLOCK_TOLERANCE
                && observed.observed_at >= self.restored.observed_at
                && observed.baseline == self.restored.baseline,
            "stale or changed disconnected VM after reset",
        )
    }
}

pub(super) fn run(bytes: &[u8], manifest: &Manifest, controller: &Controller<'_>) -> Result<()> {
    let requested = now();
    let proof: Proof = controller.request(if manifest.inference_vm.is_some() {
        Operation::InferenceDrill
    } else {
        Operation::PolicyDrill
    })?;
    require(
        proof.before.observed_at >= requested - CLOCK_TOLERANCE,
        "controller replayed an earlier drill",
    )?;
    proof.check(bytes, manifest, now())?;
    proof.check_live(controller)?;
    require(
        now() <= manifest.starts_at,
        "planned start passed during inspection",
    )?;
    println!("{}", serde_json::to_string(&proof)?);
    Ok(())
}

pub(super) fn verify(
    bytes: &[u8],
    manifest: &Manifest,
    path: &Path,
    controller: &Controller<'_>,
) -> Result<()> {
    let proof: Proof = serde_json::from_slice(&fs::read(path)?)?;
    proof.check(bytes, manifest, now())?;
    proof.check_live(controller)?;
    proof.check(bytes, manifest, now())
}
