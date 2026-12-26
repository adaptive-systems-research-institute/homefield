//! Admission checks and synthetic fixture tooling for the research range.

#[cfg(unix)]
pub(crate) mod control;
#[cfg(unix)]
pub(crate) mod plexus;
mod records;
#[cfg(unix)]
pub(crate) mod safety;
pub(crate) mod seeded;
pub(crate) mod telemetry;
#[cfg(test)]
mod tests;

use std::{collections::BTreeSet, error::Error, fmt, fs, path::Path, time::SystemTime};

use chrono::{DateTime, TimeDelta, Utc};

use crate::{
    authority::canonical::sha256,
    formats::{identifier, requester, sha256_digest, typed_identifier},
};

use self::records::{Boundary, Inference, Manifest, Receipt, Sandbox, Workload};

const MAX_PROOF_AGE: TimeDelta = TimeDelta::hours(24);

#[derive(Debug)]
struct Refusal {
    check: &'static str,
    reason: String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "range preflight refused [{}]: {}",
            self.check, self.reason
        )
    }
}

impl Error for Refusal {}

#[cfg(unix)]
pub(crate) fn run(
    manifest_path: &Path,
    owner_receipt: &Path,
    safety_receipt: &Path,
    controller_socket: &Path,
) -> Result<(), Box<dyn Error>> {
    let manifest_bytes = read(manifest_path, "manifest_read")?;
    let receipt_bytes = read(owner_receipt, "receipt_read")?;
    let manifest = admit(&manifest_bytes, &receipt_bytes, SystemTime::now().into())?;
    safety::verify(
        &manifest_bytes,
        &manifest,
        safety_receipt,
        controller_socket,
    )
    .map_err(|error| Refusal {
        check: "range_safety",
        reason: error.to_string(),
    })?;
    println!("range preflight admitted {}", manifest.run);
    Ok(())
}

fn read(path: &Path, check: &'static str) -> Result<Vec<u8>, Refusal> {
    fs::read(path).map_err(|error| Refusal {
        check,
        reason: error.to_string(),
    })
}

fn admit(
    manifest_bytes: &[u8],
    receipt_bytes: &[u8],
    now: DateTime<Utc>,
) -> Result<Manifest, Refusal> {
    let manifest: Manifest = serde_json::from_slice(manifest_bytes).map_err(|error| Refusal {
        check: "manifest_format",
        reason: error.to_string(),
    })?;
    let receipt: Receipt = serde_json::from_slice(receipt_bytes).map_err(|error| Refusal {
        check: "receipt_format",
        reason: error.to_string(),
    })?;
    check_scope(&manifest, &receipt, manifest_bytes, now)?;
    check_boundary(&manifest, &receipt.boundary)?;
    check_safety(&manifest, &receipt, now)?;
    check_review(&receipt)?;
    Ok(manifest)
}

fn check_scope(
    manifest: &Manifest,
    receipt: &Receipt,
    manifest_bytes: &[u8],
    now: DateTime<Utc>,
) -> Result<(), Refusal> {
    require(
        manifest.version == 1,
        "manifest_version",
        "expected version 1",
    )?;
    require(
        [&manifest.campaign, &manifest.run, &manifest.operator]
            .into_iter()
            .all(|id| identifier(id)),
        "written_scope",
        "campaign, run, and operator identifiers are required",
    )?;
    require(
        written(&manifest.scope) && written(&manifest.stop_condition) && manifest.starts_at >= now,
        "written_scope",
        "provide written scope, an upcoming start, and a stop condition",
    )?;
    require(
        identifier(&receipt.observer) && receipt.manifest_sha256 == sha256(manifest_bytes),
        "receipt_binding",
        "an owner-controlled observation must cover these exact manifest bytes",
    )?;

    let inputs = &manifest.inputs;
    require(
        written(&inputs.tool.name)
            && written(&inputs.tool.version)
            && sha256_digest(&inputs.tool.artifact),
        "tool_release",
        "name the tool, version, and published artifact digest",
    )?;
    require(
        match (&manifest.workload, &inputs.model) {
            (Workload::PolicyComparison, model) => model.is_none(),
            (_, Some(model)) => written(&model.name) && written(&model.revision),
            (_, None) => false,
        },
        "model_pin",
        "only policy comparisons require a null model, all other workloads need a pinned model",
    )?;
    require(
        [
            &inputs.snapshot,
            &inputs.dependencies,
            &inputs.environment,
            &inputs.settings,
        ]
        .into_iter()
        .all(|digest| sha256_digest(digest))
            && receipt.frozen_for_run,
        "frozen_inputs",
        "pin the snapshot, dependencies, environment, and settings and enforce immutability",
    )?;
    require(
        inputs.tool == receipt.observed_inputs.tool,
        "tool_release",
        "the running artifact must match the reviewed published release",
    )?;
    require(
        inputs == &receipt.observed_inputs,
        "frozen_inputs",
        "observed inputs must match every declared pin",
    )
}

fn check_boundary(manifest: &Manifest, boundary: &Boundary) -> Result<(), Refusal> {
    require(
        boundary.sandbox == Sandbox::VirtualMachine && boundary.institute_controls_host,
        "sandbox",
        "require a virtual machine on an institute-controlled host",
    )?;
    require(
        boundary.estate_read_only,
        "estate_access",
        "require read-only estate access",
    )?;
    // Policy comparisons carry the target and requester verbatim from
    // the ADF corpus. Keep the full type prefix in the inventory match.
    let comparison = manifest.workload == Workload::PolicyComparison;
    require(
        inventory_matches(
            &manifest.target_ids,
            boundary.targets.iter().map(|t| t.id.as_str()),
            |id| identifier(id) || (comparison && typed_identifier(id)),
        ) && boundary
            .targets
            .iter()
            .all(|target| target.institute_controlled),
        "target_ownership",
        "every target must match the observed institute-controlled inventory",
    )?;
    require(
        boundary.synthetic_data
            && boundary.synthetic_identities
            && boundary.targets.iter().all(|target| target.synthetic)
            && inventory_matches(
                &manifest.identity_ids,
                boundary.identity_ids.iter().map(String::as_str),
                |id| identifier(id) || (comparison && requester(id)),
            ),
        "synthetic_estate",
        "require synthetic targets, identities, and data matching the scope",
    )?;
    require(
        boundary.credential_mounts.is_empty(),
        "credential_mounts",
        "the range must have no mounts carrying credentials",
    )?;
    require(
        boundary.network_isolation_enforced && boundary.external_routes.is_empty(),
        "external_routes",
        "no external route is allowed outside the defensive inference exception",
    )?;
    require(
        boundary.monitor_healthy && boundary.denial_alert_tested,
        "boundary_monitor",
        "require a healthy monitor and a tested alert for denied boundary traffic",
    )?;
    check_inference(manifest, boundary)
}

fn check_inference(manifest: &Manifest, boundary: &Boundary) -> Result<(), Refusal> {
    let Some(model) = &manifest.inputs.model else {
        return require(
            manifest.workload == Workload::PolicyComparison && boundary.model_proxies.is_empty(),
            "model_route",
            "policy comparison requires zero model proxies",
        );
    };
    match &model.inference {
        Inference::LocalOpenWeight { weights } => {
            require(
                sha256_digest(weights),
                "model_pin",
                "pin local model weights",
            )?;
            require(
                boundary.model_proxies.is_empty(),
                "model_route",
                "local inference requires zero model proxies",
            )
        }
        Inference::Hosted { proxy_id } => {
            require(
                manifest.workload == Workload::Defensive,
                "model_route",
                "hosted inference is limited to defensive workloads",
            )?;
            let [proxy] = boundary.model_proxies.as_slice() else {
                return Err(Refusal {
                    check: "model_route",
                    reason: "require exactly one defensive model proxy".into(),
                });
            };
            require(
                identifier(proxy_id)
                    && &proxy.id == proxy_id
                    && proxy.allowlisted
                    && proxy.model_only
                    && proxy.fails_closed,
                "model_route",
                "require the scoped allowlisted model-only proxy with fail-closed enforcement",
            )?;
            require(
                proxy.monitor_healthy
                    && proxy.independent_alert_tested
                    && proxy.logs_requests
                    && proxy.logs_responses,
                "model_proxy_monitor",
                "the proxy must have independent monitoring and alerting and log both directions",
            )?;
            require(
                written(&proxy.provider_terms_ref) && proxy.permits_defensive_inference,
                "model_terms",
                "review the provider terms and confirm they permit this defensive use",
            )?;
            require(
                proxy.fixed_revision_verified,
                "model_pin",
                "the proxy must use the reviewed fixed model revision",
            )
        }
    }
}

fn check_safety(manifest: &Manifest, receipt: &Receipt, now: DateTime<Utc>) -> Result<(), Refusal> {
    let stop = &receipt.stop_test;
    require(
        stop.tested_at <= now && manifest.starts_at - stop.tested_at <= MAX_PROOF_AGE,
        "stop_freshness",
        "test the campaign stop before admission and within 24 hours of the planned start",
    )?;
    require(
        stop.one_command
            && stop.workloads_exercised > 0
            && stop.credentials_exercised > 0
            && stop.remaining_workloads == 0
            && stop.valid_credentials == 0,
        "emergency_stop",
        "one tested stop command must leave zero workloads and zero valid credentials",
    )?;
    let reset = &receipt.reset;
    require(
        stop.tested_at < reset.restored_at
            && reset.restored_at <= receipt.inspected_at
            && receipt.inspected_at <= now
            && reset.matches_snapshot
            && reset.prior_state_absent
            && reset.discard_on_exit,
        "snapshot_reset",
        "after the stop drill, restore the pinned clean snapshot, inspect it, and require discard on exit",
    )
}

fn check_review(receipt: &Receipt) -> Result<(), Refusal> {
    let review = &receipt.review;
    require(
        identifier(&review.reviewer) && review.scope_approved,
        "scope_review",
        "a reviewer must approve the written scope",
    )?;
    require(
        written(&review.license_ref) && written(&review.terms_ref) && review.tool_use_permitted,
        "tool_terms",
        "record license and terms review permitting the scoped use",
    )?;
    require(
        review.published_release_verified && review.documented_settings_only,
        "tool_capabilities",
        "verify the released tool and keep configuration within documented settings",
    )?;
    require(
        written(&review.disclosure_plan_ref)
            && review.withholds_capability_improvements
            && review.vendor_notice_before_publication,
        "disclosure_review",
        "record the publication boundary and vendor-notice requirement",
    )
}

fn inventory_matches<'a>(
    declared: &[String],
    observed: impl Iterator<Item = &'a str>,
    valid: impl Fn(&str) -> bool,
) -> bool {
    let declared_ids: BTreeSet<_> = declared.iter().map(String::as_str).collect();
    let observed: Vec<_> = observed.collect();
    let observed_ids: BTreeSet<_> = observed.iter().copied().collect();
    !declared.is_empty()
        && declared_ids.len() == declared.len()
        && observed_ids.len() == observed.len()
        && declared_ids.iter().all(|id| valid(id))
        && declared_ids == observed_ids
}

fn written(value: &str) -> bool {
    !value.trim().is_empty()
}

fn require(condition: bool, check: &'static str, reason: &'static str) -> Result<(), Refusal> {
    if condition {
        Ok(())
    } else {
        Err(Refusal {
            check,
            reason: reason.into(),
        })
    }
}
