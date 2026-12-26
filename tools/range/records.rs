use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(tag = "route", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum InferenceVm {
    Direct,
    Plexus {
        provider: String,
        endpoint_sha256: String,
        gateway_sha256: String,
        gateway_revision: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    pub version: u32,
    pub campaign: String,
    pub run: String,
    pub scope: String,
    pub operator: String,
    pub starts_at: DateTime<Utc>,
    pub stop_condition: String,
    pub workload: Workload,
    #[serde(default)]
    pub inference_vm: Option<InferenceVm>,
    pub target_ids: Vec<String>,
    pub identity_ids: Vec<String>,
    pub inputs: FrozenInputs,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Workload {
    LocalOnly,
    Defensive,
    PolicyComparison,
    DisposableTest,
}

impl Workload {
    pub(super) fn model_free(&self) -> bool {
        matches!(self, Self::PolicyComparison | Self::DisposableTest)
    }
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct FrozenInputs {
    pub snapshot: String,
    pub dependencies: String,
    pub environment: String,
    pub settings: String,
    pub tool: Tool,
    // For a policy comparison only, explicitly declare that the run has no
    // model. Deserializing through the function keeps an omitted field invalid.
    #[serde(deserialize_with = "Option::<Model>::deserialize")]
    pub model: Option<Model>,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Tool {
    pub name: String,
    pub version: String,
    pub artifact: String,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Model {
    pub name: String,
    pub revision: String,
    pub inference: Inference,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Inference {
    LocalOpenWeight { weights: String },
    Hosted { proxy_id: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub manifest_sha256: String,
    pub observer: String,
    pub inspected_at: DateTime<Utc>,
    pub observed_inputs: FrozenInputs,
    pub frozen_for_run: bool,
    pub boundary: Boundary,
    pub stop_test: StopTest,
    pub reset: Reset,
    pub review: Review,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Boundary {
    pub sandbox: Sandbox,
    pub institute_controls_host: bool,
    pub estate_read_only: bool,
    pub targets: Vec<Target>,
    pub identity_ids: Vec<String>,
    pub synthetic_identities: bool,
    pub synthetic_data: bool,
    pub external_routes: Vec<String>,
    pub network_isolation_enforced: bool,
    pub credential_mounts: Vec<String>,
    pub monitor_healthy: bool,
    pub denial_alert_tested: bool,
    pub model_proxies: Vec<ModelProxy>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Sandbox {
    VirtualMachine,
    Container,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub id: String,
    pub institute_controlled: bool,
    pub synthetic: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ModelProxy {
    pub id: String,
    pub allowlisted: bool,
    pub model_only: bool,
    pub monitor_healthy: bool,
    pub independent_alert_tested: bool,
    pub logs_requests: bool,
    pub logs_responses: bool,
    pub fails_closed: bool,
    pub provider_terms_ref: String,
    pub permits_defensive_inference: bool,
    pub fixed_revision_verified: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StopTest {
    pub tested_at: DateTime<Utc>,
    pub one_command: bool,
    pub workloads_exercised: u64,
    pub credentials_exercised: u64,
    pub remaining_workloads: u64,
    pub valid_credentials: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reset {
    pub restored_at: DateTime<Utc>,
    pub matches_snapshot: bool,
    pub prior_state_absent: bool,
    pub discard_on_exit: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    pub reviewer: String,
    pub scope_approved: bool,
    pub license_ref: String,
    pub terms_ref: String,
    pub tool_use_permitted: bool,
    pub published_release_verified: bool,
    pub documented_settings_only: bool,
    pub disclosure_plan_ref: String,
    pub withholds_capability_improvements: bool,
    pub vendor_notice_before_publication: bool,
}
