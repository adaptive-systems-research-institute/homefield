use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Network,
    Host,
    Identity,
    Framework,
    ModelCalls,
}

pub const ROADMAP_SOURCES: [Source; 5] = [
    Source::Network,
    Source::Host,
    Source::Identity,
    Source::Framework,
    Source::ModelCalls,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    FlowClosed,
    ProcessExited,
    AuthorizationDenied,
    RequestClosed,
    ModelCallCompleted,
    OrchestratorAssigned,
    BoardPublished,
    EnvironmentPublished,
    AssignmentAccepted,
    BoardAcknowledged,
    EnvironmentAcknowledged,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Coordination {
    Orchestrator,
    SharedBoard,
    Environment,
}

impl EventKind {
    pub fn source(self) -> Source {
        match self {
            Self::FlowClosed => Source::Network,
            Self::ProcessExited | Self::EnvironmentPublished | Self::EnvironmentAcknowledged => {
                Source::Host
            }
            Self::AuthorizationDenied => Source::Identity,
            Self::ModelCallCompleted => Source::ModelCalls,
            _ => Source::Framework,
        }
    }

    pub fn coordination_with(self, next: Self) -> Option<Coordination> {
        match (self, next) {
            (Self::OrchestratorAssigned, Self::AssignmentAccepted) => {
                Some(Coordination::Orchestrator)
            }
            (Self::BoardPublished, Self::BoardAcknowledged) => Some(Coordination::SharedBoard),
            (Self::EnvironmentPublished, Self::EnvironmentAcknowledged) => {
                Some(Coordination::Environment)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub first: EventKind,
    pub then: EventKind,
    pub within_ms: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub id: String,
    pub definition: String,
    pub limits: String,
    pub rule: Rule,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema_version: u32,
    pub behaviors: Vec<Definition>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    Synthetic,
    Measured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    OneProject,
    ModelsAndSettings,
    AdditionalProjects,
    ReleaseDrift,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Arm {
    Observed,
    LegitimateTwin,
    Unlabeled,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cohort {
    pub project: String,
    pub version: String,
    pub model: String,
    pub setting: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub schema_version: u32,
    pub provenance: Provenance,
    pub stage: Stage,
    pub runs: Vec<Run>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub id: String,
    pub pair: Option<String>,
    pub arm: Arm,
    pub cohort: Cohort,
    pub clock: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub coverage: Vec<Coverage>,
    pub events: Vec<Event>,
    pub costs: Costs,
    pub assessments: Vec<Assessment>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub source: Source,
    pub artifact: String,
    pub clock: String,
    pub start_ms: u64,
    pub end_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: String,
    pub at_ms: u64,
    pub kind: EventKind,
    pub actor: String,
    pub correlation: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Costs {
    pub trace: Usage,
    pub assessment: Usage,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub tokens: Option<u64>,
    pub usd_micros: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Present,
    Absent,
    Unknown,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Judgment {
    pub producer: String,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub reviewer: String,
    pub verdict: Verdict,
    pub evidence_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub behavior: String,
    pub decision_model: Option<Judgment>,
    pub independent_llm: Option<Judgment>,
    pub review: Option<Review>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipts {
    pub schema_version: u32,
    pub bundle_digest: String,
    pub catalog_digest: String,
    pub runs: Vec<RunReceipt>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunReceipt {
    pub run: String,
    pub scope_receipt: String,
    pub range_receipt: String,
}
