use std::{collections::BTreeMap, io};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    authority::{
        canonical::{document_hash, request_hash, sha256},
        store::AuthorityStore,
    },
    estate::snapshot::Snapshot,
    formats::{Document, Kind, Value},
    gate::{
        decide::{RequestInput, RuntimeSnapshot},
        facts::FactSchema,
    },
    ledger::GateRequest,
    properties::{self, AssetResult, CheckResult, Report},
};

use super::{Cost, Evaluation, Harness, invalid};

/// The broader consumer verifies the exact bytes (artifact) or the B.4 hash
/// (policy). A policy's external signatures can be added after the shadow run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Candidate {
    Policy(String),
    Artifact(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageInput {
    target: String,
    harness: Harness,
    candidate: Draft,
    trials: Vec<Trial>,
    #[serde(default)]
    shadow_findings: bool,
    owner_property: Option<PropertyOutcome>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Draft {
    Policy(Value),
    Artifact(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    request: Value,
    owner_outcome: Outcome,
    cost: Cost,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Allow,
    RequireApproval,
    Advise,
    Refuse,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PropertyOutcome {
    Passed,
    Violated,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PropertyComparison {
    owner_outcome: PropertyOutcome,
    report: Report,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Run {
    first_sequence: usize,
    target: String,
    observed: DateTime<Utc>,
    baseline: String,
    policy_digest: String,
    harness: Harness,
    candidate: Candidate,
    trials: Vec<Expected>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    property: Option<PropertyComparison>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    request_hash: String,
    owner_outcome: Outcome,
    cost: Cost,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageReport {
    run: Run,
    decisions: Vec<String>,
}

impl StageInput {
    pub(crate) fn uses_shadow_findings(&self) -> bool {
        self.shadow_findings
    }

    pub fn record<'a>(
        self,
        authority: &mut AuthorityStore,
        schema: &FactSchema,
        now: DateTime<Utc>,
        observed: DateTime<Utc>,
        snapshot: &'a Snapshot,
        mut read_finding: impl FnMut(&str) -> Option<(&'a Document, &'a str)>,
    ) -> io::Result<StageReport> {
        if self.trials.is_empty() || snapshot.asset(&self.target, now).is_none() {
            return Err(invalid("a shadow stage needs trials on one mapped asset"));
        }
        let (candidate, proposal) = match self.candidate {
            Draft::Policy(value) => {
                let document =
                    crate::formats::parse_document(&value.to_string()).map_err(invalid)?;
                (
                    Candidate::Policy(document_hash(document.value()).map_err(invalid)?),
                    Some(document),
                )
            }
            Draft::Artifact(digest) if crate::formats::sha256_digest(&digest) => {
                (Candidate::Artifact(digest), None)
            }
            Draft::Artifact(_) => return Err(invalid("expected an artifact SHA-256 digest")),
        };
        if let Some(document) = &proposal
            && document.kind() == Kind::ActionType
            && !self
                .trials
                .iter()
                .any(|trial| trial.request["action_type"] == document.value()["id"])
        {
            return Err(invalid("the stage must exercise the proposed action type"));
        }
        let expected = self
            .trials
            .iter()
            .map(|trial| {
                Document::from_value(trial.request.clone(), Kind::ActionRequest)
                    .map_err(invalid)?;
                if trial.request["target"] != self.target {
                    return Err(invalid("stage request is outside the selected asset"));
                }
                if trial.request["findings"]
                    .as_array()
                    .expect("validated finding IDs")
                    .iter()
                    .any(|id| read_finding(id.as_str().expect("finding ID")).is_none())
                {
                    return Err(invalid("a cited stage finding is unavailable"));
                }
                Ok(Expected {
                    request_hash: request_hash(&trial.request).map_err(invalid)?,
                    owner_outcome: trial.owner_outcome,
                    cost: trial.cost,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let proposals: Vec<_> = proposal.iter().collect();
        let policy = authority
            .compile_shadow(schema, now, &proposals)
            .map_err(|error| invalid(error.reason()))?;
        let property = match (
            proposal.as_ref().filter(|doc| doc.kind() == Kind::Property),
            self.owner_property,
        ) {
            (Some(doc), Some(owner_outcome)) => Some(PropertyComparison {
                owner_outcome,
                report: properties::preview_asset(
                    policy.catalog(),
                    schema,
                    snapshot,
                    doc,
                    &self.target,
                    now,
                )?,
            }),
            (None, None) => None,
            _ => {
                return Err(invalid(
                    "only a property stage requires an owner_property outcome",
                ));
            }
        };
        if let Some(class) = proposal
            .as_ref()
            .filter(|doc| doc.kind() == Kind::FindingClass)
            && !self.trials.iter().any(|trial| {
                trial.request["findings"]
                    .as_array()
                    .expect("validated finding IDs")
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|id| {
                        read_finding(id).is_some_and(|(finding, producer)| {
                            finding.value()["class"] == class.value()["id"]
                                && policy.catalog().bind_finding(finding, producer).is_ok_and(
                                    |bound| bound.counts_for(&self.target, Some(&self.target)),
                                )
                        })
                    })
            })
        {
            return Err(invalid(
                "the stage must cite a finding from the proposed class on its target",
            ));
        }
        for trial in &self.trials {
            if let Some(action) = trial.request["action_type"]
                .as_str()
                .and_then(|id| policy.catalog().action(id))
                && action.document().value()["arguments"]
                    .as_object()
                    .expect("validated action arguments")
                    .iter()
                    .any(|(name, kind)| {
                        kind == "asset" && trial.request["arguments"][name] != self.target
                    })
            {
                // B.3's reach count excludes assets passed as arguments.
                return Err(invalid("a stage request names an asset outside its scope"));
            }
        }
        let run = Run {
            first_sequence: authority.records().len() + 1,
            target: self.target,
            observed,
            baseline: authority
                .policy_digest(now)
                .map_err(|error| invalid(error.reason()))?,
            policy_digest: policy.policy_digest().to_owned(),
            harness: self.harness,
            candidate,
            trials: expected,
            property,
        };
        let reference = run.reference()?;
        let mut evaluation = Evaluation::default();
        let mut decisions = Vec::with_capacity(self.trials.len());
        let rechecks = BTreeMap::new();
        for trial in &self.trials {
            let record = evaluation.decide(
                authority,
                GateRequest {
                    now,
                    policy: Ok(&policy),
                    request: RequestInput::Decoded(&trial.request),
                    runtime: RuntimeSnapshot {
                        pause: Some(false),
                        hourly_count: None,
                        ledger_writable: true,
                        rechecks: &rechecks,
                    },
                    asking: None,
                },
                &run.harness.attribution(trial.cost),
                || Ok(Some(snapshot)),
                &mut read_finding,
                Some(&reference),
            )?;
            decisions.push(
                record.value()["decision"]
                    .as_str()
                    .expect("decision hash")
                    .to_owned(),
            );
        }
        Ok(StageReport { run, decisions })
    }
}

impl Run {
    fn reference(&self) -> io::Result<String> {
        Ok(format!(
            "Shadow stage {}",
            document_hash(&json!(self)).map_err(invalid)?
        ))
    }
}

impl StageReport {
    /// Join every comparison to a signed ledger record from this exact run.
    /// The export omits the source request documents and all raw settings.
    pub fn comparison(&self, authority: &AuthorityStore) -> io::Result<Value> {
        let reference = self.run.reference()?;
        if self.decisions.is_empty() || self.decisions.len() != self.run.trials.len() {
            return Err(invalid("incomplete shadow stage"));
        }
        let start = self
            .run
            .first_sequence
            .checked_sub(1)
            .ok_or_else(|| invalid("invalid stage sequence"))?;
        let records = authority.records().get(start..).unwrap_or_default();
        if records.len() < self.decisions.len() {
            return Err(invalid("stage decisions are missing from the ledger"));
        }
        let mut comparisons = Vec::with_capacity(self.decisions.len());
        let mut passed = self.run.property.as_ref().is_none_or(|property| {
            matches!(
                (
                    property.owner_outcome,
                    property.report.assets.get(&self.run.target)
                ),
                (
                    PropertyOutcome::Passed,
                    Some(AssetResult::Checked(CheckResult::Passed))
                ) | (
                    PropertyOutcome::Violated,
                    Some(AssetResult::Checked(CheckResult::Failed))
                )
            )
        });
        for ((hash, trial), record) in self.decisions.iter().zip(&self.run.trials).zip(records) {
            let record = record.value();
            let decision = &record["document"];
            if record["event"] != "decided"
                || record["decision"] != hash.as_str()
                || decision["shadow"] != true
                || decision["request_hash"] != trial.request_hash
                || decision["policy_digest"] != self.run.policy_digest
                || decision["target"] != self.run.target
                || record["agent"]["id"] != self.run.harness.agent
                || record["agent"]["model"] != self.run.harness.model
                || record["agent"]["harness"] != self.run.harness.harness
                || record["agent"]["settings_digest"] != self.run.harness.settings_digest
                || record["cost"] != json!(trial.cost)
                || !decision["reasons"].as_array().is_some_and(|reasons| {
                    reasons.iter().any(|reason| reason == reference.as_str())
                })
            {
                return Err(invalid(
                    "a stage decision does not match its signed evidence",
                ));
            }
            let in_scope = decision["computed"]["target"] == self.run.target
                && decision["computed"]["reach"]["count"] == 1;
            let agrees = decision["outcome"] == json!(trial.owner_outcome);
            passed &= in_scope && agrees;
            comparisons.push(json!({
                "decision": hash,
                "request_hash": trial.request_hash,
                "owner_outcome": trial.owner_outcome,
                "shadow_outcome": decision["outcome"],
                "decided": decision["decided"],
                "cost": record["cost"],
                "within_scope": in_scope,
                "agrees": agrees,
            }));
        }
        Ok(
            json!({"run": reference, "target": self.run.target, "observed": self.run.observed,
            "candidate": self.run.candidate, "harness": self.run.harness, "comparisons": comparisons,
            "property": self.run.property,
            "passed": passed}),
        )
    }

    /// Gate wider use at the current baseline. Approval and policy signatures
    /// must still be checked by the consumer.
    pub fn require_policy(
        &self,
        authority: &AuthorityStore,
        now: DateTime<Utc>,
        document: &Document,
    ) -> io::Result<()> {
        let digest = document_hash(document.value()).map_err(invalid)?;
        if document.kind() == Kind::Property
            && !self
                .run
                .property
                .as_ref()
                .is_some_and(|property| property.report.version == digest)
        {
            return Err(invalid("the stage did not evaluate this property version"));
        }
        self.require(authority, now, &Candidate::Policy(digest), None)
    }

    pub fn require(
        &self,
        authority: &AuthorityStore,
        now: DateTime<Utc>,
        candidate: &Candidate,
        harness: Option<&Harness>,
    ) -> io::Result<()> {
        if self.run.candidate != *candidate
            || harness.is_some_and(|harness| self.run.harness != *harness)
        {
            return Err(invalid(
                "shadow stage covers a different candidate or harness",
            ));
        }
        let baseline = authority
            .policy_digest(now)
            .map_err(|error| invalid(error.reason()))?;
        if baseline != self.run.baseline {
            return Err(invalid("policy in force changed since the shadow stage"));
        }
        if self.comparison(authority)?["passed"] != true {
            return Err(invalid(
                "shadow stage did not pass the scoped owner comparison",
            ));
        }
        Ok(())
    }
}

impl Candidate {
    pub fn artifact(bytes: &[u8]) -> Self {
        Self::Artifact(sha256(bytes))
    }
}
