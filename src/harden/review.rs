use std::{cell::OnceCell, io};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    authority::{
        canonical::{document_hash, request_hash},
        store::{AuthorityStore, PolicyRequest, policy_time},
    },
    estate::snapshot::Snapshot,
    formats::{Document, FormatError, Kind, Problem},
    gate::{
        decide::{RequestInput, RuntimeSnapshot},
        facts::FactSchema,
    },
    ledger::{Attribution, GateRequest, timestamp},
};

use super::{Artifact, Prepared, Registry, invalid};

/// Current local intake and gate inputs. Read the configuration again on each
/// pass. The observer uses a read-only adapter and does not start the service.
pub struct ReviewContext<'a> {
    pub schema: &'a FactSchema,
    pub now: DateTime<Utc>,
    pub runtime: RuntimeSnapshot<'a>,
    pub attribution: &'a Attribution<'a>,
    pub current: &'a str,
    pub observe: &'a dyn Fn(&str) -> io::Result<Snapshot>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Routing {
    OwnerReview,
    Advice,
    Withheld,
}

/// Present the gate decision, scoped diff, original state, check results and
/// separately graded inverse together. Only the owner's external key answers
/// the request.
#[derive(Debug, Serialize)]
pub struct ReviewBundle<'a> {
    pub routing: Routing,
    asset: &'a str,
    decision_hash: String,
    decision: Value,
    undo_preview: Value,
    preparation: &'a Artifact,
    action_version: String,
    undo_version: String,
}

#[derive(Debug, Serialize)]
pub struct Handoff {
    asset: String,
    request_hash: String,
    reviewed_decision_hash: String,
    decision_hash: String,
    valid_until: DateTime<Utc>,
}

impl Handoff {
    pub fn request_hash(&self) -> &str {
        &self.request_hash
    }

    pub fn decision_hash(&self) -> &str {
        &self.decision_hash
    }
}

/// Bytes for the future dispatch path. The broker still has to verify current
/// authority, the resolved target and its one-effect admission before use.
#[derive(Debug)]
pub struct VerifiedChange {
    pub target: String,
    pub after: String,
    pub undo: String,
}

impl Registry {
    pub fn review<'a>(
        &self,
        prepared: &'a Prepared,
        store: &mut AuthorityStore,
        context: ReviewContext<'_>,
        undo_hourly_count: Option<u64>,
    ) -> io::Result<ReviewBundle<'a>> {
        let context = ReviewContext {
            now: policy_time(context.now),
            ..context
        };
        self.verify(prepared, context.current)?;
        let (action_version, undo_version) = versions(store, &prepared.artifact)?;
        let undo = request(prepared, true, &context);
        let after = OnceCell::new();
        let policy = store.compile_shadow(context.schema, context.now, &[]);
        let undo_preview = store.record_shadow(
            GateRequest {
                now: context.now,
                policy: match policy {
                    Ok(ref policy) => Ok(policy),
                    Err(error) => Err(error),
                },
                request: RequestInput::Decoded(&undo),
                runtime: RuntimeSnapshot {
                    hourly_count: undo_hourly_count,
                    ..context.runtime
                },
                asking: None,
            },
            context.attribution,
            || {
                read_snapshot(&after, || {
                    snapshot(prepared, &prepared.artifact.after, &context)
                })
            },
            |_| None,
            None,
        )?;
        let record = decide(prepared, store, context, None)?;
        let decision = &record.value()["document"];
        let routing = match (decision["autonomy"].as_str(), decision["outcome"].as_str()) {
            (Some("A1"), Some("require_approval")) => Routing::OwnerReview,
            (Some("A0"), Some("advise")) => Routing::Advice,
            _ => Routing::Withheld,
        };
        Ok(ReviewBundle {
            routing,
            asset: prepared.asset_id(),
            decision_hash: record.value()["decision"]
                .as_str()
                .expect("decision hash")
                .into(),
            decision: decision.clone(),
            undo_preview: undo_preview.value()["document"].clone(),
            preparation: &prepared.artifact,
            action_version,
            undo_version,
        })
    }

    /// Replay through the authority store, which reads signed answers from
    /// its ledger and checks them against the current authority and request.
    pub fn finish_review(
        &self,
        prepared: &Prepared,
        bundle: &ReviewBundle<'_>,
        store: &mut AuthorityStore,
        context: ReviewContext<'_>,
    ) -> io::Result<Option<Handoff>> {
        self.verify(prepared, context.current)?;
        let (action_version, undo_version) = versions(store, &prepared.artifact)?;
        let request_hash = request_hash(&request(prepared, false, &context)).map_err(invalid)?;
        if bundle.routing != Routing::OwnerReview
            || bundle.asset != prepared.asset_id()
            || bundle.decision["request_hash"] != request_hash
            || bundle.action_version != action_version
            || bundle.undo_version != undo_version
        {
            return Err(invalid("prepared change requires a fresh owner review"));
        }
        // The authority store validates the asking decision hash, the quorum
        // and the current signatures. A second pass consumes that ask.
        let record = decide(prepared, store, context, Some(&bundle.decision_hash))?;
        let decision = &record.value()["document"];
        if decision["outcome"] != "allow"
            || decision["autonomy"] != "A1"
            || decision["request_hash"] != request_hash
            || !decision["approvals"]
                .as_array()
                .is_some_and(|approvals| !approvals.is_empty())
        {
            return Ok(None);
        }
        Ok(Some(Handoff {
            asset: bundle.asset.into(),
            request_hash,
            reviewed_decision_hash: bundle.decision_hash.clone(),
            decision_hash: record.value()["decision"]
                .as_str()
                .expect("decision hash")
                .into(),
            valid_until: serde_json::from_value(decision["valid_until"].clone())?,
        }))
    }

    /// Recheck the registered bytes and the current target baseline before
    /// handing exact replacement and rollback bytes to dispatch.
    pub fn verified_change(
        &self,
        handoff: &Handoff,
        current: &str,
        now: DateTime<Utc>,
    ) -> io::Result<VerifiedChange> {
        if now >= handoff.valid_until {
            return Err(invalid("handoff has expired"));
        }
        let artifact: Artifact = serde_json::from_slice(&self.read_artifact(&handoff.asset)?)?;
        artifact.require_baseline(current)?;
        Ok(VerifiedChange {
            target: artifact.task.finding.subject,
            after: artifact.after,
            undo: artifact.before,
        })
    }
}

fn versions(store: &AuthorityStore, artifact: &Artifact) -> io::Result<(String, String)> {
    let finding = &artifact.task.finding;
    let property = store
        .version(Kind::Property, &finding.property)
        .ok_or_else(|| invalid("the original property is not active"))?;
    if document_hash(property.value()).map_err(invalid)? != finding.version {
        return Err(invalid("the property changed since preparation"));
    }
    let action = |id| {
        let action = store
            .version(Kind::ActionType, id)
            .ok_or_else(|| invalid("Harden action is absent from the catalog"))?
            .value();
        if action["arguments"] != json!({"artifact": "asset"})
            || action["function"] != "harden"
            || action["changes_state"] != true
        {
            return Err(invalid(
                "expected a Harden action with a typed artifact argument",
            ));
        }
        Ok(action)
    };
    let repair = action(&artifact.diff.action_type)?;
    let undo = action(&artifact.diff.undo_type)?;
    if artifact.diff.action_type == artifact.diff.undo_type
        || repair["reversibility"]["undo"] != artifact.diff.undo_type
        || repair["target"] != undo["target"]
    {
        return Err(invalid("undo does not match the catalog's inverse"));
    }
    Ok((
        document_hash(repair).map_err(invalid)?,
        document_hash(undo).map_err(invalid)?,
    ))
}

fn request(prepared: &Prepared, undo: bool, context: &ReviewContext<'_>) -> Value {
    let artifact = &prepared.artifact;
    let finding = &artifact.task.finding;
    let findings = if undo {
        vec![]
    } else {
        vec![finding.document().expect("tested property finding").value()["id"].clone()]
    };
    json!({
        "kind": "action_request", "spec": "adf/0.1",
        "action_type": if undo { &artifact.diff.undo_type } else { &artifact.diff.action_type },
        "target": finding.subject,
        "arguments": {"artifact": prepared.asset_id()},
        "findings": findings,
        "requested_by": context.attribution.agent,
        "requested": timestamp(context.now),
    })
}

fn snapshot(
    prepared: &Prepared,
    config: &str,
    context: &ReviewContext<'_>,
) -> io::Result<Snapshot> {
    let mut observed = (context.observe)(config)?;
    observed.register_asset(Document::from_value(json!({
        "kind": "asset", "spec": "adf/0.1", "id": prepared.asset_id(), "type": "data",
        "owner": prepared.artifact.task.finding.owner, "criticality": 0,
            "depends_on": [], "dependents": [], "reachable_by": [], "tags": [],
            "shared_writable": false, "facts": [],
        "source": "source:harden-registry", "confirmed": timestamp(context.now), "fresh_for": "1h",
    }), Kind::Asset).map_err(invalid)?).map_err(invalid)?;
    Ok(observed)
}

fn decide(
    prepared: &Prepared,
    store: &mut AuthorityStore,
    context: ReviewContext<'_>,
    asking: Option<&str>,
) -> io::Result<Document> {
    let request = request(prepared, false, &context);
    let finding = prepared.artifact.task.finding.document().map_err(invalid)?;
    let producer = finding.value()["produced_by"]
        .as_str()
        .expect("property producer");
    // Use the gate's normal lazy estate access after policy, request and pause.
    let observed = OnceCell::new();
    store.decide(
        context.schema,
        PolicyRequest {
            now: context.now,
            request: RequestInput::Decoded(&request),
            runtime: RuntimeSnapshot { ..context.runtime },
            asking,
        },
        context.attribution,
        || read_snapshot(&observed, || snapshot(prepared, context.current, &context)),
        |id| (finding.value()["id"] == id).then_some((&finding, producer)),
    )
}

fn read_snapshot(
    observed: &OnceCell<io::Result<Snapshot>>,
    observe: impl FnOnce() -> io::Result<Snapshot>,
) -> Result<Option<&Snapshot>, FormatError> {
    observed
        .get_or_init(observe)
        .as_ref()
        .map(Some)
        .map_err(|error| {
            FormatError::new(Some(Kind::Asset), "", Problem::Invalid, error.to_string())
        })
}
