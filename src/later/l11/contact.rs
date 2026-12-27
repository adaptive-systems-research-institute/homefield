use std::sync::Arc;

use serde_json::json;

use crate::{
    authority::canonical::document_hash,
    catalog::{Catalog, Recheck, SensingChecks},
    formats::{Document, FormatError, Kind},
    sensing::{Activity, Event, SensingSnapshot},
};

use super::inventory::registered;

pub const CONTACT_CLASS: &str = "decoy.contact";
pub const CONTACT_PRODUCER: &str = "rule:decoy-contact";
/// A draft for the owner to sign and activate through the policy loader.
pub const CONTACT_CLASS_PROPOSAL: &str = include_str!("contact-class.yaml");

pub(crate) fn findings(
    observation: &SensingSnapshot,
    catalog: &Catalog,
) -> Result<Vec<Document>, FormatError> {
    let mut findings = Vec::new();
    for (source, event) in observation.events() {
        let Activity::DecoyContact { asset } = &event.activity else {
            continue;
        };
        if !observation.decoy_contact_eligible(asset, source) {
            continue;
        }
        let finding = document(source, event, asset)?;
        if catalog
            .bind_finding(&finding, CONTACT_PRODUCER)
            .is_ok_and(|bound| bound.is_deterministic())
        {
            findings.push(finding);
        }
    }
    findings.sort_by(|a, b| a.value()["id"].as_str().cmp(&b.value()["id"].as_str()));
    findings.dedup();
    Ok(findings)
}

pub(crate) fn register(snapshot: &Arc<SensingSnapshot>, checks: &mut SensingChecks) {
    let snapshot = Arc::clone(snapshot);
    checks.register_finding(CONTACT_CLASS, CONTACT_PRODUCER, move |finding| {
        let value = finding.value();
        let asset = value["subject"].as_str().expect("validated subject");
        let Some(source) = snapshot.decoy_source(asset) else {
            return Recheck::NoAnswer;
        };
        if !snapshot.decoy_contact_eligible(asset, source) {
            return Recheck::NoAnswer;
        }
        if snapshot.events().any(|(id, event)| {
            id == source
                && matches!(&event.activity, Activity::DecoyContact { asset: target } if target == asset)
                && document(source, event, asset).is_ok_and(|observed| observed == *finding)
        }) {
            Recheck::Holds
        } else {
            // A telemetry batch supplies positive evidence. Omission does
            // not establish that this source covered the asset or interval.
            Recheck::NoAnswer
        }
    });
}

impl SensingSnapshot {
    fn decoy_contact_eligible(&self, asset: &str, source: &str) -> bool {
        self.decoy_source(asset) == Some(source)
            && self
                .current_inventory()
                .is_some_and(|(estate, at)| registered(estate, asset, at).is_ok())
            && self
                .sources()
                .get(source)
                .is_some_and(|status| status.fresh && status.read_error.is_none())
    }
}

fn document(source: &str, event: &Event, asset: &str) -> Result<Document, FormatError> {
    let hash = document_hash(&json!({ "class": CONTACT_CLASS, "source": source, "event": event }))
        .expect("the structured contact has only strings");
    Document::from_value(
        json!({
            "kind": "finding",
            "spec": "adf/0.1",
            "id": format!("decoy-contact-{}", &hash["sha256:".len()..]),
            "class": CONTACT_CLASS,
            "subject": asset,
            "assets": [asset],
            "property": null,
            "produced_by": CONTACT_PRODUCER,
            "sources": [source],
            "observed": event.observed,
            "evidence_ref": event.evidence,
        }),
        Kind::Finding,
    )
}
