use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use serde_json::json;

use crate::{
    authority::canonical::document_hash,
    catalog::{Catalog, Recheck, SensingChecks},
    formats::{Document, FormatError, Kind, Value},
};

use super::{Activity, Event, SensingSnapshot};

pub const SHARED_STORE_CLASS: &str = "store.agent-exchange";
pub const SHARED_STORE_PRODUCER: &str = "rule:shared-store-exchange";

/// A proposal for the owner to sign and activate through the policy loader.
pub const SHARED_STORE_CLASS_PROPOSAL: &str = include_str!("shared-store-class.yaml");

impl SensingSnapshot {
    /// Return one finding per observed exchange. Identical records from
    /// multiple feeds preserve each source on the same finding. Replaying a
    /// record preserves its identifier, even when source coverage changes.
    pub fn findings(&self, catalog: &Catalog) -> Result<Vec<Document>, FormatError> {
        let mut matches: BTreeMap<&Event, BTreeSet<&str>> = BTreeMap::new();
        for (source, event) in self.events() {
            if let Activity::File { store, .. } = &event.activity
                && self
                    .watch
                    .get(store)
                    .is_some_and(|feeds| feeds.contains(source))
                && self.exchange(event) == Recheck::Holds
            {
                matches.entry(event).or_default().insert(source);
            }
        }
        let mut findings = Vec::new();
        for (event, sources) in matches {
            let Activity::File {
                store,
                writer,
                reader,
            } = &event.activity
            else {
                unreachable!("only file exchanges enter the match set");
            };
            let id = document_hash(&json!({ "class": SHARED_STORE_CLASS, "event": event }))
                .expect("exchange identity uses strings");
            let finding = Document::from_value(
                json!({
                    "kind": "finding",
                    "spec": "adf/0.1",
                    "id": format!("store-exchange-{}", &id["sha256:".len()..]),
                    "class": SHARED_STORE_CLASS,
                    "subject": store,
                    "assets": [store, writer, reader],
                    "property": null,
                    "produced_by": SHARED_STORE_PRODUCER,
                    "sources": sources,
                    "observed": event.observed,
                    "evidence_ref": event.evidence
                }),
                Kind::Finding,
            )?;
            if catalog
                .bind_finding(&finding, SHARED_STORE_PRODUCER)
                .is_ok_and(|bound| bound.is_deterministic())
            {
                findings.push(finding);
            }
        }
        #[cfg(feature = "l11")]
        findings.extend(crate::later::l11::contact::findings(self, catalog)?);
        Ok(findings)
    }

    /// Bind the detector to this pass's observation. Poll again and use the
    /// new snapshot for a later pass, including an approval pass.
    pub fn checks(self: &Arc<Self>) -> SensingChecks {
        let mut checks = SensingChecks::for_observation(self.at);
        let snapshot = Arc::clone(self);
        checks.register(SHARED_STORE_CLASS, SHARED_STORE_PRODUCER, move |subject| {
            snapshot.recheck(subject)
        });
        #[cfg(feature = "l11")]
        crate::later::l11::contact::register(self, &mut checks);
        checks
    }

    /// A complete observation with no qualifying event fails the check. A
    /// missing view of an assigned source or of required assets is no answer.
    pub fn recheck(&self, subject: &str) -> Recheck {
        let Some(feeds) = self.watch.get(subject) else {
            return Recheck::NoAnswer;
        };
        match self.shared_store(subject) {
            Some(true) => {}
            Some(false) => return Recheck::Fails,
            None => return Recheck::NoAnswer,
        }
        let mut answer = Recheck::Fails;
        for feed in feeds {
            let Some(export) = self
                .current
                .get(feed)
                .filter(|export| export.covered_stores.contains(subject))
            else {
                answer = Recheck::NoAnswer;
                continue;
            };
            for event in &export.events {
                if matches!(&event.activity, Activity::File { store, .. } if store == subject) {
                    match self.exchange(event) {
                        Recheck::Holds => return Recheck::Holds,
                        Recheck::NoAnswer => answer = Recheck::NoAnswer,
                        Recheck::Fails => {}
                    }
                }
            }
        }
        answer
    }

    fn shared_store(&self, subject: &str) -> Option<bool> {
        if !self.inventory_readable {
            return None;
        }
        let store = self.estate()?.asset(subject, self.at)?;
        if store.is_decoy() || store.attribute("type")?.as_str() != Some("store") {
            return Some(false);
        }
        store.shared_writable()
    }

    fn exchange(&self, event: &Event) -> Recheck {
        let Activity::File {
            store,
            writer,
            reader,
        } = &event.activity
        else {
            return Recheck::Fails;
        };
        if writer == reader {
            return Recheck::Fails;
        }
        match self.shared_store(store) {
            Some(true) => {}
            Some(false) => return Recheck::Fails,
            None => return Recheck::NoAnswer,
        }
        let is_agent = |id| {
            let asset = self.estate()?.asset(id, self.at)?;
            Some(asset.attribute("type").and_then(Value::as_str)? == "agent")
        };
        match (is_agent(writer), is_agent(reader)) {
            (Some(true), Some(true)) => Recheck::Holds,
            (Some(false), _) | (_, Some(false)) => Recheck::Fails,
            _ => Recheck::NoAnswer,
        }
    }
}
