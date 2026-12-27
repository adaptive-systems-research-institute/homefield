//! L9 disposition contracts and the active finding view.

mod local;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    authority::canonical::{CanonicalError, canonical_document},
    formats::Document,
    ledger::{end_stops_action, timestamp},
};

pub use local::LocalDispositions;

pub(crate) const CLOSE: &str = "close_finding";
pub(crate) const SUPPRESS: &str = "suppress_detection";
pub(crate) const ALLOW: &str = "add_allow_list_entry";
pub(crate) const REMOVE: &str = "remove_disposition";
pub(crate) const ACTIVE_FACT: &str = "disposition_active";

pub(crate) fn is_disposition(verb: &Value) -> bool {
    matches!(verb.as_str(), Some(CLOSE | SUPPRESS | ALLOW))
}

pub(crate) fn validate_action(
    action: &Map<String, Value>,
) -> Result<(), (&'static str, &'static str)> {
    let verb = action["verb"].as_str().expect("validated verb");
    if matches!(verb, SUPPRESS | ALLOW) {
        if crate::gate::regret::duration_seconds(
            action["lease"].as_str().expect("validated duration"),
        )
        .is_none_or(|seconds| seconds == 0u32.into() || seconds > (i64::MAX as u64 / 1000).into())
        {
            return Err((
                "lease",
                "a disposition exception requires a positive finite lease",
            ));
        }
        if action.get("keeps_expiry") != Some(&Value::Bool(true)) {
            return Err(("keeps_expiry", "a disposition exception retains its expiry"));
        }
        if action["reversibility"]["undo"].is_null() {
            return Err((
                "reversibility",
                "a disposition exception requires an inverse",
            ));
        }
    } else if action.contains_key("keeps_expiry") {
        return Err((
            "keeps_expiry",
            "expected a suppression or allow-list action",
        ));
    }
    if action.contains_key("closes") && verb != CLOSE {
        return Err(("closes", "expected a closing action"));
    }
    if is_disposition(&action["verb"]) || verb == REMOVE {
        if action["changes_state"] != true
            || !action["arguments"].as_object().is_some_and(Map::is_empty)
        {
            return Err((
                "arguments",
                "a local disposition changes state using its finding citation",
            ));
        }
        if action["on_adf_failure"] != "hold" {
            return Err((
                "on_adf_failure",
                "local disposition records persist on restart",
            ));
        }
        let condition = if verb == REMOVE {
            "!resource.disposition_active"
        } else {
            "resource.disposition_active"
        };
        if action["verification"] != condition {
            return Err(("verification", "verify only the local disposition state"));
        }
    }
    if verb == REMOVE
        && (action.get("lock").and_then(Value::as_str) != Some("A0") || action["lease"] != "none")
    {
        return Err(("lock", "the disposition inverse runs only at expiry"));
    }
    if verb == CLOSE && action["lease"] != "none" && action["reversibility"]["undo"].is_null() {
        return Err(("reversibility", "a leased closure requires an inverse"));
    }
    Ok(())
}

/// The signature covers one decision and its current lease end.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub estate: String,
    pub decision: String,
    pub person: String,
    pub lease_until: DateTime<Utc>,
    pub signature: String,
}

impl Confirmation {
    pub fn signing_text(&self) -> Result<String, CanonicalError> {
        canonical_document(&json!({
            "kind": "homefield-l9-confirmation",
            "spec": "adf/0.1",
            "estate": self.estate,
            "decision": self.decision,
            "person": self.person,
            "lease_until": timestamp(self.lease_until),
        }))
    }
}

struct Disposition<'a> {
    verb: &'a Value,
    finding: &'a str,
    lease_until: Option<DateTime<Utc>>,
    first_confirmed: Option<DateTime<Utc>>,
}

/// Project dispositions from authenticated evidence. A repeat matches the
/// subject, class, producer and property of the retained original finding.
pub(crate) struct View<'a>(BTreeMap<&'a str, Disposition<'a>>);

impl<'a> View<'a> {
    pub(crate) fn new(records: &'a [Document], now: DateTime<Utc>) -> Self {
        let mut actions = BTreeMap::new();
        let mut decisions = BTreeMap::new();
        let mut dispositions = BTreeMap::<_, Disposition<'_>>::new();
        for record in records.iter().map(Document::value) {
            let document = &record["document"];
            let Some(recorded) = record["recorded"]
                .as_str()
                .and_then(|time| time.parse::<DateTime<Utc>>().ok())
                .filter(|time| *time <= now)
            else {
                continue;
            };
            match record["event"].as_str() {
                Some("activated") if document["kind"] == "action_type" => {
                    actions.insert(
                        document["id"].as_str().expect("validated ID"),
                        &document["verb"],
                    );
                }
                Some("decided")
                    if document["outcome"] == "allow" && document["shadow"] == false =>
                {
                    if let (Some(&verb), Some(finding), Some(hash)) = (
                        document["action_type"]
                            .as_str()
                            .and_then(|id| actions.get(id)),
                        document["findings"][0].as_str(),
                        record["decision"].as_str(),
                    ) && is_disposition(verb)
                    {
                        decisions.insert(hash, (verb, finding));
                    }
                }
                Some("carried_out")
                    if record["result"] == "applied" && record["verified"] == true =>
                {
                    if let Some(hash) = record["decision"].as_str()
                        && let Some(&(verb, finding)) = decisions.get(hash)
                    {
                        dispositions.insert(
                            hash,
                            Disposition {
                                verb,
                                finding,
                                lease_until: lease_end(record),
                                first_confirmed: None,
                            },
                        );
                    }
                }
                Some("extended") => {
                    if let Some(entry) = record["decision"]
                        .as_str()
                        .and_then(|hash| dispositions.get_mut(hash))
                    {
                        entry.lease_until = lease_end(record);
                        entry.first_confirmed.get_or_insert(recorded);
                    }
                }
                Some("confirmed") => {
                    if let Some(entry) = record["decision"]
                        .as_str()
                        .and_then(|hash| dispositions.get_mut(hash))
                        .filter(|entry| entry.verb == CLOSE)
                    {
                        entry.lease_until = None;
                    }
                }
                Some("ended" | "undone") if end_stops_action(record) => {
                    if let Some(hash) = record["decision"].as_str() {
                        dispositions.remove(hash);
                    }
                }
                _ => {}
            }
        }
        dispositions.retain(|_, entry| match entry.lease_until {
            Some(end) => now < end,
            None => entry.verb == CLOSE,
        });
        Self(dispositions)
    }

    pub(crate) fn hides(
        &self,
        finding: &Document,
        read: impl Fn(&str) -> Option<Document>,
    ) -> bool {
        let finding = finding.value();
        self.0.values().any(|entry| {
            if entry.verb == CLOSE {
                return finding["id"] == entry.finding;
            }
            finding["id"] != entry.finding
                && entry.first_confirmed.is_some_and(|confirmed| {
                    finding["observed"]
                        .as_str()
                        .and_then(|time| time.parse::<DateTime<Utc>>().ok())
                        .is_some_and(|observed| observed > confirmed)
                })
                && read(entry.finding).is_some_and(|original| {
                    ["subject", "class", "produced_by", "property"]
                        .into_iter()
                        .all(|field| finding[field] == original.value()[field])
                })
        })
    }
}

fn lease_end(record: &Value) -> Option<DateTime<Utc>> {
    record["lease_until"].as_str()?.parse().ok()
}
