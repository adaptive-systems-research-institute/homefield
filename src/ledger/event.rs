use std::io;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{authority::signatures::AuthenticatedDocument, formats::Document};

use super::{invalid, timestamp};

/// The agent and cost for one decision or execution.
#[derive(Clone, Debug)]
pub struct Attribution<'a> {
    pub agent: &'a str,
    pub model: &'a str,
    pub harness: &'a str,
    pub settings_digest: &'a str,
    pub tokens: u64,
    pub seconds: u64,
}

impl Attribution<'_> {
    pub(super) fn add_fields(&self, record: &mut Value) {
        record["agent"] = json!({
            "id": self.agent,
            "model": self.model,
            "harness": self.harness,
            "settings_digest": self.settings_digest
        });
        record["cost"] = json!({"tokens": self.tokens, "seconds": self.seconds});
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub enum Verification {
    Holds,
    Fails,
    Unverifiable,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub enum ResultKind {
    Applied,
    Failed,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct Outcome {
    pub result: ResultKind,
    pub verification: Verification,
}

impl Outcome {
    pub(crate) fn fields(self) -> Value {
        json!({
            "result": match self.result {
                ResultKind::Applied => "applied",
                ResultKind::Failed => "failed"
            },
            "verified": match self.verification {
                Verification::Holds => json!(true),
                Verification::Fails => json!(false),
                Verification::Unverifiable => json!("unverifiable")
            }
        })
    }
}

#[derive(Debug)]
pub struct UndoHandle {
    pub action_type: String,
    pub window_until: Option<DateTime<Utc>>,
}

#[derive(Debug)]
pub struct Execution {
    /// Observations of exactly the attributes the action attempted to set.
    /// Represent an observed absent value with JSON null in both maps.
    pub before: Map<String, Value>,
    pub after: Map<String, Value>,
    pub undo: Option<UndoHandle>,
    pub outcome: Outcome,
    pub carried_out_at: DateTime<Utc>,
}

impl Execution {
    pub(super) fn fields(
        self,
        lease_until: Option<DateTime<Utc>>,
        attribution: &Attribution<'_>,
    ) -> io::Result<Value> {
        if self.before.keys().ne(self.after.keys()) {
            return Err(invalid(
                "execution snapshots must cover the same attributes",
            ));
        }
        let before: Map<_, _> = self
            .before
            .into_iter()
            .filter(|(name, value)| self.after.get(name) != Some(value))
            .collect();
        let mut fields = self.outcome.fields();
        fields["state_before"] = json!(before);
        fields["undo"] = json!(self.undo.map(|undo| json!({
            "action_type": undo.action_type,
            "window_until": undo.window_until.map(timestamp)
        })));
        fields["lease_until"] = json!(lease_until.map(timestamp));
        attribution.add_fields(&mut fields);
        Ok(fields)
    }
}

/// A read of the attributes the action changed, compared with the values it set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpiryState {
    Unchanged,
    Changed,
    Unreadable,
}

impl ExpiryState {
    pub fn compare(values_set: &Map<String, Value>, observed: Option<&Map<String, Value>>) -> Self {
        match observed {
            None => Self::Unreadable,
            Some(observed) if values_set.keys().any(|key| !observed.contains_key(key)) => {
                Self::Unreadable
            }
            Some(observed)
                if values_set
                    .iter()
                    .any(|(key, value)| observed.get(key) != Some(value)) =>
            {
                Self::Changed
            }
            Some(_) => Self::Unchanged,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum UndoBy<'a> {
    Condition,
    Person(&'a str),
    Decision(&'a str),
}

pub enum Transition<'a> {
    Answer(&'a Document),
    Expired {
        asking: &'a str,
    },
    Confirmed {
        allow: &'a str,
        by: &'a str,
    },
    Extended {
        allow: &'a str,
        by: &'a str,
        lease_until: DateTime<Utc>,
    },
    Ended {
        allow: &'a str,
        values_set: &'a Map<String, Value>,
        observed: Option<&'a Map<String, Value>>,
        undo: Option<Outcome>,
    },
    Undone {
        allow: &'a str,
        by: UndoBy<'a>,
        outcome: Outcome,
    },
    Restricted(&'a Document),
    Lifted(AuthenticatedDocument<'a>),
    Activated {
        document: AuthenticatedDocument<'a>,
        statement: Option<&'a str>,
    },
}

impl Transition<'_> {
    pub(super) fn fields(self) -> io::Result<(&'static str, Value, Value)> {
        let linked = |event, decision: &str, fields| (event, json!(decision), fields);
        let policy = |event, document: &Document| {
            (event, Value::Null, json!({"document": document.value()}))
        };
        Ok(match self {
            Self::Answer(document) => {
                let answer = document.value();
                let event = if answer["answer"] == "approve" {
                    "approved"
                } else {
                    "rejected"
                };
                (
                    event,
                    answer["decision"].clone(),
                    json!({"document": answer}),
                )
            }
            Self::Expired { asking } => linked("expired", asking, json!({})),
            Self::Confirmed { allow, by } => {
                linked("confirmed", allow, json!({"by": by, "lease_until": null}))
            }
            Self::Extended {
                allow,
                by,
                lease_until,
            } => linked(
                "extended",
                allow,
                json!({"by": by, "lease_until": timestamp(lease_until)}),
            ),
            Self::Ended {
                allow,
                values_set,
                observed,
                undo,
            } => {
                let fields = match (ExpiryState::compare(values_set, observed), undo) {
                    (ExpiryState::Changed, None) => json!({"result": "left", "verified": true}),
                    (ExpiryState::Unreadable, None) => {
                        json!({"result": "failed", "verified": "unverifiable"})
                    }
                    (ExpiryState::Unchanged, Some(outcome)) => outcome.fields(),
                    _ => {
                        return Err(invalid(
                            "undo outcome must agree with the lease expiry observation",
                        ));
                    }
                };
                linked("ended", allow, fields)
            }
            Self::Undone { allow, by, outcome } => {
                let mut fields = outcome.fields();
                let (person, decision) = match by {
                    UndoBy::Condition => (Value::Null, Value::Null),
                    UndoBy::Person(person) => (json!(person), Value::Null),
                    UndoBy::Decision(decision) => (Value::Null, json!(decision)),
                };
                fields["by"] = person;
                fields["undo_decision"] = decision;
                linked("undone", allow, fields)
            }
            Self::Restricted(document) => policy("restricted", document),
            Self::Lifted(document) => policy("lifted", document.document()),
            Self::Activated {
                document,
                statement,
            } => (
                "activated",
                Value::Null,
                json!({"document": document.document().value(), "statement": statement}),
            ),
        })
    }
}
