//! Prepare owner review and reconstruct the exact request for an approval pass.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

pub(crate) fn approvers(decision: &Value) -> impl Iterator<Item = &str> {
    decision["approval"]["approvers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

// A.4 repeats the four B.4 fields and the requester. A.8's original request
// timestamp is outside the binding and need not be kept in the ledger.
pub(crate) fn replay_request(decision: &Value) -> Value {
    json!({
        "kind": "action_request",
        "spec": "adf/0.1",
        "action_type": decision["action_type"],
        "target": decision["target"],
        "arguments": decision["arguments"],
        "findings": decision["findings"],
        "requested_by": decision["requested_by"],
        "requested": decision["decided"],
    })
}

pub(crate) fn quorum<'a>(
    decision: &Value,
    answers: impl Iterator<Item = &'a Value>,
    now: DateTime<Utc>,
) -> bool {
    let Some(needed) = decision["approval"]["needed"].as_u64() else {
        return false;
    };
    let people: BTreeSet<_> = answers
        .filter(|record| {
            record["recorded"]
                .as_str()
                .and_then(|recorded| recorded.parse::<DateTime<Utc>>().ok())
                .is_some_and(|recorded| recorded <= now)
        })
        .filter_map(|record| record["document"]["approver"].as_str())
        .collect();
    people.len() as u64 >= needed
}
