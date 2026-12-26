//! Project an unanswered request onto its catalog fallback and build local notices.

use serde_json::{Map, Value, json};

use super::approvals::replay_request;

pub(crate) const FALLBACK_OF: &str = "Fallback for expired decision ";

pub(crate) fn fallback_request(original: &Value, fallback: &Value) -> Value {
    let mut request = replay_request(original);
    let arguments = fallback["arguments"]
        .as_object()
        .expect("validated action arguments")
        .keys()
        .filter_map(|name| {
            original["arguments"]
                .get(name)
                .map(|value| (name.clone(), value.clone()))
        })
        .collect::<Map<_, _>>();
    request["action_type"] = fallback["id"].clone();
    request["arguments"] = Value::Object(arguments);
    request
}

pub(crate) fn fallback_of(decision: &Value) -> Option<&str> {
    decision["reasons"]
        .as_array()?
        .last()?
        .as_str()?
        .strip_prefix(FALLBACK_OF)
}

pub(crate) fn notice(expiry: &Value, original: &Value, fallback: Option<&Value>) -> Value {
    json!({
        "id": expiry["decision"],
        "event": "expired",
        "approvers": original["approval"]["approvers"],
        "target": original["target"],
        "expired_at": original["approval"]["expires"],
        "fallback_decision": fallback.map(|record| &record["decision"]),
    })
}
