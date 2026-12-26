//! Rolling action accounting over the live evidence ledger.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};

pub(crate) const INVALIDATED_ALLOW: &str = "Execution recheck invalidated allow ";

pub(crate) fn invalidated_allow(decision: &Value) -> Option<&str> {
    decision["reasons"]
        .as_array()?
        .last()?
        .as_str()?
        .strip_prefix(INVALIDATED_ALLOW)
}

/// Future execution times make the count unreadable after a clock reversal.
pub(crate) fn in_hour(executed: DateTime<Utc>, now: DateTime<Utc>) -> Option<bool> {
    let age = now.signed_duration_since(executed);
    (age >= TimeDelta::zero()).then_some(age < TimeDelta::hours(1))
}

pub(crate) fn notice(
    record: &Value,
    approvals: &Value,
    is_rate_restriction: impl Fn(&str) -> bool,
) -> Option<Value> {
    let decision = &record["document"];
    if decision["shadow"] != false {
        return None;
    }
    let unreadable = decision["errors"]
        .as_array()?
        .iter()
        .any(|error| error["input"] == "rate_limit_count" && error["error"] == "unreadable");
    let reached = decision["lowered_by"].as_array()?.iter().any(|rule| {
        rule["rate_limit"].is_string()
            || rule["restriction"]
                .as_str()
                .is_some_and(&is_rate_restriction)
    });
    if !unreadable && !reached {
        return None;
    }
    let band = decision["computed"]["band"].as_str()?;
    Some(json!({
        "id": record["decision"],
        "event": "rate_limit",
        "approvers": approvals[band]["approvers"],
        "action_type": decision["action_type"],
        "target": decision["target"],
        "decided": decision["decided"],
        "count": if unreadable { "unreadable" } else { "reached" },
    }))
}
