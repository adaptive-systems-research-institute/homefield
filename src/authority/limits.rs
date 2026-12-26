//! Rolling action accounting over the live evidence ledger.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};

pub(crate) const INVALIDATED_ALLOW: &str = "Execution recheck invalidated allow ";
const RECHECK_NOTICE: &str = "Execution recheck rate limit: ";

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
    let (band, count) =
        notice_inputs(decision, is_rate_restriction).or_else(|| recheck_notice_inputs(decision))?;
    Some(json!({
        "id": record["decision"],
        "event": "rate_limit",
        "approvers": approvals.get(band)?["approvers"],
        "action_type": decision["action_type"],
        "target": decision["target"],
        "decided": decision["decided"],
        "count": count,
    }))
}

/// A.4 refusals clear the computed values and lowering rules. Capture only
/// the inputs needed to route a notice before projecting the refusal.
pub(crate) fn recheck_notice_reason(
    decision: &Value,
    is_rate_restriction: impl Fn(&str) -> bool,
) -> Option<String> {
    let (band, count) = notice_inputs(decision, is_rate_restriction)?;
    Some(format!("{RECHECK_NOTICE}{band} {count}"))
}

fn recheck_notice_inputs(decision: &Value) -> Option<(&str, &str)> {
    if decision["outcome"] != "refuse" {
        return None;
    }
    invalidated_allow(decision)?;
    // The final reason links the invalidation to its original allow.
    let reason = decision["reasons"].as_array()?.iter().rev().nth(1)?;
    let (band, count) = reason
        .as_str()?
        .strip_prefix(RECHECK_NOTICE)?
        .split_once(' ')?;
    matches!(count, "reached" | "unreadable").then_some((band, count))
}

fn notice_inputs(
    decision: &Value,
    is_rate_restriction: impl Fn(&str) -> bool,
) -> Option<(&str, &'static str)> {
    let band = decision["computed"]["band"].as_str()?;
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
    if unreadable {
        Some((band, "unreadable"))
    } else {
        reached.then_some((band, "reached"))
    }
}
