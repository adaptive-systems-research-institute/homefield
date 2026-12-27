//! Timed, target-specific locks authorized by signed reversal defaults.

use std::io;

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};

use crate::{
    formats::{Document, Kind},
    gate::regret::duration_seconds,
    ledger::timestamp,
};

pub(crate) fn lock_expiry(lock: &Value) -> Option<DateTime<Utc>> {
    lock["expires"]
        .as_str()
        .map(|expires| expires.parse().expect("validated lock expiry"))
}

pub(crate) fn restriction_expiry(restriction: &Document) -> Option<DateTime<Utc>> {
    lock_expiry(&restriction.value()["restricts"]["lock"])
}

pub(crate) fn deadline(setting: &Value, now: DateTime<Utc>) -> io::Result<String> {
    setting["for"]
        .as_str()
        .and_then(duration_seconds)
        .and_then(|seconds| i64::try_from(seconds).ok())
        .and_then(TimeDelta::try_seconds)
        .and_then(|duration| now.checked_add_signed(duration))
        .map(timestamp)
        .filter(|formatted| formatted.len() == 20)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "reversal hold expiry is outside B.5 time",
            )
        })
}

/// The source sequence locates the exact signed rejection or undo, while
/// the source decision hash links the restriction to the original action.
pub(crate) fn restriction(
    setting: &Value,
    sequence: u64,
    decision: &str,
    original: &Value,
    now: DateTime<Utc>,
) -> io::Result<Document> {
    let expires = deadline(setting, now)?;
    let digest = decision.strip_prefix("sha256:").expect("decision hash");
    let id = format!("l2-reversal-{sequence}-{digest}");
    let target = original["target"].as_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "reversal decision has no target",
        )
    })?;
    let scope = if let Some(address) = target.strip_prefix("ip_address:") {
        format!("resource.address == ip({})", json!(address))
    } else {
        format!("resource.id == {}", json!(target))
    };
    Document::from_value(
        json!({
            "kind": "restriction", "spec": "adf/0.1", "id": id,
            "restricts": {"lock": {
                "id": id,
                "scope": scope,
                "action_types": [original["action_type"]],
                "highest": setting["hold_at"],
                "expires": expires,
            }},
            "set_by": "component:gate", "set": timestamp(now),
        }),
        Kind::Restriction,
    )
    .map_err(io::Error::other)
}
