use std::{
    io::{self, Write},
    path::Path,
};

use serde_json::{Value, json};

use crate::authority::{canonical::document_hash, signatures::LedgerKey};

use super::{History, invalid, storage, string, time};

/// Export ordered, signed Appendix A.9 records as JSON Lines.
pub fn export_a9(directory: &Path, key: &LedgerKey, mut output: impl Write) -> io::Result<()> {
    let history = storage::read(directory, key)?;
    for record in history.records {
        writeln!(output, "{}", record.value())?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub enum D3fendTactic {
    Isolate = 1,
    Evict = 2,
    Restore = 3,
    Harden = 4,
}

/// Project action results to OCSF 1.4.0 Remediation Activity (7001).
/// Supply a catalog-specific override when one exists. Otherwise the
/// projection uses the activated action type's function when available.
pub fn export_ocsf(
    directory: &Path,
    key: &LedgerKey,
    tactic_for: impl Fn(&str) -> Option<D3fendTactic>,
    mut output: impl Write,
) -> io::Result<()> {
    let history = storage::read(directory, key)?;
    for record in &history.records {
        if let Some(event) = project(record.value(), &history, &tactic_for)? {
            writeln!(output, "{event}")?;
        }
    }
    Ok(())
}

fn project(
    record: &Value,
    history: &History,
    tactic_for: &impl Fn(&str) -> Option<D3fendTactic>,
) -> io::Result<Option<Value>> {
    let event = string(&record["event"]);
    if !matches!(event, "carried_out" | "ended" | "undone") {
        return Ok(None);
    }
    let authorizing = string(&record["decision"]);
    let command_hash = record["undo_decision"].as_str().unwrap_or(authorizing);
    let command = history.allowed(command_hash)?;
    let activity = if event == "carried_out" || record["undo_decision"].is_string() {
        tactic_for(string(&command["action_type"])).or_else(|| {
            match history.action_function(command_hash) {
                Some("isolate") => Some(D3fendTactic::Isolate),
                Some("evict") => Some(D3fendTactic::Evict),
                Some("restore") => Some(D3fendTactic::Restore),
                Some("harden") => Some(D3fendTactic::Harden),
                _ => None,
            }
        })
    } else {
        None
    };
    let activity = activity.map_or(0, |tactic| tactic as u64);
    let status = match record["result"].as_str() {
        Some("applied") => 1,
        Some("failed") => 2,
        _ => 0,
    };
    let overrides = command["raised_by"]
        .as_array()
        .expect("validated raising rules");
    let grants: Vec<_> = overrides
        .iter()
        .filter_map(|rule| rule.get("grant"))
        .collect();
    let mut evidence = json!({
        "event": event,
        "record_hash": document_hash(record).map_err(invalid)?,
        "decision": record["decision"],
        "approvals": command["approvals"],
        "grants": grants,
        "band": command["computed"]["band"],
        "reversibility": command["computed"]["reversibility"],
        "result": record["result"],
        "verified": record["verified"]
    });
    if event == "carried_out" {
        for field in ["agent", "undo", "lease_until"] {
            evidence[field] = record[field].clone();
        }
    }
    Ok(Some(json!({
        "category_uid": 7,
        "class_uid": 7001,
        "activity_id": activity,
        "type_uid": 700100 + activity,
        "time": time(&record["recorded"])?.timestamp_millis(),
        "severity_id": 0,
        "status_id": status,
        "command_uid": command["id"],
        "metadata": {
            "version": "1.4.0",
            "product": {"name": "Homefield", "vendor_name": "Adaptive Systems Research Institute"}
        },
        "unmapped": {"adf": evidence}
    })))
}
