use std::{collections::BTreeMap, path::Path};

use chrono::{DateTime, Utc};
use serde_json::json;

use crate::{
    actuation::dispatch::{Dispatch, ExecutionFacts, Profile, Request},
    authority::canonical::sha256,
    estate::{snapshot::Snapshot, store::EstateStore},
    formats::{Document, FormatError, Kind, Problem, Value},
    gate::decide::RuntimeSnapshot,
    later::l9::{Confirmation, LocalDispositions},
    ledger::{Attribution, timestamp},
    mcp::findings::{Entry, Findings},
    properties::first_estate::fact_schema,
};

use super::{CliResult, install::Installation, invalid, owner::now, read_input};

struct Facts {
    estate: EstateStore,
    findings: BTreeMap<String, Entry>,
    rechecks: BTreeMap<String, crate::catalog::Recheck>,
}

impl ExecutionFacts for Facts {
    fn runtime(&self, _now: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        RuntimeSnapshot {
            pause: Some(false),
            hourly_count: None,
            ledger_writable: true,
            rechecks: &self.rechecks,
        }
    }

    fn snapshot(&self, now: DateTime<Utc>) -> Result<Option<Snapshot>, FormatError> {
        self.estate
            .snapshot_at(now)
            .map(|entry| entry.map(|(_, snapshot)| snapshot))
            .map_err(|error| {
                FormatError::new(Some(Kind::Asset), "", Problem::Invalid, error.to_string())
            })
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        self.findings
            .get(id)
            .map(|entry| (&entry.document, entry.producer.as_str()))
    }
}

pub(super) fn execute(root: &Path, allow: &Path, target: &Path) -> CliResult<()> {
    let allow = allow
        .to_str()
        .ok_or_else(|| invalid("expected a decision hash"))?;
    let target = target
        .to_str()
        .ok_or_else(|| invalid("expected a target ID"))?;
    let installation = Installation::read(root)?;
    let mut authority = installation.open_store()?;
    let (decision, _) = authority.ledger().dispatch_documents(allow)?;
    let facts = Facts {
        estate: installation.estate()?,
        findings: Findings::view(root, false).cited(decision),
        rechecks: BTreeMap::new(),
    };
    let result = LocalDispositions::open(root)?.execute(
        &mut authority,
        &Dispatch {
            profile: Profile::Respond,
            schema: &fact_schema()?,
            facts: &facts,
            attribution: &Attribution {
                agent: "agent:local-owner-cli",
                model: "none",
                harness: "homefield dispositions",
                settings_digest: &sha256(b"homefield local dispositions"),
                tokens: 0,
                seconds: 0,
            },
        },
        Request {
            allow,
            target,
            undo_of: None,
        },
        now,
    )?;
    print(result.value());
    Ok(())
}

pub(super) fn draft(root: &Path, allow: &Path, person: &Path) -> CliResult<()> {
    let allow = allow
        .to_str()
        .ok_or_else(|| invalid("expected a decision hash"))?;
    let person = person
        .to_str()
        .ok_or_else(|| invalid("expected a person ID"))?;
    let mut authority = Installation::read(root)?.open_store()?;
    let (_, action) = authority.ledger().dispatch_documents(allow)?;
    if action["keeps_expiry"] != true {
        return Err(invalid("the decision has no disposition lease").into());
    }
    let lease_until = authority
        .lease_status(allow)?
        .lease_until
        .filter(|end| now() < *end)
        .ok_or_else(|| invalid("the decision has no open end"))?;
    let envelope = Confirmation {
        estate: authority.disposition_ledger_key().disposition_scope(),
        decision: allow.to_owned(),
        person: person.to_owned(),
        lease_until,
        signature: String::new(),
    };
    print(&json!({
        "confirmation": {
            "estate": envelope.estate, "decision": allow, "person": person,
            "lease_until": timestamp(lease_until), "signature": ""
        },
        "signing_text": envelope.signing_text()?
    }));
    Ok(())
}

pub(super) fn confirm(root: &Path, signed: &Path) -> CliResult<()> {
    let confirmation = serde_json::from_str(&read_input(signed)?)?;
    let evidence = Installation::read(root)?
        .open_store()?
        .confirm_disposition(&confirmation, now())?;
    print(evidence.value());
    Ok(())
}

pub(super) fn expire(root: &Path) -> CliResult<()> {
    let mut authority = Installation::read(root)?.open_store()?;
    let result = LocalDispositions::open(root)?.expire(&mut authority, &fact_schema()?, now())?;
    print(&json!(
        result.ends.iter().map(Document::value).collect::<Vec<_>>()
    ));
    Ok(())
}

fn print(value: &Value) {
    println!("{value}");
}
