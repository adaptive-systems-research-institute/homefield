//! Typed operations scoped to one identity and its registered foothold.

use std::io;

use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value};

use crate::{
    authority::{broker::LocalEstate, canonical::document_hash, store::AuthorityStore},
    ledger::ResultKind,
};

use super::super::{
    ActuationError, Adapter, Capability, Operation,
    dispatch::{Attempt, Effect},
};

const ADAPTER: &str = "eviction";

macro_rules! adapter {
    ($name:ident, $id:literal) => {
        pub struct $name;

        impl Adapter for $name {
            const ID: &'static str = ADAPTER;
            const ACTION_TYPE: &'static str = $id;

            fn execute(
                &mut self,
                operation: Operation<'_>,
                capability: &mut Capability<'_>,
            ) -> Result<(), ActuationError> {
                capability.apply(operation)
            }
        }
    };
}

adapter!(RevokeCredential, "revoke_credential");
adapter!(ContainSession, "contain_session");
adapter!(EvictFoothold, "evict_foothold");

pub const CHECK: &str = "check_eviction";
pub const CLEAR: &str = "resource.eviction_clear";

#[derive(Clone, Copy)]
pub enum Removal {
    Credential,
    Session,
    Foothold,
}

impl Removal {
    pub fn attributes(self) -> &'static [&'static str] {
        match self {
            Self::Credential => &["credential_enabled"],
            Self::Session => &["session_enabled"],
            Self::Foothold => &["foothold_present", "marker_present"],
        }
    }
}

pub struct RemovalReceipt {
    pub at: DateTime<Utc>,
    pub before: Vec<bool>,
}

/// The owner binds a backend to the exact identity and its disposable
/// resources. Independent verification goes through the sensing plane.
pub trait Target {
    fn identity(&self) -> &str;

    /// Commit the removal and receipt atomically for this decision. Return
    /// the prior values in attribute order. A repeated decision must not
    /// remove anything again.
    fn remove(
        &mut self,
        removal: Removal,
        decision: &str,
        at: DateTime<Utc>,
    ) -> io::Result<Vec<bool>>;

    /// Read the original receipt for this identity, operation and decision.
    /// Keep it even when a later change alters the affected attributes.
    fn removal_receipt(
        &mut self,
        removal: Removal,
        decision: &str,
    ) -> io::Result<Option<RemovalReceipt>>;
}

pub struct Estate<T>(pub T);

impl<T: Target> Estate<T> {
    fn removal(&self, operation: Operation<'_>) -> Option<Removal> {
        if operation.adapter != ADAPTER
            || !operation.target.starts_with("identity:")
            || operation.target != self.0.identity()
            || operation.requested_target != operation.target
            || !operation.arguments.as_object().is_some_and(Map::is_empty)
        {
            return None;
        }
        match (operation.action_type, operation.verb) {
            (RevokeCredential::ACTION_TYPE, "deny") => Some(Removal::Credential),
            (ContainSession::ACTION_TYPE, "deny") => Some(Removal::Session),
            (EvictFoothold::ACTION_TYPE, "delete") => Some(Removal::Foothold),
            _ => None,
        }
    }
}

impl<T: Target> LocalEstate for Estate<T> {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        self.removal(operation).is_some()
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        let removal = self
            .removal(attempt.operation)
            .ok_or_else(|| io::Error::other("operation outside eviction scope"))?;
        let before = self.0.remove(removal, attempt.decision, attempt.at)?;
        removal_effect(
            removal,
            RemovalReceipt {
                at: attempt.at,
                before,
            },
        )
    }

    fn recover(&mut self, attempt: Attempt<'_>) -> io::Result<Option<Effect>> {
        let removal = self
            .removal(attempt.operation)
            .ok_or_else(|| io::Error::other("operation outside eviction scope"))?;
        self.0
            .removal_receipt(removal, attempt.decision)?
            .map(|receipt| removal_effect(removal, receipt))
            .transpose()
    }
}

fn removal_effect(removal: Removal, receipt: RemovalReceipt) -> io::Result<Effect> {
    let attributes = removal.attributes();
    if receipt.before.len() != attributes.len() {
        return Err(io::Error::other("incomplete eviction receipt"));
    }
    Ok(Effect {
        at: receipt.at,
        result: ResultKind::Applied,
        before: attributes
            .iter()
            .zip(receipt.before)
            .map(|(name, value)| ((*name).into(), Value::Bool(value)))
            .collect(),
        after: attributes
            .iter()
            .map(|name| ((*name).into(), Value::Bool(false)))
            .collect(),
    })
}

#[derive(Debug, serde::Serialize)]
pub struct Recovery {
    pub eviction: String,
    pub first_clean: String,
    pub verified_repeat: String,
    pub verified_at: DateTime<Utc>,
}

/// Derive a recovery receipt from signed evidence. Only independent successful
/// checks since the last response effect can establish a quiet interval.
pub fn recovery(store: &mut AuthorityStore, target: &str, interval: Duration) -> Option<Recovery> {
    if interval <= Duration::zero() {
        return None;
    }
    let ledger = store.ledger();
    let mut first_clean = None;
    let mut latest = None;
    for record in ledger.records().iter().rev().map(|doc| doc.value()) {
        if record["event"] != "carried_out" {
            continue;
        }
        let allow = record["decision"].as_str()?;
        let (decision, action) = ledger.dispatch_documents(allow).ok()?;
        if decision["target"] != target {
            continue;
        }
        match action["id"].as_str()? {
            CHECK
                if action["verification"] == CLEAR
                    && record["verified"] == true
                    && record["result"] == "applied" =>
            {
                let at: DateTime<Utc> = record["recorded"].as_str()?.parse().ok()?;
                latest.get_or_insert((at, record));
                first_clean = Some((at, record));
            }
            EvictFoothold::ACTION_TYPE
                if record["verified"] == true && record["result"] == "applied" =>
            {
                let (at, last) = latest?;
                let (first_at, first) = first_clean?;
                return (at - first_at >= interval).then(|| Recovery {
                    eviction: document_hash(record).expect("validated ledger record"),
                    first_clean: document_hash(first).expect("validated ledger record"),
                    verified_repeat: document_hash(last).expect("validated ledger record"),
                    verified_at: at,
                });
            }
            CHECK
            | EvictFoothold::ACTION_TYPE
            | ContainSession::ACTION_TYPE
            | RevokeCredential::ACTION_TYPE => return None,
            _ => {}
        }
    }
    None
}
