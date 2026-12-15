use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::formats::{duration, typed_identifier, utc_second};

use super::snapshot::fresh_at;

/// An inventoried write privilege. Credential IDs are locally assigned
/// numbers used only to compare grants. Intake has no credential value field.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Writer {
    workload: String,
    identity: String,
    pub(super) credential_id: u64,
}

impl Writer {
    pub fn workload(&self) -> &str {
        &self.workload
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WriteInventory {
    pub(super) source: String,
    confirmed: String,
    fresh_for: String,
    /// The complete set of automated write grants for one store.
    pub(super) grants: Vec<Writer>,
}

impl WriteInventory {
    pub(super) fn is_valid(&self) -> bool {
        self.source.starts_with("source:")
            && typed_identifier(&self.source)
            && utc_second(&self.confirmed)
            && duration(&self.fresh_for)
            && self.grants.iter().all(|grant| {
                typed_identifier(grant.workload()) && typed_identifier(grant.identity())
            })
    }

    pub(super) fn is_fresh(&self, now: DateTime<Utc>) -> bool {
        fresh_at(&self.confirmed, &self.fresh_for, now)
    }
}
