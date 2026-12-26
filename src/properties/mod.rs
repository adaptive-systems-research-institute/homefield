//! Scheduled, read-only evaluation of the effective signed property catalog.

mod evaluate;
pub mod first_estate;
mod recheck;
mod storage;

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    authority::{
        canonical::{document_hash, sha256},
        store::AuthorityStore,
    },
    catalog::Catalog,
    estate::{snapshot::Snapshot, store::EstateStore},
    formats::{Document, FormatError, Kind, typed_identifier},
    gate::facts::FactSchema,
};

use evaluate::Check;
use storage::{State, Storage};

pub const PRODUCER: &str = "check:property-verifier";
pub(crate) use recheck::check_task;
pub use recheck::checks;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PropertyStatus {
    True,
    Violated,
    Unverified,
}

/// Evaluate a projected catalog without updating the scheduled property
/// registry or issuing work for any of its findings.
pub(crate) fn preview(
    catalog: &Catalog,
    schema: &FactSchema,
    inventory: &Result<Snapshot, Gap>,
    inventory_source: &str,
    now: DateTime<Utc>,
) -> io::Result<Vec<Report>> {
    catalog
        .properties()
        .map(|(_, property)| {
            let version = document_hash(property.value()).map_err(invalid)?;
            let (report, _) = Check::compile(schema, property)?.evaluate(
                &version,
                inventory.as_ref(),
                inventory_source,
                now,
                &BTreeSet::new(),
                None,
            );
            validate_preview(catalog, &report)?;
            Ok(report)
        })
        .collect()
}

pub(crate) fn preview_asset(
    catalog: &Catalog,
    schema: &FactSchema,
    snapshot: &Snapshot,
    property: &Document,
    target: &str,
    now: DateTime<Utc>,
) -> io::Result<Report> {
    let version = document_hash(property.value()).map_err(invalid)?;
    let (report, _) = Check::compile(schema, property)?.evaluate(
        &version,
        Ok(snapshot),
        "source:local-inventory",
        now,
        &BTreeSet::new(),
        Some(target),
    );
    validate_preview(catalog, &report)?;
    Ok(report)
}

fn validate_preview(catalog: &Catalog, report: &Report) -> io::Result<()> {
    for finding in &report.findings {
        let document = finding.document().map_err(invalid)?;
        if !catalog
            .bind_finding(&document, PRODUCER)
            .map_err(invalid)?
            .is_deterministic()
        {
            return Err(invalid(
                "property findings require a deterministic producer",
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    InventoryMissing,
    InventoryUnreadable,
    InvalidFacts,
    MissingFact(String),
    StaleFact(String),
    Evaluation,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckResult {
    Passed,
    Failed,
    Unverified(Gap),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetResult {
    Excluded,
    ScopeUnverified(Gap),
    Checked(CheckResult),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingOutcome {
    Violation,
    Unverified(Gap),
}

/// Evidence behind an A.7 finding. Its hash binds the owner, original
/// property version and outcome without extending the A.7 wire format.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub property: String,
    pub version: String,
    pub owner: String,
    pub class: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub related_assets: BTreeSet<String>,
    pub sources: BTreeSet<String>,
    pub observed: DateTime<Utc>,
    pub outcome: FindingOutcome,
}

impl Finding {
    pub fn evidence_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("finding evidence serializes")
    }

    pub fn document(&self) -> Result<Document, FormatError> {
        let evidence = sha256(&self.evidence_bytes());
        let id = evidence.strip_prefix("sha256:").expect("evidence hash");
        let mut assets = Vec::new();
        if !self.subject.starts_with("property:") {
            assets.push(&self.subject);
            assets.extend(self.related_assets.iter().filter(|id| *id != &self.subject));
        }
        Document::from_value(
            json!({
                "kind": "finding", "spec": "adf/0.1", "id": format!("f-{id}"),
                "class": self.class, "subject": self.subject, "assets": assets,
                "property": self.property, "produced_by": PRODUCER,
                "sources": self.sources, "observed": self.observed, "evidence_ref": evidence,
            }),
            Kind::Finding,
        )
    }
}

/// The most recent completed attempt. Freshness is evaluated when read.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub property: String,
    pub version: String,
    pub checked_at: DateTime<Utc>,
    interval_seconds: u64,
    pub inventory_gap: Option<Gap>,
    pub selected_count: Option<usize>,
    pub assets: BTreeMap<String, AssetResult>,
    pub findings: Vec<Finding>,
}

impl Report {
    fn due(&self, now: DateTime<Utc>) -> bool {
        u64::try_from(now.signed_duration_since(self.checked_at).num_seconds())
            .is_ok_and(|elapsed| elapsed >= self.interval_seconds)
    }

    /// A zero interval schedules every tick and is fresh only at its
    /// evaluation instant. Positive intervals expire at the due boundary.
    pub fn overdue(&self, now: DateTime<Utc>) -> bool {
        now < self.checked_at || (now > self.checked_at && self.due(now))
    }

    pub fn status(&self, now: DateTime<Utc>) -> PropertyStatus {
        if self
            .findings
            .iter()
            .any(|finding| finding.outcome == FindingOutcome::Violation)
        {
            PropertyStatus::Violated
        } else if !self.findings.is_empty() || self.overdue(now) {
            PropertyStatus::Unverified
        } else {
            PropertyStatus::True
        }
    }
}

/// One slot per signed version and subject. A later recurrence reopens the
/// same slot, while an unresolved repeat updates the latest observation.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkItem {
    pub id: String,
    pub opened_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    pub finding: Finding,
}

pub struct Scheduler<C> {
    clock: C,
    inventory_source: String,
    state: State,
    storage: Storage,
}

impl<C: Fn() -> DateTime<Utc>> Scheduler<C> {
    /// Use a service-owned directory distinct from the read-only estate.
    /// The scheduler holds an exclusive writer lock until it is dropped.
    /// Property classes must admit the subjects their scopes can select and
    /// list the property verifier as a deterministic producer.
    pub fn open(directory: &Path, inventory_source: &str, clock: C) -> io::Result<Self> {
        if !inventory_source.starts_with("source:") || !typed_identifier(inventory_source) {
            return Err(invalid("expected a typed inventory source ID"));
        }
        let (storage, state) = Storage::open(directory)?;
        Ok(Self {
            clock,
            inventory_source: inventory_source.into(),
            state,
            storage,
        })
    }

    /// The last committed observation for this ID. The report identifies
    /// its evaluated version and can be older than the current policy.
    pub fn last_report(&self, property: &str) -> Option<&Report> {
        self.state.reports.get(property)
    }

    pub fn work(&self) -> impl Iterator<Item = &WorkItem> {
        self.state.work.values()
    }

    /// Evaluate every due signed property against one dated estate read.
    /// Return the number of current properties evaluated. A new version is
    /// due immediately; work from a replaced version keeps its original test.
    pub fn tick(
        &mut self,
        authority: &AuthorityStore,
        schema: &FactSchema,
        estate: &EstateStore,
    ) -> io::Result<usize> {
        let now = (self.clock)();
        let now = DateTime::from_timestamp(now.timestamp(), 0).expect("valid UTC instant");
        if self
            .state
            .reports
            .values()
            .any(|report| now < report.checked_at)
        {
            return Err(invalid(
                "verification clock moved behind the last completed tick",
            ));
        }
        let policy = authority
            .compile(schema, now)
            .map_err(|error| invalid(error.reason()))?;
        let catalog = policy.catalog();
        let mut due = BTreeMap::new();
        for (id, property) in catalog.properties() {
            let version = document_hash(property.value()).map_err(invalid)?;
            if self
                .last_report(id)
                .is_none_or(|report| report.version != version || report.due(now))
            {
                due.insert(id, (version, property));
            }
        }
        if due.is_empty() {
            return Ok(0);
        }

        let inventory = match estate.snapshot_at(now) {
            Ok(Some((_, snapshot))) => Ok(snapshot),
            Ok(None) => Err(Gap::InventoryMissing),
            Err(_) => Err(Gap::InventoryUnreadable),
        };
        let mut pending = BTreeMap::<&str, BTreeSet<&str>>::new();
        let mut historical = BTreeSet::new();
        for item in self.work().filter(|item| item.closed_at.is_none()) {
            let finding = &item.finding;
            if let Some((current, _)) = due.get(finding.property.as_str()) {
                pending
                    .entry(&finding.version)
                    .or_default()
                    .insert(&finding.subject);
                if current != &finding.version {
                    historical.insert(finding.version.as_str());
                }
            }
        }

        let original = authority
            .activated_properties(&historical)
            .map_err(invalid)?;
        if original.len() != historical.len() {
            return Err(invalid(
                "open work refers to a property version absent from activation history",
            ));
        }
        let mut next = self.state.clone();
        let no_pending = BTreeSet::new();
        for (version, property) in original {
            let (_, passed) = Check::compile(schema, &property)?.evaluate(
                &version,
                inventory.as_ref(),
                &self.inventory_source,
                now,
                &pending[version.as_str()],
                None,
            );
            next.close_work(&version, passed, now);
        }
        for (version, property) in due.values() {
            let (report, passed) = Check::compile(schema, property)?.evaluate(
                version,
                inventory.as_ref(),
                &self.inventory_source,
                now,
                pending.get(version.as_str()).unwrap_or(&no_pending),
                None,
            );
            for finding in &report.findings {
                let document = finding.document().map_err(invalid)?;
                let bound = catalog.bind_finding(&document, PRODUCER).map_err(invalid)?;
                if !bound.is_deterministic() {
                    return Err(invalid(
                        "property findings require a deterministic producer",
                    ));
                }
                next.observe(finding);
            }
            next.close_work(version, passed, now);
            next.reports.insert(report.property.clone(), report);
        }

        self.storage.save(next, &mut self.state)?;
        Ok(due.len())
    }
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
