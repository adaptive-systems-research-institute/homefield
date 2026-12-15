//! Read-only indexes over a validated A.5 snapshot.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use chrono::{DateTime, Utc};

use crate::formats::{Document, FormatError, Kind, Problem, Value};

#[derive(Debug, Default)]
pub struct Snapshot {
    records: BTreeMap<String, Value>,
    addresses: BTreeMap<IpAddr, Option<String>>,
    dependents: BTreeMap<String, BTreeSet<String>>,
    dependencies: BTreeMap<String, BTreeSet<String>>,
}

impl Snapshot {
    /// Build from a readable collection of assets. The caller retains any
    /// intake or read error so a partial read cannot masquerade as an address miss.
    pub fn new(documents: impl IntoIterator<Item = Document>) -> Result<Self, FormatError> {
        let mut snapshot = Self::default();
        for document in documents {
            if document.kind() != Kind::Asset {
                return Err(FormatError::new(
                    Some(Kind::Asset),
                    "/kind",
                    Problem::Invalid,
                    "expected an asset in the snapshot",
                ));
            }
            let record = document.into_value();
            let id = record["id"].as_str().expect("validated ID");
            if snapshot.records.contains_key(id) {
                return Err(FormatError::new(
                    Some(Kind::Asset),
                    "/id",
                    Problem::Invalid,
                    "duplicate asset ID in the snapshot",
                ));
            }
            if let Some(address) = record["address"].as_str() {
                let address = address.parse().expect("validated IP address");
                snapshot
                    .addresses
                    .entry(address)
                    .and_modify(|owner| *owner = None)
                    .or_insert_with(|| Some(id.to_owned()));
            }
            for dependent in ids(&record["dependents"]) {
                snapshot.add_dependency(dependent, id);
            }
            for dependency in ids(&record["depends_on"]) {
                snapshot.add_dependency(id, dependency);
            }
            snapshot.records.insert(id.to_owned(), record);
        }
        Ok(snapshot)
    }

    pub fn asset(&self, id: &str, now: DateTime<Utc>) -> Option<Asset<'_>> {
        self.records.get(id).map(|record| Asset {
            record,
            now,
            fresh: is_fresh(record, now),
            has_dependents: self.dependent_ids(id).next().is_some(),
        })
    }

    pub fn resolve_target(&self, target: &str, now: DateTime<Utc>) -> ResolvedTarget<'_> {
        if let Some(address) = target.strip_prefix("ip_address:") {
            let Ok(address) = address.parse() else {
                return ResolvedTarget::Unknown;
            };
            return match self.addresses.get(&address) {
                Some(Some(id)) => self.resolve_id(id, now),
                Some(None) => ResolvedTarget::Unknown,
                None => ResolvedTarget::UnregisteredAddress(address),
            };
        }
        self.resolve_id(target, now)
    }

    fn resolve_id(&self, id: &str, now: DateTime<Utc>) -> ResolvedTarget<'_> {
        self.asset(id, now)
            .map_or(ResolvedTarget::Unknown, ResolvedTarget::Registered)
    }

    pub(crate) fn dependent_ids(&self, id: &str) -> impl Iterator<Item = &str> {
        self.dependents
            .get(id)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    pub(crate) fn dependency_ids(&self, id: &str) -> impl Iterator<Item = &str> {
        self.dependencies
            .get(id)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    fn add_dependency(&mut self, dependent: &str, dependency: &str) {
        self.dependents
            .entry(dependency.to_owned())
            .or_default()
            .insert(dependent.to_owned());
        self.dependencies
            .entry(dependent.to_owned())
            .or_default()
            .insert(dependency.to_owned());
    }
}

fn ids(array: &Value) -> impl Iterator<Item = &str> {
    array
        .as_array()
        .expect("validated edge list")
        .iter()
        .map(|id| id.as_str().expect("validated asset ID"))
}

#[derive(Clone, Copy, Debug)]
pub struct Asset<'a> {
    record: &'a Value,
    now: DateTime<Utc>,
    fresh: bool,
    has_dependents: bool,
}

impl<'a> Asset<'a> {
    /// Identity remains available even after the record expires.
    pub fn id(self) -> &'a str {
        self.record["id"].as_str().expect("validated ID")
    }

    pub fn is_fresh(self) -> bool {
        self.fresh
    }

    pub(crate) fn record(self) -> &'a Value {
        self.record
    }

    pub(crate) fn fact_is_fresh(self, fact: &Value) -> bool {
        is_fresh(fact, self.now)
    }

    pub fn attribute(self, name: &str) -> Option<&'a Value> {
        if name != "facts"
            && let Some(value) = self.record.get(name)
        {
            return self.is_fresh().then_some(value);
        }
        self.record["facts"]
            .as_array()
            .expect("validated fact list")
            .iter()
            .find(|fact| fact["name"] == name && self.fact_is_fresh(fact))
            .map(|fact| &fact["value"])
    }

    pub(crate) fn criticality(self) -> Option<u8> {
        self.attribute("criticality")
            .and_then(Value::as_u64)
            .map(|value| u8::try_from(value).expect("validated criticality"))
    }
}

fn is_fresh(record: &Value, now: DateTime<Utc>) -> bool {
    let confirmed = DateTime::parse_from_rfc3339(
        record["confirmed"]
            .as_str()
            .expect("validated confirmation time"),
    )
    .expect("validated RFC 3339 timestamp");
    let duration = record["fresh_for"]
        .as_str()
        .expect("validated freshness limit");
    let (digits, unit) = duration.split_at(duration.len() - 1);
    let seconds_per_unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => unreachable!("validated duration unit"),
    };
    // A duration beyond u64::MAX seconds exceeds every representable age.
    let seconds = digits
        .parse::<u64>()
        .unwrap_or(u64::MAX)
        .saturating_mul(seconds_per_unit);
    let elapsed = now.signed_duration_since(confirmed);
    u64::try_from(elapsed.num_seconds()).map_or(true, |whole_seconds| {
        whole_seconds < seconds || (whole_seconds == seconds && elapsed.subsec_nanos() <= 0)
    })
}

#[derive(Clone, Copy, Debug)]
pub enum ResolvedTarget<'a> {
    Registered(Asset<'a>),
    UnregisteredAddress(IpAddr),
    Unknown,
}

impl<'a> ResolvedTarget<'a> {
    pub(crate) fn has_dependents(self) -> Option<bool> {
        match self {
            Self::Registered(asset) => asset.is_fresh().then_some(asset.has_dependents),
            Self::UnregisteredAddress(_) => Some(false),
            Self::Unknown => None,
        }
    }

    pub fn resolved_asset(self) -> Option<&'a str> {
        match self {
            Self::Registered(asset) => Some(asset.id()),
            Self::UnregisteredAddress(_) | Self::Unknown => None,
        }
    }

    pub fn attribute(self, name: &str) -> Option<Cow<'a, Value>> {
        match self {
            Self::Registered(asset) => asset.attribute(name).map(Cow::Borrowed),
            Self::UnregisteredAddress(address) => {
                let value = match name {
                    "type" => Value::from("ip_address"),
                    "address" => Value::from(address.to_string()),
                    "criticality" => Value::from(0),
                    "tags" | "depends_on" | "dependents" => Value::Array(Vec::new()),
                    _ => return None,
                };
                Some(Cow::Owned(value))
            }
            Self::Unknown => None,
        }
    }
}
