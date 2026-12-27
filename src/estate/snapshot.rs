//! Read-only indexes over a validated A.5 snapshot.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
};

use chrono::{DateTime, Utc};

use crate::formats::{
    Document, FormatError, Kind, Problem, Value, typed_identifier, validate_asset_observation,
};

use super::permissions::WriteInventory;
pub use super::permissions::Writer;

#[derive(Debug, Default)]
pub struct Snapshot {
    records: BTreeMap<String, Value>,
    nonconforming: BTreeMap<String, FormatError>,
    addresses: BTreeMap<IpAddr, Option<String>>,
    dependents: BTreeMap<String, BTreeSet<String>>,
    dependencies: BTreeMap<String, BTreeSet<String>>,
    attributes: BTreeMap<&'static str, BTreeMap<String, BTreeSet<String>>>,
    write_access: BTreeMap<String, WriteInventory>,
    unobserved: BTreeSet<String>,
}

impl Snapshot {
    /// Build from a readable collection of assets. The caller retains any
    /// intake or read error so a partial read cannot masquerade as an address miss.
    pub fn new(documents: impl IntoIterator<Item = Document>) -> Result<Self, FormatError> {
        let mut snapshot = Self::default();
        for document in documents {
            snapshot.register_asset(document)?;
        }
        Ok(snapshot)
    }

    pub(crate) fn register_asset(&mut self, document: Document) -> Result<(), FormatError> {
        if document.kind() != Kind::Asset {
            return Err(FormatError::new(
                Some(Kind::Asset),
                "/kind",
                Problem::Invalid,
                "expected an asset in the snapshot",
            ));
        }
        self.insert(document.into_value(), None)
    }

    pub(super) fn from_observation(
        records: Vec<Value>,
        write_access: BTreeMap<String, WriteInventory>,
    ) -> Result<Self, FormatError> {
        let mut snapshot = Self::default();
        for record in records {
            let collision = validate_asset_observation(&record)?;
            snapshot.insert(record, collision)?;
        }
        for (id, inventory) in &write_access {
            if snapshot
                .records
                .get(id)
                .is_none_or(|record| record["type"] != "store")
                || !inventory.is_valid()
            {
                return Err(FormatError::new(
                    Some(Kind::Asset),
                    "/write_access",
                    Problem::Invalid,
                    "write access must describe a known store with dated grants and typed IDs",
                ));
            }
        }
        snapshot.write_access = write_access;
        Ok(snapshot)
    }

    fn insert(&mut self, record: Value, collision: Option<FormatError>) -> Result<(), FormatError> {
        let id = record["id"].as_str().expect("validated ID");
        if self.records.contains_key(id) {
            return Err(FormatError::new(
                Some(Kind::Asset),
                "/id",
                Problem::Invalid,
                "duplicate asset ID in the snapshot",
            ));
        }
        if let Some(address) = record["address"].as_str() {
            let address = address.parse().expect("validated IP address");
            self.addresses
                .entry(address)
                .and_modify(|owner| *owner = None)
                .or_insert_with(|| Some(id.to_owned()));
        }
        for dependent in ids(&record["dependents"]) {
            self.add_dependency(dependent, id);
        }
        for dependency in ids(&record["depends_on"]) {
            self.add_dependency(id, dependency);
        }
        if let Some(error) = collision {
            self.nonconforming.insert(id.to_owned(), error);
        } else {
            for name in ["owner", "type", "criticality", "tags", "reachable_by"] {
                self.index(id, name, &record[name]);
            }
            for fact in facts(&record) {
                match fact["name"].as_str() {
                    Some("identities") => self.index(id, "identities", &fact["value"]),
                    Some("privileges") => self.index(id, "privileges", &fact["value"]),
                    _ => {}
                }
            }
        }
        self.records.insert(id.to_owned(), record);
        Ok(())
    }

    fn index(&mut self, id: &str, name: &'static str, value: &Value) {
        for item in value
            .as_array()
            .map_or(std::slice::from_ref(value), Vec::as_slice)
        {
            self.attributes
                .entry(name)
                .or_default()
                .entry(item.to_string())
                .or_default()
                .insert(id.to_owned());
        }
    }

    pub fn assets(&self, now: DateTime<Utc>) -> impl Iterator<Item = Asset<'_>> {
        self.records
            .keys()
            .filter_map(move |id| self.asset(id, now))
    }

    /// The inventory for routine first-party work. Policy and sensing can
    /// still resolve decoys through the complete snapshot.
    pub fn routine_assets(&self, now: DateTime<Utc>) -> impl Iterator<Item = Asset<'_>> {
        self.assets(now).filter(|asset| !asset.is_decoy())
    }

    #[cfg(all(unix, feature = "l11"))]
    pub(crate) fn is_decoy_target(&self, target: &str, now: DateTime<Utc>) -> bool {
        if self.asset(target, now).is_some_and(Asset::is_decoy) {
            return true;
        }
        let address = target.strip_prefix("ip_address:").unwrap_or(target);
        let Ok(address) = address.parse::<IpAddr>() else {
            return false;
        };
        // Cover alternate address spellings and ambiguous address records.
        self.assets(now).any(|asset| {
            asset.is_decoy()
                && asset.record()["address"]
                    .as_str()
                    .and_then(|text| text.parse().ok())
                    == Some(address)
        })
    }

    /// Query a fresh owner, type or criticality, or membership in tags,
    /// reachable_by, identities or privileges. JSON null selects explicitly
    /// unknown criticality while that field's record is still fresh.
    pub fn indexed_assets<'a>(
        &'a self,
        name: &'a str,
        value: &Value,
        now: DateTime<Utc>,
    ) -> impl Iterator<Item = Asset<'a>> {
        self.attributes
            .get(name)
            .and_then(|index| index.get(&value.to_string()))
            .into_iter()
            .flatten()
            .filter_map(move |id| self.asset(id, now))
            .filter(move |asset| asset.attribute(name).is_some())
    }

    pub fn asset(&self, id: &str, now: DateTime<Utc>) -> Option<Asset<'_>> {
        let error = self.nonconforming.get(id);
        self.records.get(id).map(|record| Asset {
            snapshot: self,
            record,
            now,
            fresh: error.is_none() && !self.unobserved.contains(id) && is_fresh(record, now),
            error,
        })
    }

    /// Keep declared edges to a source whose feed has never been readable.
    pub(crate) fn mark_unobserved(&mut self, id: String) {
        self.unobserved.insert(id);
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

    /// Declared edges, including endpoints whose freshness is unknown.
    pub fn dependent_ids(&self, id: &str) -> impl Iterator<Item = &str> {
        self.dependents
            .get(id)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    /// Declared edges, including endpoints whose freshness is unknown.
    pub fn dependency_ids(&self, id: &str) -> impl Iterator<Item = &str> {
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

    pub(crate) fn fresh_asset(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Asset<'_>>, &FormatError> {
        let asset = self.asset(id, now);
        if let Some(error) = asset.and_then(Asset::validation_error) {
            return Err(error);
        }
        Ok(asset.filter(|asset| asset.is_fresh()))
    }

    /// All distinct transitive dependents, excluding the starting asset even
    /// in cyclic graphs. An incomplete traversal gives an unknown count.
    pub fn dependents(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<BTreeSet<&str>>, &FormatError> {
        let Some(root) = self.fresh_asset(id, now)? else {
            return Ok(None);
        };
        let mut visited = BTreeSet::from([root.id()]);
        let mut pending = vec![root.id()];
        let mut complete = true;
        while let Some(id) = pending.pop() {
            for dependent in self.dependent_ids(id) {
                if !visited.insert(dependent) {
                    continue;
                }
                if self.fresh_asset(dependent, now)?.is_some() {
                    pending.push(dependent);
                } else {
                    complete = false;
                }
            }
        }
        visited.remove(root.id());
        Ok(complete.then_some(visited))
    }

    pub fn shared_writable_stores(&self, now: DateTime<Utc>) -> impl Iterator<Item = Asset<'_>> {
        self.assets(now)
            .filter(|asset| asset.attribute("type").and_then(Value::as_str) == Some("store"))
            .filter(|asset| asset.shared_writable() == Some(true))
    }
}

fn ids(array: &Value) -> impl Iterator<Item = &str> {
    array
        .as_array()
        .expect("validated edge list")
        .iter()
        .map(|id| id.as_str().expect("validated asset ID"))
}

fn facts(record: &Value) -> impl Iterator<Item = &Value> {
    record["facts"]
        .as_array()
        .expect("validated fact list")
        .iter()
}

#[derive(Clone, Copy, Debug)]
pub struct Asset<'a> {
    snapshot: &'a Snapshot,
    record: &'a Value,
    now: DateTime<Utc>,
    fresh: bool,
    error: Option<&'a FormatError>,
}

impl<'a> Asset<'a> {
    /// Identity remains available even after the record expires.
    pub fn id(self) -> &'a str {
        self.record["id"].as_str().expect("validated ID")
    }

    /// Even a stale or nonconforming marked record excludes routine visits.
    pub fn is_decoy(self) -> bool {
        cfg!(feature = "l11") && self.record["decoy"] == true
    }

    pub fn is_fresh(self) -> bool {
        self.fresh
    }

    pub fn validation_error(self) -> Option<&'a FormatError> {
        self.error
    }

    pub(crate) fn record(self) -> &'a Value {
        self.record
    }

    pub(crate) fn fact_is_fresh(self, fact: &Value) -> bool {
        is_fresh(fact, self.now)
    }

    /// Source IDs for the observed inputs a condition may use. Include
    /// stale inputs so a verification gap keeps its evidence attribution.
    pub(crate) fn condition_sources(self, attributes: &BTreeSet<String>) -> BTreeSet<&'a str> {
        let source = |record: &'a Value| record["source"].as_str().expect("validated source");
        let mut sources = BTreeSet::from([source(self.record)]);
        for fact in facts(self.record) {
            if attributes.contains("facts") || attributes.contains(fact["name"].as_str().unwrap()) {
                sources.insert(source(fact));
            }
        }
        if attributes.contains("dependent_count") {
            let mut visited = BTreeSet::from([self.id()]);
            let mut pending = vec![self.id()];
            while let Some(id) = pending.pop() {
                for dependent in self.snapshot.dependent_ids(id) {
                    if visited.insert(dependent)
                        && let Some(asset) = self.snapshot.asset(dependent, self.now)
                    {
                        sources.insert(source(asset.record));
                        if asset.is_fresh() {
                            pending.push(dependent);
                        }
                    }
                }
            }
        }
        if attributes.contains("admin_reachable_within_two_steps") {
            sources.extend(self.short_admin_path().1);
        }
        if [
            "shared_writable",
            "writers",
            "agent_writers_sharing_a_credential",
        ]
        .iter()
        .any(|name| attributes.contains(*name))
            && let Some(inventory) = self.snapshot.write_access.get(self.id())
        {
            sources.insert(&inventory.source);
            for grant in &inventory.grants {
                for id in [grant.workload(), grant.identity()] {
                    if let Some(asset) = self.snapshot.asset(id, self.now) {
                        sources.insert(source(asset.record));
                    }
                }
            }
        }
        sources
    }

    /// Return a named fact with its own provenance and confirmation time.
    pub fn fact(self, name: &str) -> Option<&'a Value> {
        if self.error.is_some() {
            return None;
        }
        facts(self.record).find(|fact| fact["name"] == name)
    }

    /// Return a fresh observed value. For graph-derived attributes use the
    /// typed query methods or the resolved target's condition attributes.
    pub fn attribute(self, name: &str) -> Option<&'a Value> {
        if self.error.is_some() {
            return None;
        }
        if name != "facts"
            && let Some(value) = self.record.get(name)
        {
            return self.is_fresh().then_some(value);
        }
        self.fact(name)
            .filter(|fact| self.fact_is_fresh(fact))
            .map(|fact| &fact["value"])
    }

    pub fn criticality(self) -> Option<u8> {
        self.attribute("criticality")
            .and_then(Value::as_u64)
            .map(|value| u8::try_from(value).expect("validated criticality"))
    }

    pub fn dependent_count(self) -> Option<usize> {
        self.dependent_count_checked().ok().flatten()
    }

    pub(crate) fn dependent_count_checked(self) -> Result<Option<usize>, &'a FormatError> {
        Ok(self
            .snapshot
            .dependents(self.id(), self.now)?
            .map(|ids| ids.len()))
    }

    /// A known, complete set of grants, including the identity behind each
    /// write privilege. An expired or incomplete inventory gives no answer.
    pub fn write_grants(self) -> Option<&'a [Writer]> {
        self.write_grants_checked().ok().flatten()
    }

    pub(crate) fn write_grants_checked(self) -> Result<Option<&'a [Writer]>, &'a FormatError> {
        let Some(inventory) = self.snapshot.write_access.get(self.id()) else {
            return Ok(None);
        };
        if !self.is_fresh() || !inventory.is_fresh(self.now) {
            return Ok(None);
        }
        let mut complete = true;
        for grant in &inventory.grants {
            let kind = |id| {
                Ok(self
                    .snapshot
                    .fresh_asset(id, self.now)?
                    .and_then(|asset| asset.attribute("type"))
                    .and_then(Value::as_str))
            };
            let workload = kind(grant.workload())?;
            let identity = kind(grant.identity())?;
            complete &=
                matches!(workload, Some("agent" | "service")) && identity == Some("identity");
        }
        Ok(complete.then_some(inventory.grants.as_slice()))
    }

    pub(crate) fn has_write_inventory(self) -> bool {
        self.snapshot.write_access.contains_key(self.id())
    }

    pub fn writers(self) -> Option<BTreeSet<&'a str>> {
        Some(self.write_grants()?.iter().map(Writer::workload).collect())
    }

    pub fn shared_writable(self) -> Option<bool> {
        if self.has_write_inventory() {
            return self.writers().map(|writers| writers.len() > 1);
        }
        self.attribute("shared_writable").and_then(Value::as_bool)
    }

    /// Return the distinct agent workloads in shared write credential groups.
    /// Credential IDs stay inside the grouping operation.
    pub fn agents_sharing_write_credentials(self) -> Option<BTreeSet<&'a str>> {
        let mut groups = BTreeMap::<_, BTreeSet<_>>::new();
        for grant in self.write_grants()? {
            let workload = self.snapshot.asset(grant.workload(), self.now)?;
            if workload.attribute("type")? == "agent" {
                groups
                    .entry(grant.credential_id)
                    .or_default()
                    .insert(grant.workload());
            }
        }
        Some(
            groups
                .into_values()
                .filter(|group| group.len() > 1)
                .flatten()
                .collect(),
        )
    }

    pub fn agent_writers_sharing_a_credential(self) -> Option<usize> {
        self.agents_sharing_write_credentials()
            .map(|agents| agents.len())
    }

    /// Follow explicit identity delegation. A confirmed short path is enough
    /// to answer true. Answer false only if every path through two steps was
    /// readable, including the administrator label on each endpoint.
    fn short_admin_path(self) -> (Option<bool>, BTreeSet<&'a str>) {
        let mut sources = BTreeSet::new();
        if self.attribute("type").and_then(Value::as_str) != Some("identity") {
            return (None, sources);
        }
        let mut pending = VecDeque::from([(self.id(), 0)]);
        let mut visited = BTreeSet::from([self.id()]);
        let mut complete = true;
        let mut found = false;
        while let Some((id, depth)) = pending.pop_front() {
            let Some(asset) = self.snapshot.asset(id, self.now) else {
                complete = false;
                continue;
            };
            sources.insert(asset.record["source"].as_str().expect("validated source"));
            if asset.attribute("type").and_then(Value::as_str) != Some("identity") {
                complete = false;
                continue;
            }
            let tags = asset.attribute("tags").and_then(Value::as_array);
            found |= tags.is_some_and(|tags| tags.iter().any(|tag| tag == "administrator"));
            if depth == 2 {
                continue;
            }
            if let Some(fact) = asset.fact("access_delegates") {
                sources.insert(fact["source"].as_str().expect("validated source"));
            }
            let Some(next) = asset
                .attribute("access_delegates")
                .and_then(Value::as_array)
            else {
                complete = false;
                continue;
            };
            for endpoint in next {
                match endpoint
                    .as_str()
                    .filter(|id| id.starts_with("identity:") && typed_identifier(id))
                {
                    Some(id) if visited.insert(id) => pending.push_back((id, depth + 1)),
                    Some(_) => {}
                    None => complete = false,
                }
            }
        }
        ((found || complete).then_some(found), sources)
    }
}

fn is_fresh(record: &Value, now: DateTime<Utc>) -> bool {
    fresh_at(
        record["confirmed"]
            .as_str()
            .expect("validated confirmation time"),
        record["fresh_for"]
            .as_str()
            .expect("validated freshness limit"),
        now,
    )
}

pub(super) fn fresh_at(confirmed: &str, duration: &str, now: DateTime<Utc>) -> bool {
    let confirmed = DateTime::parse_from_rfc3339(confirmed).expect("validated RFC 3339 timestamp");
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
            Self::Registered(asset) => asset
                .is_fresh()
                .then(|| asset.snapshot.dependent_ids(asset.id()).next().is_some()),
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
            Self::Registered(asset) => match name {
                "dependent_count" => asset.dependent_count().map(Value::from).map(Cow::Owned),
                "writers" => asset.writers().map(Value::from_iter).map(Cow::Owned),
                "agent_writers_sharing_a_credential" => asset
                    .agent_writers_sharing_a_credential()
                    .map(Value::from)
                    .map(Cow::Owned),
                "shared_writable" => asset.shared_writable().map(Value::from).map(Cow::Owned),
                "admin_reachable_within_two_steps" => {
                    asset.short_admin_path().0.map(Value::from).map(Cow::Owned)
                }
                _ => asset.attribute(name).map(Cow::Borrowed),
            },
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
