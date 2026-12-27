//! Read-only inventory and telemetry collection for an isolated range.

mod connector;
mod shared_store;

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    estate::{snapshot::Snapshot, store::Observation},
    formats::{Value, decode_signing_draft, typed_identifier, utc_second},
};

pub use connector::{Connector, RangeConnector, ReplayConnector};
pub use shared_store::{SHARED_STORE_CLASS, SHARED_STORE_CLASS_PROPOSAL, SHARED_STORE_PRODUCER};

/// Coverage of an installer-assigned source at the time of collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceStatus {
    pub last_observed: Option<DateTime<Utc>>,
    pub read_error: Option<io::ErrorKind>,
    pub fresh: bool,
}

/// A structured observation. Evidence refers to content kept at the source.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub observed: String,
    pub evidence: String,
    pub activity: Activity,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Activity {
    Network {
        asset: String,
        identity: String,
    },
    Host {
        asset: String,
    },
    Identity {
        identity: String,
    },
    File {
        store: String,
        writer: String,
        reader: String,
    },
    #[cfg(feature = "l11")]
    DecoyContact {
        asset: String,
    },
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Telemetry {
    observed: String,
    #[serde(default)]
    covered_stores: BTreeSet<String>,
    events: Vec<Event>,
}

impl Telemetry {
    fn read(input: &str) -> io::Result<(DateTime<Utc>, Self)> {
        let mut batch: Self = serde_json::from_value(decode_signing_draft(input).map_err(invalid)?)
            .map_err(invalid)?;
        let observed = parse_time(&batch.observed)?;
        batch.observed = time(observed);
        if !batch.covered_stores.iter().all(|id| store_id(id)) {
            return Err(invalid("invalid store coverage"));
        }
        for event in &mut batch.events {
            let valid_ids = match &event.activity {
                Activity::Network { asset, identity } => {
                    typed_identifier(asset) && typed_identifier(identity)
                }
                Activity::Host { asset } => typed_identifier(asset),
                Activity::Identity { identity } => typed_identifier(identity),
                #[cfg(feature = "l11")]
                Activity::DecoyContact { asset } => typed_identifier(asset),
                Activity::File {
                    store,
                    writer,
                    reader,
                } => {
                    batch.covered_stores.contains(store)
                        && typed_identifier(writer)
                        && typed_identifier(reader)
                }
            };
            let event_time = parse_time(&event.observed)?;
            if !valid_ids || !valid_hash(&event.evidence) || event_time > observed {
                return Err(invalid("invalid telemetry event"));
            }
            event.observed = time(event_time);
        }
        Ok((observed, batch))
    }
}

struct Cached<T> {
    last: Option<(DateTime<Utc>, T)>,
    error: Option<io::ErrorKind>,
}

impl<T> Default for Cached<T> {
    fn default() -> Self {
        Self {
            last: None,
            error: None,
        }
    }
}

impl<T: PartialEq> Cached<T> {
    fn update(&mut self, at: DateTime<Utc>, read: io::Result<(DateTime<Utc>, T)>) {
        self.error = match read {
            Ok((observed, value))
                if observed <= at
                    && self.last.as_ref().is_none_or(|(prior, previous)| {
                        observed > *prior || (observed == *prior && value == *previous)
                    }) =>
            {
                self.last = Some((observed, value));
                None
            }
            Ok(_) => Some(io::ErrorKind::InvalidData),
            Err(error) => Some(error.kind()),
        };
    }
}

impl<T> Cached<T> {
    fn observed(&self) -> Option<DateTime<Utc>> {
        self.last.as_ref().map(|(observed, _)| *observed)
    }

    fn status(&self, fresh: bool) -> SourceStatus {
        SourceStatus {
            last_observed: self.observed(),
            read_error: self.error,
            fresh,
        }
    }
}

/// Poll one complete inventory export and the named telemetry exports. The
/// watch map tells which sources can report complete coverage for each store.
pub struct Collector {
    inventory_source: String,
    inventory: Cached<Value>,
    telemetry: BTreeMap<String, Cached<Telemetry>>,
    watch: BTreeMap<String, BTreeSet<String>>,
    #[cfg(feature = "l11")]
    decoy_watches: BTreeMap<String, String>,
    last_poll: Option<DateTime<Utc>>,
}

impl Collector {
    pub fn new(
        inventory_source: String,
        telemetry_sources: BTreeSet<String>,
        watch: BTreeMap<String, BTreeSet<String>>,
    ) -> io::Result<Self> {
        if !source_id(&inventory_source)
            || telemetry_sources.contains(&inventory_source)
            || !telemetry_sources.iter().all(|id| source_id(id))
            || !watch.iter().all(|(store, sources)| {
                store_id(store) && !sources.is_empty() && sources.is_subset(&telemetry_sources)
            })
        {
            return Err(invalid("invalid source or watch configuration"));
        }
        Ok(Self {
            inventory_source,
            inventory: Cached::default(),
            telemetry: telemetry_sources
                .into_iter()
                .map(|id| (id, Cached::default()))
                .collect(),
            watch,
            #[cfg(feature = "l11")]
            decoy_watches: BTreeMap::new(),
            last_poll: None,
        })
    }

    /// Assign a telemetry source to each decoy asset before collection. The
    /// installer supplies only asset IDs on systems it has verified as owned.
    #[cfg(feature = "l11")]
    pub fn watch_owned_decoys(mut self, watches: BTreeMap<String, String>) -> io::Result<Self> {
        if self.last_poll.is_some()
            || !watches.iter().all(|(asset, source)| {
                typed_identifier(asset) && self.telemetry.contains_key(source)
            })
        {
            return Err(invalid("invalid decoy watch configuration"));
        }
        self.decoy_watches = watches;
        Ok(self)
    }

    /// The caller owns the clock. Start a new collector to rewind a replay.
    pub fn poll(
        &mut self,
        connector: &(impl Connector + ?Sized),
        at: DateTime<Utc>,
    ) -> io::Result<SensingSnapshot> {
        if self.last_poll.is_some_and(|prior| at < prior) {
            return Err(invalid("collection clock moved backwards"));
        }
        self.last_poll = Some(at);
        self.inventory.update(
            at,
            connector
                .read(&self.inventory_source, at)
                .and_then(|input| self.read_inventory(&input)),
        );
        for (id, cached) in &mut self.telemetry {
            cached.update(
                at,
                connector
                    .read(id, at)
                    .and_then(|input| Telemetry::read(&input)),
            );
        }

        let estate = self.estate()?;
        let fresh = |id| {
            estate
                .as_ref()
                .and_then(|estate| estate.asset(id, at))
                .is_some_and(|asset| asset.is_fresh())
        };
        let mut status = BTreeMap::from([(
            self.inventory_source.clone(),
            self.inventory.status(fresh(&self.inventory_source)),
        )]);
        let mut current = BTreeMap::new();
        for (id, cached) in &self.telemetry {
            let state = cached.status(fresh(id));
            status.insert(id.clone(), state);
            if state.fresh
                && state.read_error.is_none()
                && let Some((_, report)) = &cached.last
            {
                current.insert(id.clone(), report.clone());
            }
        }

        let inventory_readable =
            status[&self.inventory_source].fresh && self.inventory.error.is_none();
        Ok(SensingSnapshot {
            at,
            estate,
            status,
            current,
            watch: self.watch.clone(),
            #[cfg(feature = "l11")]
            decoy_watches: self.decoy_watches.clone(),
            inventory_readable,
        })
    }

    fn read_inventory(&self, input: &str) -> io::Result<(DateTime<Utc>, Value)> {
        let (observed, value, _) = Observation::read(input)?;
        let assets = value["assets"].as_array().expect("validated assets");
        if std::iter::once(&self.inventory_source)
            .chain(self.telemetry.keys())
            .any(|id| {
                !assets
                    .iter()
                    .any(|asset| asset["id"] == *id && asset["type"] == "source")
            })
        {
            return Err(invalid("inventory lacks a configured source record"));
        }
        let confirmed = |record: &Value| confirmation_time(record) <= observed;
        if !assets.iter().all(|asset| {
            confirmed(asset)
                && asset["facts"]
                    .as_array()
                    .expect("validated facts")
                    .iter()
                    .all(confirmed)
        }) || value["write_access"]
            .as_object()
            .is_some_and(|grants| !grants.values().all(confirmed))
        {
            return Err(invalid("inventory contains a future confirmation"));
        }
        Ok((observed, value))
    }

    fn estate(&self) -> io::Result<Option<Snapshot>> {
        let Some((_, mut inventory)) = self.inventory.last.clone() else {
            return Ok(None);
        };
        // A topology export declares each feed's ancestry. A channel's last
        // read can age that record sooner than the topology record itself.
        let assets = inventory["assets"]
            .as_array_mut()
            .expect("validated assets");
        let mut unobserved = Vec::new();
        for asset in assets {
            let id = asset["id"].as_str().expect("validated ID");
            let Some(feed) = self.telemetry.get(id) else {
                continue;
            };
            let Some(observed) = feed.observed() else {
                unobserved.push(id.to_owned());
                continue;
            };
            if confirmation_time(asset) > observed {
                asset["confirmed"] = json!(time(observed));
            }
        }
        let (_, _, mut estate) = Observation::read(&inventory.to_string())?;
        for id in unobserved {
            estate.mark_unobserved(id);
        }
        Ok(Some(estate))
    }
}

pub struct SensingSnapshot {
    at: DateTime<Utc>,
    estate: Option<Snapshot>,
    status: BTreeMap<String, SourceStatus>,
    current: BTreeMap<String, Telemetry>,
    watch: BTreeMap<String, BTreeSet<String>>,
    #[cfg(feature = "l11")]
    decoy_watches: BTreeMap<String, String>,
    inventory_readable: bool,
}

impl SensingSnapshot {
    /// Absent until a valid complete inventory has been read.
    pub fn estate(&self) -> Option<&Snapshot> {
        self.estate.as_ref()
    }

    pub fn sources(&self) -> &BTreeMap<String, SourceStatus> {
        &self.status
    }

    #[cfg(feature = "l11")]
    pub(crate) fn decoy_source(&self, asset: &str) -> Option<&str> {
        self.decoy_watches.get(asset).map(String::as_str)
    }

    #[cfg(feature = "l11")]
    pub(crate) fn current_inventory(&self) -> Option<(&Snapshot, DateTime<Utc>)> {
        self.estate()
            .filter(|_| self.inventory_readable)
            .map(|estate| (estate, self.at))
    }

    /// Fresh, readable telemetry, with the source that supplied each event.
    pub fn events(&self) -> impl Iterator<Item = (&str, &Event)> {
        self.current
            .iter()
            .flat_map(|(source, export)| export.events.iter().map(|event| (source.as_str(), event)))
    }
}

fn parse_time(value: &str) -> io::Result<DateTime<Utc>> {
    if !utc_second(value) {
        return Err(invalid("expected a UTC second"));
    }
    value.parse().map_err(invalid)
}

fn confirmation_time(record: &Value) -> DateTime<Utc> {
    record["confirmed"]
        .as_str()
        .expect("validated confirmation time")
        .parse()
        .expect("validated time")
}

fn time(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn valid_hash(hash: &str) -> bool {
    hash.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    })
}

fn source_id(value: &str) -> bool {
    value.starts_with("source:") && typed_identifier(value)
}

fn store_id(value: &str) -> bool {
    value.starts_with("store:") && typed_identifier(value)
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
