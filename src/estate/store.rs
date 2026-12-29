//! Local, immutable estate observations. Each file is a complete revision of
//! the observed map. The observation time selects a revision. A separate
//! caller-supplied clock determines which facts in that revision are fresh.
//!
//! Format 1 holds `format: 1`, a UTC second in `observed`, and complete A.5
//! records in `assets`. Optional `write_access` entries are keyed by store
//! ID. Each entry has independent `source`, `confirmed` and `fresh_for`
//! fields and a complete `grants` list. A grant names a `workload` asset
//! (agent or service), an `identity` asset and a local numeric `credential_id`.
//! An empty list records a confirmed absence of automated write access.
//! See `tests/fixtures/estate/versioned.yaml` for a complete example.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;

use crate::formats::{Value, decode_signing_draft, utc_second};

use super::{permissions::WriteInventory, snapshot::Snapshot};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    format: u8,
    observed: String,
    assets: Vec<Value>,
    #[serde(default)]
    write_access: BTreeMap<String, WriteInventory>,
}

impl Observation {
    pub(crate) fn read(input: &str) -> io::Result<(DateTime<Utc>, Value, Snapshot)> {
        let value = decode_signing_draft(input).map_err(invalid)?;
        let record: Self = serde_json::from_value(value.clone()).map_err(|_| {
            invalid("expected a complete estate observation with numeric credential IDs")
        })?;
        if record.format != 1 || !utc_second(&record.observed) {
            return Err(invalid(
                "expected estate format 1 and a UTC observation time",
            ));
        }
        let observed = record.observed.parse().map_err(invalid)?;
        let snapshot = Snapshot::from_observation(record.assets, record.write_access)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok((observed, value, snapshot))
    }
}

pub struct EstateStore {
    directory: PathBuf,
}

impl EstateStore {
    pub fn open(directory: impl AsRef<Path>) -> io::Result<Self> {
        let directory = directory.as_ref().to_owned();
        fs::create_dir_all(&directory)?;
        Ok(Self { directory })
    }

    /// Import a complete format-1 observation in YAML 1.2 or JSON. Reimporting
    /// the same content is safe. A conflicting revision at that instant fails.
    /// The resulting timestamp is the key for exact replay.
    pub fn import(&self, input: &str) -> io::Result<DateTime<Utc>> {
        let (observed, value, _) = Observation::read(input)?;
        let directory = File::open(&self.directory)?;
        let path = self.path(observed);
        let mut pending = tempfile::NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(&mut pending, &value)?;
        pending.flush()?;
        pending.as_file().sync_all()?;
        if let Err(error) = pending.persist_noclobber(&path) {
            if error.error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error.error);
            }
            let existing = fs::read_to_string(&path)?;
            let (_, existing, _) = Observation::read(&existing)?;
            if existing != value {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a different estate observation already exists at this instant",
                ));
            }
        }
        directory.sync_all()?;
        Ok(observed)
    }

    /// Open the exact committed revision. An unreadable revision is an error.
    pub fn snapshot(&self, observed: DateTime<Utc>) -> io::Result<Option<Snapshot>> {
        let input = match fs::read_to_string(self.path(observed)) {
            Ok(input) => input,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let (stored, _, snapshot) = Observation::read(&input)?;
        if stored != observed {
            return Err(invalid(
                "estate observation time does not match its filename",
            ));
        }
        Ok(Some(snapshot))
    }

    /// Open the latest observation at or before the supplied instant.
    pub fn snapshot_at(&self, at: DateTime<Utc>) -> io::Result<Option<(DateTime<Utc>, Snapshot)>> {
        let Some(observed) = self.latest_timestamp(at)? else {
            return Ok(None);
        };
        self.snapshot(observed)?
            .map(|snapshot| Some((observed, snapshot)))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "estate revision disappeared"))
    }

    /// Read the raw JSON of the latest observation at or before `at`.
    #[cfg(target_os = "linux")]
    pub(crate) fn latest_observation(
        &self,
        at: DateTime<Utc>,
    ) -> io::Result<Option<(DateTime<Utc>, Value)>> {
        let Some(observed) = self.latest_timestamp(at)? else {
            return Ok(None);
        };
        let input = fs::read_to_string(self.path(observed))?;
        let (stored, value, _) = Observation::read(&input)?;
        if stored != observed {
            return Err(invalid(
                "estate observation time does not match its filename",
            ));
        }
        Ok(Some((observed, value)))
    }

    fn latest_timestamp(&self, at: DateTime<Utc>) -> io::Result<Option<DateTime<Utc>>> {
        let mut latest = None;
        for entry in fs::read_dir(&self.directory)? {
            let path = entry?.path();
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            let observed = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .filter(|stem| utc_second(stem))
                .ok_or_else(|| invalid("invalid estate observation filename"))?
                .parse::<DateTime<Utc>>()
                .map_err(invalid)?;
            if observed <= at && latest.is_none_or(|prior| observed > prior) {
                latest = Some(observed);
            }
        }
        Ok(latest)
    }

    fn path(&self, observed: DateTime<Utc>) -> PathBuf {
        self.directory.join(format!(
            "{}.json",
            observed.to_rfc3339_opts(SecondsFormat::AutoSi, true)
        ))
    }
}

#[cfg(unix)]
pub(crate) fn unsupported_asset(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<crate::formats::FormatError>())
        .is_some_and(|cause| {
            cause.kind == Some(crate::formats::Kind::Asset)
                && cause.problem == crate::formats::Problem::Unsupported
        })
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
