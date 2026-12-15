use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::authority::canonical::sha256;

use super::{Finding, Report, WorkItem, invalid};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    format: u8,
    pub(super) reports: BTreeMap<String, Report>,
    pub(super) work: BTreeMap<String, WorkItem>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            format: 1,
            reports: BTreeMap::new(),
            work: BTreeMap::new(),
        }
    }
}

impl State {
    pub(super) fn observe(&mut self, finding: &Finding) {
        let id = work_id(&finding.version, &finding.subject);
        let item = self.work.entry(id.clone()).or_insert_with(|| WorkItem {
            id,
            opened_at: finding.observed,
            closed_at: None,
            finding: finding.clone(),
        });
        if item.closed_at.take().is_some() {
            item.opened_at = finding.observed;
        }
        item.finding.clone_from(finding);
    }

    pub(super) fn close_work(
        &mut self,
        version: &str,
        passed: BTreeSet<String>,
        now: DateTime<Utc>,
    ) {
        for subject in passed {
            if let Some(item) = self.work.get_mut(&work_id(version, &subject))
                && item.closed_at.is_none()
            {
                item.closed_at = Some(now);
            }
        }
    }
}

fn work_id(version: &str, subject: &str) -> String {
    // A version has a fixed-length digest and the separator cannot occur
    // in either component.
    sha256(format!("{version}/{subject}").as_bytes())
}

pub(super) struct Storage {
    path: PathBuf,
    directory: File,
    _lock: File,
}

impl Storage {
    pub(super) fn open(path: &Path) -> io::Result<(Self, State)> {
        fs::create_dir_all(path)?;
        let path = path.canonicalize()?;
        let directory = File::open(&path)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.join(".lock"))?;
        lock.try_lock().map_err(io::Error::from)?;
        let state = match fs::read(path.join("state.json")) {
            Ok(bytes) => serde_json::from_slice::<State>(&bytes).map_err(invalid)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => State::default(),
            Err(error) => return Err(error),
        };
        if state.format != 1 {
            return Err(invalid("unsupported property state format"));
        }
        directory.sync_all()?;
        Ok((
            Self {
                path,
                directory,
                _lock: lock,
            },
            state,
        ))
    }

    pub(super) fn save(&self, next: State, current: &mut State) -> io::Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(&self.path)?;
        serde_json::to_writer(&mut pending, &next)?;
        pending.flush()?;
        pending.as_file().sync_all()?;
        pending
            .persist(self.path.join("state.json"))
            .map_err(|error| error.error)?;
        // After rename, callers and a reopened scheduler must see the same
        // state even if the final directory sync reports an error.
        *current = next;
        self.directory.sync_all()
    }
}
