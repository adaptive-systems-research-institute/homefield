//! What was done and when, kept beside the installation for recovery.

use std::{
    fs::{self, File},
    io::{self, Write},
    net::IpAddr,
    path::PathBuf,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
pub(super) struct Receipt {
    pub(super) at: DateTime<Utc>,
    pub(super) applied: bool,
}

pub(super) struct Receipts(PathBuf);

impl Receipts {
    pub(super) fn open(directory: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&directory)?;
        Ok(Self(directory))
    }

    fn path(&self, address: IpAddr, decision: &str) -> PathBuf {
        let decision = decision.trim_start_matches("sha256:");
        let address = address.to_string().replace(':', "_");
        self.0.join(format!("{address}-{decision}.json"))
    }

    pub(super) fn write(
        &self,
        address: IpAddr,
        decision: &str,
        at: DateTime<Utc>,
        applied: bool,
    ) -> io::Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(&self.0)?;
        serde_json::to_writer(&mut pending, &Receipt { at, applied })?;
        pending.flush()?;
        pending.as_file().sync_all()?;
        pending.persist(self.path(address, decision))?;
        File::open(&self.0)?.sync_all()
    }

    pub(super) fn read(&self, address: IpAddr, decision: &str) -> io::Result<Option<Receipt>> {
        match fs::read(self.path(address, decision)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}
