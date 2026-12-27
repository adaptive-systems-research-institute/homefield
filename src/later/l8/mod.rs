//! L8 proposals are review artifacts in the knowledge plane. The signed
//! grant submission path owns bindings, quorum and policy activation.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::{fs::File, io::Write};

use chrono::{DateTime, Utc};
use serde_json::json;

use crate::{
    authority::canonical::sha256,
    formats::{Document, Kind, Value, identifier},
};

pub(crate) struct Proposals(PathBuf);

impl Proposals {
    pub(crate) fn view(root: &Path, shadow: bool) -> Self {
        Self(root.join(if shadow {
            "shadow-grant-proposals"
        } else {
            "grant-proposals"
        }))
    }

    #[cfg(unix)]
    pub(crate) fn open(root: &Path, shadow: bool) -> io::Result<Self> {
        let store = Self::view(root, shadow);
        fs::create_dir_all(&store.0)?;
        File::open(root)?.sync_all()?;
        Ok(store)
    }

    #[cfg(unix)]
    pub(crate) fn submit(&self, proposal: &Document, received: DateTime<Utc>) -> io::Result<()> {
        let id = proposal.value()["id"].as_str().expect("proposal ID");
        let mut pending = tempfile::NamedTempFile::new_in(&self.0)?;
        serde_json::to_writer(
            &mut pending,
            &json!({"received": received, "proposal": proposal.value()}),
        )?;
        pending.flush()?;
        pending.as_file().sync_all()?;
        if let Err(error) = pending.persist_noclobber(self.path(id))
            && (error.error.kind() != io::ErrorKind::AlreadyExists
                || !self
                    .review(id)
                    .is_ok_and(|stored| stored["proposal"] == *proposal.value()))
        {
            return Err(error.error);
        }
        File::open(&self.0)?.sync_all()
    }

    pub(crate) fn review(&self, id: &str) -> io::Result<Value> {
        if !identifier(id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid proposal ID",
            ));
        }
        #[derive(serde::Deserialize)]
        struct Stored {
            received: DateTime<Utc>,
            proposal: Value,
        }

        let Stored { received, proposal } = serde_json::from_slice(&fs::read(self.path(id))?)?;
        let proposal =
            Document::from_value(proposal, Kind::GrantProposal).map_err(io::Error::other)?;
        if proposal.value()["id"] != id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proposal ID mismatch",
            ));
        }
        Ok(json!({"state": "proposed", "received": received, "proposal": proposal.into_value()}))
    }

    fn path(&self, id: &str) -> PathBuf {
        let hash = sha256(id.as_bytes());
        self.0.join(format!("{}.json", &hash[7..]))
    }
}
