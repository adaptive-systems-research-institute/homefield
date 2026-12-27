use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use super::{Review, Withdrawal, invalid, sha256};

#[derive(Deserialize, Serialize)]
pub(crate) struct ToolState {
    pub reviewed: String,
    pub withdrawal: Option<Withdrawal>,
    pub observed: Option<String>,
}

impl ToolState {
    pub fn review(self) -> Option<Review> {
        Some(Review {
            reviewed: self.reviewed,
            observed: self.observed,
            reason: self.withdrawal?,
        })
    }
}

/// Files are scoped to the signed version. The authority writer lock protects
/// them. A staged definition has no authority until its pin enters the ledger.
pub(crate) struct ToolStates(PathBuf);

impl ToolStates {
    pub fn open(root: &Path) -> io::Result<Self> {
        let path = root.join("tool-pins");
        fs::create_dir_all(&path)?;
        File::open(root)?.sync_all()?;
        Ok(Self(path))
    }

    pub fn read(&self, pin: &str, expected: &str) -> io::Result<ToolState> {
        let state: ToolState = serde_json::from_slice(&fs::read(self.path(pin))?)?;
        if sha256(state.reviewed.as_bytes()) != expected {
            return Err(invalid(
                "reviewed tool definition does not match the signed pin",
            ));
        }
        Ok(state)
    }

    pub fn stage(&self, pin: &str, reviewed: String) -> io::Result<()> {
        self.write(
            pin,
            &ToolState {
                reviewed,
                withdrawal: None,
                observed: None,
            },
        )
    }

    pub fn withdraw(
        &self,
        pin: &str,
        mut state: ToolState,
        reason: Withdrawal,
        observed: Option<String>,
    ) -> io::Result<()> {
        state.withdrawal = Some(reason);
        state.observed = observed;
        self.write(pin, &state)
    }

    fn path(&self, pin: &str) -> PathBuf {
        self.0.join(format!(
            "{}.json",
            pin.strip_prefix("sha256:").expect("signed pin hash")
        ))
    }

    fn write(&self, pin: &str, state: &ToolState) -> io::Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(&self.0)?;
        serde_json::to_writer(&mut temp, state)?;
        temp.flush()?;
        temp.as_file().sync_all()?;
        temp.persist(self.path(pin))?;
        File::open(&self.0)?.sync_all()
    }
}
