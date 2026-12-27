//! Durable proposal bindings and independently readable signed policy inputs.
//! Only the ledger commits authority. Staged files without a commit are inert.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use crate::{
    formats::{Document, Kind, Value},
    gate::decide::PolicyUnavailable,
};

use super::{history::PolicyDocument, invalid};

pub(super) struct Storage {
    pub(super) evidence: PathBuf,
    pub(super) documents: PathBuf,
    proposals: PathBuf,
}

impl Storage {
    pub(super) fn open(root: &Path) -> io::Result<Self> {
        let files = Self {
            evidence: root.join("evidence"),
            documents: root.join("documents"),
            proposals: root.join("proposals"),
        };
        for path in [&files.evidence, &files.documents, &files.proposals] {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => {}
                Err(error) => return Err(error),
            }
        }
        File::open(root)?.sync_all()?;
        Ok(files)
    }

    pub(super) fn stage(&self, entry: &PolicyDocument) -> io::Result<()> {
        write(&self.documents, &filename(entry), entry.document.value())
    }

    pub(super) fn verify(&self, entry: &PolicyDocument) -> Result<(), PolicyUnavailable> {
        let kind = entry.document.kind();
        let unreadable = || match kind {
            Kind::Signers => PolicyUnavailable::Signers,
            Kind::Defaults => PolicyUnavailable::Defaults,
            #[cfg(feature = "l7")]
            Kind::Layer => PolicyUnavailable::Locks,
            Kind::Grant => PolicyUnavailable::Grant(
                entry.document.value()["id"]
                    .as_str()
                    .expect("grant ID")
                    .into(),
            ),
            _ => PolicyUnavailable::Catalog,
        };
        if !entry.document.supported_policy_fields() {
            return Err(unreadable());
        }
        let bytes = fs::read(self.documents.join(filename(entry))).map_err(|_| unreadable())?;
        let mut stored: Value = serde_json::from_slice(&bytes).map_err(|_| unreadable())?;
        let expected = entry.document.value();
        if kind == Kind::Defaults
            && stored.is_object()
            && ["locks", "protected"]
                .iter()
                .any(|field| stored.get(*field) != expected.get(*field))
        {
            return Err(PolicyUnavailable::Locks);
        }
        if kind == Kind::Grant
            && let Some(object) = stored.as_object_mut()
        {
            // Grant state comes from the verified history and current time.
            object.insert("state".into(), expected["state"].clone());
        }
        if &stored != expected {
            return Err(unreadable());
        }
        Ok(())
    }

    pub(super) fn proposal(&self, id: &str) -> io::Result<Option<Document>> {
        let bytes = match fs::read(self.proposals.join(format!("{id}.json"))) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut value: Value = serde_json::from_slice(&bytes).map_err(invalid)?;
        if value["id"] != id {
            return Err(invalid("proposal does not match its reserved identifier"));
        }
        value["state"] = Value::String("proposed".into());
        Ok(Some(
            Document::from_value(value, Kind::Grant).map_err(invalid)?,
        ))
    }

    pub(super) fn save_proposal(&self, id: &str, document: &Document) -> io::Result<()> {
        write(&self.proposals, &format!("{id}.json"), document.value())
    }

    pub(super) fn sync_proposals(&self) -> io::Result<()> {
        File::open(&self.proposals)?.sync_all()
    }
}

fn filename(entry: &PolicyDocument) -> String {
    format!(
        "{}.json",
        entry.hash.strip_prefix("sha256:").expect("document hash")
    )
}

pub(super) fn write(directory: &Path, name: &str, value: &Value) -> io::Result<()> {
    let parent = File::open(directory)?;
    let pending = directory.join(".pending");
    // The ledger lock serializes writers. A pending file from an interrupted
    // write never replaced the last proposal or committed a policy version.
    match fs::remove_file(&pending) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&pending)?;
    file.write_all(value.to_string().as_bytes())?;
    file.sync_all()?;
    fs::rename(pending, directory.join(name))?;
    parent.sync_all()
}
