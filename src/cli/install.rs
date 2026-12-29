use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde_json::json;
use ssh_key::{LineEnding, PrivateKey, PublicKey, private::Ed25519Keypair};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use crate::{
    authority::{canonical::canonical_document, signatures::LedgerKey, store::AuthorityStore},
    estate::store::EstateStore,
    formats::{Document, Kind, decode_signing_draft, parse_document},
    properties::first_estate,
};

use super::{CliResult, invalid};

pub(super) const OWNER: &str = "person:owner";
pub(super) const CLI_COMPONENT: &str = "component:local-owner-cli";
pub(super) const INVENTORY_SOURCE: &str = "source:local-inventory";
const DEFAULTS: &str = include_str!("defaults.yaml");
const ACTION: &str = include_str!("inspect-service.yaml");
const DRAFTS: &str = "drafts";

pub(crate) struct Installation<'a> {
    root: &'a Path,
    owner: PublicKey,
}

pub(super) fn install(root: &Path, public_key: &Path, snapshot: &Path) -> CliResult<bool> {
    install_with(root, public_key, snapshot, &[])
}

/// Install with further policy drafts beside the usual first set.
pub(crate) fn install_with(
    root: &Path,
    public_key: &Path,
    snapshot: &Path,
    policy: &[Document],
) -> CliResult<bool> {
    let owner = read_public_key(public_key)?;
    match fs::symlink_metadata(root) {
        Ok(_) => {
            let existing = Installation::read(root)?;
            if existing.owner.key_data() != owner.key_data() {
                return Err(invalid("the public key differs from the installed trust root").into());
            }
            existing.open_store()?;
            existing.add_drafts(policy)?;
            return Ok(false);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let parent = root
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut builder = tempfile::Builder::new();
    builder.prefix(".homefield-");
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(0o700));
    let staging = builder.tempdir_in(parent)?;
    let stage = staging.path();
    let installation = Installation { root: stage, owner };
    write(
        stage.join("installer.pub").as_path(),
        installation.owner.to_openssh()?.as_bytes(),
    )?;

    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(io::Error::other)?;
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&seed).into(), "homefield-ledger")?;
    write(
        &stage.join("ledger"),
        key.to_openssh(LineEnding::LF)?.as_bytes(),
    )?;
    write(
        &stage.join("ledger.pub"),
        key.public_key().to_openssh()?.as_bytes(),
    )?;

    let drafts = stage.join(DRAFTS);
    fs::create_dir(&drafts)?;
    write_json(&drafts.join("signers.json"), &installation.signer_draft()?)?;
    for document in initial_proposals()?.iter().chain(policy) {
        if document.kind() == Kind::Defaults {
            write_json(&drafts.join("defaults.json"), document)?;
        } else {
            write_draft(&drafts, document)?;
        }
    }
    File::open(&drafts)?.sync_all()?;

    installation.import(snapshot)?;
    installation.open_store()?;
    File::open(stage)?.sync_all()?;
    // A competing installer publishes a nonempty directory. Renaming onto
    // it fails, so only the first installer can establish trust.
    match fs::rename(stage, root) {
        Ok(()) => {
            File::open(parent)?.sync_all()?;
            Ok(true)
        }
        Err(error) if root.exists() => {
            let existing = Installation::read(root)?;
            if existing.owner.key_data() != installation.owner.key_data() {
                return Err(error.into());
            }
            existing.open_store()?;
            existing.add_drafts(policy)?;
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) fn initial_proposals() -> CliResult<Vec<Document>> {
    let mut documents = vec![parse_document(DEFAULTS)?, parse_document(ACTION)?];
    let properties = decode_signing_draft(first_estate::PROPOSALS)?;
    for value in properties
        .as_array()
        .ok_or_else(|| invalid("expected property proposals"))?
    {
        documents.push(parse_document(&value.to_string())?);
    }
    Ok(documents)
}

impl<'a> Installation<'a> {
    pub(super) fn root(&self) -> &Path {
        self.root
    }

    pub(crate) fn read(root: &'a Path) -> CliResult<Self> {
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.is_dir() {
            return Err(invalid("expected a local installation directory").into());
        }
        #[cfg(unix)]
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid("the installation directory must be private to its owner").into());
        }
        let owner = read_public_key(&root.join("installer.pub"))?;
        Ok(Self { root, owner })
    }

    pub(crate) fn open_store(&self) -> CliResult<AuthorityStore> {
        let ledger_key =
            LedgerKey::from_openssh(&fs::read_to_string(self.root.join("ledger.pub"))?)?;
        let key = PrivateKey::read_openssh_file(self.root.join("ledger"))?;
        let authority = AuthorityStore::open(
            self.root,
            OWNER,
            [CLI_COMPONENT.to_owned()],
            &ledger_key,
            key,
        )?;
        if let Some(first) = authority.records().iter().find(|record| {
            record.value()["event"] == "activated"
                && record.value()["document"]["kind"] == "signers"
        }) {
            let installed = canonical_document(self.signer_draft()?.value())?;
            if canonical_document(&first.value()["document"])? != installed {
                return Err(invalid(
                    "the original signer list differs from the installed trust root",
                )
                .into());
            }
        }
        Ok(authority)
    }

    pub(super) fn signer_draft(&self) -> CliResult<Document> {
        Ok(Document::from_value(
            json!({
                "kind": "signers", "spec": "adf/0.1", "replaces": null, "signatures": [],
                "people": [{"id": OWNER, "key": self.owner.to_openssh()?, "signs": ["rules", "approvals"]}],
            }),
            Kind::Signers,
        )?)
    }

    pub(crate) fn estate(&self) -> CliResult<EstateStore> {
        Ok(EstateStore::open(self.root.join("estate"))?)
    }

    /// Add the drafts that an earlier version did not write. A draft that is
    /// already there stays as the owner left it.
    fn add_drafts(&self, policy: &[Document]) -> CliResult<()> {
        let drafts = self.root.join(DRAFTS);
        for document in policy {
            if !draft_path(&drafts, document)?.try_exists()? {
                write_draft(&drafts, document)?;
            }
        }
        Ok(File::open(&drafts)?.sync_all()?)
    }

    pub(super) fn import(&self, snapshot: &Path) -> CliResult<DateTime<Utc>> {
        let mut contents = String::new();
        read_snapshot_file(snapshot)?.read_to_string(&mut contents)?;
        Ok(self.estate()?.import(&contents)?)
    }

    pub(crate) fn proposals(&self, authority: &AuthorityStore) -> CliResult<Vec<Document>> {
        let mut documents = Vec::new();
        for entry in fs::read_dir(self.root.join(DRAFTS))? {
            let path = entry?.path();
            if !path.extension().is_some_and(|ext| ext == "json")
                || path.file_name().is_some_and(|name| name == "signers.json")
            {
                continue;
            }
            let document = parse_document(&fs::read_to_string(path)?)?;
            if !matches!(
                document.kind(),
                Kind::Defaults | Kind::ActionType | Kind::FindingClass | Kind::Property
            ) {
                return Err(invalid(
                    "expected a defaults, action type, finding class or property draft",
                )
                .into());
            }
            let id = document.value()["id"].as_str().unwrap_or_default();
            // An activated version takes over its initial draft. Edited
            // replacements can still be previewed with the active hash.
            if let Some(active) = authority.version(document.kind(), id) {
                let active_hash = crate::authority::canonical::document_hash(active.value())?;
                if document.value()["replaces"].as_str() != Some(active_hash.as_str()) {
                    continue;
                }
            }
            documents.push(document);
        }
        Ok(documents)
    }
}

fn read_public_key(path: &Path) -> CliResult<PublicKey> {
    let mut key = PublicKey::from_openssh(&fs::read_to_string(path)?)?;
    key.set_comment("");
    Ok(key)
}

fn read_snapshot_file(path: &Path) -> io::Result<File> {
    if !fs::metadata(path)?.is_file() {
        return Err(invalid("expected a regular inventory export"));
    }
    File::open(path)
}

fn draft_path(drafts: &Path, document: &Document) -> CliResult<PathBuf> {
    let id = document.value()["id"]
        .as_str()
        .ok_or_else(|| invalid("expected a proposal ID"))?;
    Ok(drafts.join(format!("{}-{id}.json", document.kind())))
}

fn write_draft(drafts: &Path, document: &Document) -> CliResult<()> {
    write_json(&draft_path(drafts, document)?, document)
}

fn write_json(path: &Path, document: &Document) -> CliResult<()> {
    write(path, &serde_json::to_vec_pretty(document.value())?)?;
    Ok(())
}

fn write(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut pending = tempfile::NamedTempFile::new_in(path.parent().expect("installation path"))?;
    pending.write_all(contents)?;
    pending.as_file().sync_all()?;
    pending
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_descriptor_can_read_and_cannot_write_even_if_owner_can() {
        let fixture = tempfile::NamedTempFile::new().unwrap();
        fs::write(fixture.path(), b"read-only source").unwrap();
        let mut snapshot = read_snapshot_file(fixture.path()).unwrap();
        let mut contents = String::new();
        snapshot.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "read-only source");
        assert!(snapshot.write_all(b"write attempt").is_err());
        assert!(snapshot.set_len(0).is_err());
        assert_eq!(fs::read(fixture.path()).unwrap(), b"read-only source");
    }
}
