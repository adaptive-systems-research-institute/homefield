//! Publish complete records in sequence order, with one writer per directory.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use serde::{Serialize, de::DeserializeOwned};

use crate::authority::signatures::LedgerKey;

use super::{History, invalid, verify::read_record};

const LOCK: &str = ".lock";
const PENDING: &str = ".pending";
const EFFECTS: &str = ".effects";
const CLAIMS: &str = ".claims";

pub(super) struct Storage {
    path: PathBuf,
    directory: File,
    lock: File,
    #[cfg(test)]
    pub(super) fail_at: Option<Fault>,
}

impl Drop for Storage {
    fn drop(&mut self) {
        // On Unix a child between fork and exec can still hold the file
        // description. Release the writer lock when this writer is done.
        let _ = self.lock.unlock();
    }
}

#[cfg(all(test, unix))]
#[test]
fn closing_the_writer_releases_the_lock_while_a_descriptor_survives() {
    use ssh_key::{PrivateKey, private::Ed25519Keypair};

    let directory = tempfile::tempdir().unwrap();
    let fixture = PrivateKey::new(Ed25519Keypair::from_seed(&[29; 32]).into(), "").unwrap();
    let key = LedgerKey::from_openssh(&fixture.public_key().to_openssh().unwrap()).unwrap();
    let (writer, _) = Storage::open(directory.path(), &key).unwrap();
    let inherited = writer.lock.try_clone().unwrap();
    assert_eq!(
        Storage::open(directory.path(), &key).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(writer);
    let (_reopened, _) = Storage::open(directory.path(), &key).unwrap();
    drop(inherited);
}

impl Storage {
    pub(super) fn open(path: &Path, key: &LedgerKey) -> io::Result<(Self, History)> {
        let path = path.canonicalize()?;
        let directory = File::open(&path)?;
        let lock = new_options()
            .create(true)
            .truncate(false)
            .open(path.join(LOCK))?;
        lock.try_lock().map_err(io::Error::from)?;
        let history = load(&path, key)?;
        match fs::remove_file(path.join(PENDING)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // If an earlier writer lost its directory sync, make any surviving
        // published entry durable before this writer accepts new work.
        directory.sync_all()?;
        Ok((
            Self {
                path,
                directory,
                lock,
                #[cfg(test)]
                fail_at: None,
            },
            history,
        ))
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn bytes(&self, sequence: u64) -> io::Result<Vec<u8>> {
        let path = self.path.join(filename(sequence));
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(invalid("expected a regular evidence file"));
        }
        fs::read(path)
    }

    pub(super) fn is_directory(&self, path: &Path) -> io::Result<bool> {
        let current = fs::metadata(path)?;
        #[cfg(unix)]
        let original = same_directory(&self.directory.metadata()?, &current);
        #[cfg(not(unix))]
        let original = current.is_dir();
        Ok(path == self.path && original)
    }

    pub(super) fn save_effect(&self, allow: &str, state: &impl Serialize) -> io::Result<()> {
        if !self.is_directory(&self.path)? {
            return Err(invalid("evidence directory changed while open"));
        }
        let path = self.path.join(EFFECTS);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => self.directory.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        if !fs::symlink_metadata(&path)?.is_dir() {
            return Err(invalid("expected an execution state directory"));
        }
        let pending = path.join(PENDING);
        match fs::remove_file(&pending) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = new_options().create_new(true).open(&pending)?;
        serde_json::to_writer(&mut file, state)?;
        file.sync_all()?;
        fs::rename(pending, path.join(effect_file(allow)?))?;
        File::open(path)?.sync_all()
    }

    pub(super) fn read_effect<T: DeserializeOwned>(&self, allow: &str) -> io::Result<T> {
        let path = self.path.join(EFFECTS);
        if !fs::symlink_metadata(&path)?.is_dir() {
            return Err(invalid("expected an execution state directory"));
        }
        let path = path.join(effect_file(allow)?);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(invalid("expected a regular execution state file"));
        }
        serde_json::from_reader(File::open(path)?).map_err(invalid)
    }

    pub(super) fn write_claim(
        &self,
        allow: &str,
        claim: &impl Serialize,
        create: bool,
    ) -> io::Result<()> {
        if !self.is_directory(&self.path)? {
            return Err(invalid("evidence directory changed while open"));
        }
        let path = self.path.join(CLAIMS);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => self.directory.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        if !fs::symlink_metadata(&path)?.is_dir() {
            return Err(invalid("expected a claims directory"));
        }
        let destination = path.join(effect_file(allow)?);
        let pending = self.path.join(PENDING);
        let bytes = serde_json::to_vec(claim).map_err(invalid)?;
        self.write_pending(&pending, &bytes)?;
        if create {
            let publish = fs::hard_link(&pending, destination);
            fs::remove_file(&pending)?;
            publish?;
        } else {
            fs::rename(&pending, destination)?;
        }
        self.sync_write(&File::open(path)?)?;
        self.directory.sync_all()
    }

    pub(super) fn read_claim<T: DeserializeOwned>(&self, allow: &str) -> io::Result<Option<T>> {
        let path = self.path.join(CLAIMS);
        let result = (|| {
            if !fs::symlink_metadata(&path)?.is_dir() {
                return Err(invalid("expected a claims directory"));
            }
            let path = path.join(effect_file(allow)?);
            if !fs::symlink_metadata(&path)?.is_file() {
                return Err(invalid("expected a regular claim file"));
            }
            serde_json::from_reader(File::open(path)?).map_err(invalid)
        })();
        match result {
            Ok(claim) => Ok(Some(claim)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn append(&self, sequence: u64, bytes: &[u8]) -> io::Result<()> {
        if !self.is_directory(&self.path)? {
            return Err(invalid("evidence directory changed while open"));
        }
        let pending = self.path.join(PENDING);
        self.write_pending(&pending, bytes)?;
        // A hard link publishes the complete file without replacing an entry
        // if the target already exists.
        fs::hard_link(&pending, self.path.join(filename(sequence)))?;
        fs::remove_file(pending)?;
        self.sync_write(&self.directory)
    }

    fn write_pending(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut file = new_options().create_new(true).open(path)?;
        #[cfg(test)]
        if self.fail_at == Some(Fault::Write) {
            file.write_all(&bytes[..bytes.len() / 2])?;
            return Err(io::Error::other("injected write failure"));
        }
        file.write_all(bytes)?;
        #[cfg(test)]
        if self.fail_at == Some(Fault::FileSync) {
            return Err(io::Error::other("injected file sync failure"));
        }
        file.sync_all()
    }

    fn sync_write(&self, directory: &File) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_at == Some(Fault::DirectorySync) {
            return Err(io::Error::other("injected directory sync failure"));
        }
        directory.sync_all()
    }
}

pub(super) fn read(path: &Path, key: &LedgerKey) -> io::Result<History> {
    // Detached archives can contain only the record files. A live writer
    // always creates the lock, and must be closed before an offline read.
    let _lock = match File::open(path.join(LOCK)) {
        Ok(lock) => {
            lock.try_lock_shared().map_err(io::Error::from)?;
            Some(lock)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    load(path, key)
}

/// Resolve symlinks and reject a shared directory or an ancestor in either
/// direction. Directory identity also handles filesystem aliases on Unix.
pub(super) fn separate_copy_path(local: &Path, copy: &Path) -> io::Result<PathBuf> {
    let copy = copy.canonicalize()?;
    if local.starts_with(&copy)
        || copy.starts_with(local)
        || contains_directory(local, &copy)?
        || contains_directory(&copy, local)?
    {
        return Err(invalid(
            "ledger and record copy require separate directories",
        ));
    }
    Ok(copy)
}

fn contains_directory(path: &Path, directory: &Path) -> io::Result<bool> {
    let directory = fs::metadata(directory)?;
    for ancestor in path.ancestors() {
        if same_directory(&fs::metadata(ancestor)?, &directory) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn same_directory(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (left.dev(), left.ino()) == (right.dev(), right.ino())
}

#[cfg(not(unix))]
fn same_directory(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    // For other platforms the caller also checks the canonical paths.
    false
}

fn new_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
}

fn effect_file(allow: &str) -> io::Result<String> {
    if !crate::formats::sha256_digest(allow) {
        return Err(invalid("invalid execution state decision hash"));
    }
    Ok(format!("{}.json", &allow["sha256:".len()..]))
}

fn filename(sequence: u64) -> String {
    format!("{sequence:020}.json")
}

fn load(path: &Path, key: &LedgerKey) -> io::Result<History> {
    let mut entries = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut history = History::default();
    for entry in entries {
        let name = entry.file_name();
        if name == LOCK
            || name == PENDING
            || (name == EFFECTS || name == CLAIMS) && entry.file_type()?.is_dir()
        {
            continue;
        }
        if name != filename(history.sequence()).as_str() || !entry.file_type()?.is_file() {
            return Err(invalid("unexpected ledger entry or sequence gap"));
        }
        read_record(&entry.path(), key, &mut history).map_err(|error| {
            io::Error::new(error.kind(), format!("{}: {error}", entry.path().display()))
        })?;
    }
    Ok(history)
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Fault {
    Write,
    FileSync,
    DirectorySync,
}
