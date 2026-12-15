//! Publish complete records in sequence order, with one writer per directory.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::authority::signatures::LedgerKey;

use super::{History, invalid, verify::read_record};

const LOCK: &str = ".lock";
const PENDING: &str = ".pending";

pub(super) struct Storage {
    path: PathBuf,
    directory: File,
    _lock: File,
    #[cfg(test)]
    pub(super) fail_at: Option<Fault>,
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
                _lock: lock,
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

    pub(super) fn append(&self, sequence: u64, bytes: &[u8]) -> io::Result<()> {
        if !self.is_directory(&self.path)? {
            return Err(invalid("evidence directory changed while open"));
        }
        let pending = self.path.join(PENDING);
        let mut file = new_options().create_new(true).open(&pending)?;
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
        file.sync_all()?;
        // A hard link publishes the complete file without replacing an entry
        // if the target already exists.
        fs::hard_link(&pending, self.path.join(filename(sequence)))?;
        fs::remove_file(pending)?;
        #[cfg(test)]
        if self.fail_at == Some(Fault::DirectorySync) {
            return Err(io::Error::other("injected directory sync failure"));
        }
        self.directory.sync_all()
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

fn filename(sequence: u64) -> String {
    format!("{sequence:020}.json")
}

fn load(path: &Path, key: &LedgerKey) -> io::Result<History> {
    let mut entries = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut history = History::default();
    for entry in entries {
        let name = entry.file_name();
        if name == LOCK || name == PENDING {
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
