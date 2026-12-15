//! Publish complete records in sequence order, with one writer per directory.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::{
    authority::signatures::LedgerKey,
    formats::{Kind, parse_document_as},
};

use super::{History, invalid};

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
        let directory = File::open(path)?;
        let lock = new_options()
            .create(true)
            .truncate(false)
            .open(path.join(LOCK))?;
        lock.try_lock().map_err(io::Error::from)?;
        let history = load(path, key)?;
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
                path: path.to_owned(),
                directory,
                _lock: lock,
                #[cfg(test)]
                fail_at: None,
            },
            history,
        ))
    }

    pub(super) fn append(&self, sequence: u64, bytes: &[u8]) -> io::Result<()> {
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
    let lock = File::open(path.join(LOCK))?;
    lock.try_lock_shared().map_err(io::Error::from)?;
    load(path, key)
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
        let record = parse_document_as(&fs::read_to_string(entry.path())?, Kind::Evidence)
            .map_err(invalid)?;
        key.verify_evidence(&record).map_err(invalid)?;
        history.check(record.value())?;
        history.push(record)?;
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
