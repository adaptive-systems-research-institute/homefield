//! Send committed A.9 files to an independently provisioned local directory.

use std::{
    io,
    path::{Component, Path, PathBuf},
};

use crate::{
    authority::signatures::LedgerKey,
    formats::{Document, Kind, parse_document_as},
};

use super::{History, Storage, invalid, storage};

/// The outcome of the last delivery attempt. Acknowledgments are counted only
/// after the receiver has made the record durable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyStatus {
    pub delivered: usize,
    pub pending: usize,
    pub error: Option<String>,
}

pub(super) struct RecordCopy {
    path: PathBuf,
    writer: Option<Storage>,
    delivered: usize,
    error: Option<String>,
}

impl RecordCopy {
    pub(super) fn from_defaults(defaults: &Document, local: &Path) -> io::Result<Option<Self>> {
        defaults.value()["record_copy"]
            .as_str()
            .map(|path| Self::new(Path::new(path), local))
            .transpose()
    }

    fn new(path: &Path, local: &Path) -> io::Result<Self> {
        if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return Err(invalid(
                "record_copy must be an absolute directory path without '..'",
            ));
        }
        if let Err(error) = storage::separate_copy_path(local, path)
            && error.kind() == io::ErrorKind::InvalidData
        {
            return Err(error);
        }
        Ok(Self {
            path: path.to_owned(),
            writer: None,
            delivered: 0,
            error: None,
        })
    }

    pub(super) fn status(&self, history: &History) -> CopyStatus {
        CopyStatus {
            delivered: self.delivered,
            pending: history.records.len() - self.delivered,
            error: self.error.clone(),
        }
    }

    pub(super) fn retry(&mut self, local: &Storage, history: &History, key: &LedgerKey) {
        self.error = self
            .deliver(local, history, key)
            .err()
            .map(|error| error.to_string());
        if self.error.is_some() {
            // The last publish could have failed after writing the record.
            // Re-open and verify the destination before retrying that sequence.
            self.writer = None;
        }
    }

    fn deliver(&mut self, local: &Storage, history: &History, key: &LedgerKey) -> io::Result<()> {
        let path = storage::separate_copy_path(local.path(), &self.path)?;
        if let Some(writer) = &self.writer
            && (!writer.is_directory(&path)? || !self.matches_last_delivery(local, writer))
        {
            self.writer = None;
        }
        if self.writer.is_none() {
            self.delivered = 0;
            let (writer, copy) = Storage::open(&path, key)?;
            let count = copy.records.len();
            if count > history.records.len() || copy.head.as_deref() != history.hash_at(count) {
                return Err(invalid("record copy is not a prefix of the local ledger"));
            }
            for sequence in 1..=count as u64 {
                if local.bytes(sequence)? != writer.bytes(sequence)? {
                    return Err(invalid(
                        "record copy differs from the original record bytes",
                    ));
                }
            }
            self.delivered = count;
            self.writer = Some(writer);
        }
        let writer = self.writer.as_ref().expect("record copy is open");
        for record in &history.records[self.delivered..] {
            let sequence = record.value()["sequence"]
                .as_u64()
                .expect("validated sequence");
            let bytes = local.bytes(sequence)?;
            let text = std::str::from_utf8(&bytes).map_err(invalid)?;
            let original = parse_document_as(text, Kind::Evidence).map_err(invalid)?;
            if original.value() != record.value() {
                return Err(invalid("local record changed before copying"));
            }
            writer.append(sequence, &bytes)?;
            self.delivered += 1;
        }
        Ok(())
    }

    fn matches_last_delivery(&self, local: &Storage, writer: &Storage) -> bool {
        let sequence = self.delivered as u64;
        sequence == 0
            || local
                .bytes(sequence)
                .is_ok_and(|bytes| writer.bytes(sequence).is_ok_and(|copy| copy == bytes))
    }
}
