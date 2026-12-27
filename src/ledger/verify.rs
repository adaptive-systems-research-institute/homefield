//! Offline validation and comparison against independently retained evidence.

use std::{fs, io, path::Path};

use serde_json::Value;

use crate::{
    authority::{
        approvals::approvers,
        canonical::document_hash,
        signatures::{LedgerKey, SignerList},
    },
    formats::{Document, Kind, parse_document_as},
};

use super::{History, invalid, storage, string};

/// Supply evidence from storage independent of the local ledger.
#[derive(Clone, Copy, Debug)]
pub enum Checkpoint<'a> {
    None,
    Hash(&'a str),
    Copy(&'a Path),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadComparison {
    Unanchored,
    Match,
    CheckpointBehind { records: usize },
    LocalBehind { records: usize },
    HashAbsent,
    Diverged,
}

#[derive(Debug, Eq, PartialEq)]
pub struct VerifiedLedger {
    pub records: usize,
    pub head: Option<String>,
    pub comparison: HeadComparison,
}

/// Verify archived or quiescent evidence with the independently trusted
/// initial signer list and ledger key. Compare only after validating the
/// entire local chain and, when supplied, the independent copy.
pub fn verify_ledger(
    directory: &Path,
    initial_signers: &SignerList,
    checkpoint: Checkpoint<'_>,
) -> io::Result<VerifiedLedger> {
    let local = read(directory, initial_signers).map_err(|error| context("local ledger", error))?;
    let comparison = match checkpoint {
        Checkpoint::None => HeadComparison::Unanchored,
        Checkpoint::Hash(hash) => compare_hash(&local, hash)?,
        Checkpoint::Copy(path) => {
            let path = storage::separate_copy_path(&directory.canonicalize()?, path)
                .map_err(|error| context("record copy", error))?;
            let copy =
                read(&path, initial_signers).map_err(|error| context("record copy", error))?;
            compare_copy(&local, &copy)
        }
    };
    Ok(VerifiedLedger {
        records: local.records.len(),
        head: local.head,
        comparison,
    })
}

/// Return the run's signed suffix from a frozen ledger, bounded by the
/// observer's independently retained heads before and after the run.
pub(crate) fn telemetry_records(
    directory: &Path,
    initial_signers: &SignerList,
    before: Option<&str>,
    head: Option<&str>,
) -> io::Result<Vec<Document>> {
    let history = read(directory, initial_signers)?;
    if history.head.as_deref() != head {
        return Err(invalid("telemetry ledger head mismatch"));
    }
    let start = match before {
        None => 0,
        Some(hash) => match compare_hash(&history, hash)? {
            HeadComparison::Match => history.records.len(),
            HeadComparison::CheckpointBehind { records } => records,
            _ => return Err(invalid("telemetry ledger base mismatch")),
        },
    };
    Ok(history.records.into_iter().skip(start).collect())
}

fn compare_hash(local: &History, hash: &str) -> io::Result<HeadComparison> {
    let digits = hash.strip_prefix("sha256:").unwrap_or_default();
    if digits.len() != 64
        || !digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(invalid(
            "checkpoint must be sha256: followed by 64 lowercase hex digits",
        ));
    }
    let len = local.records.len();
    Ok(if local.head.as_deref() == Some(hash) {
        HeadComparison::Match
    } else if let Some(records) = (1..len).find(|&count| local.hash_at(count) == Some(hash)) {
        HeadComparison::CheckpointBehind { records }
    } else {
        HeadComparison::HashAbsent
    })
}

fn compare_copy(local: &History, copy: &History) -> HeadComparison {
    use std::cmp::Ordering;

    let local_count = local.records.len();
    let copy_count = copy.records.len();
    let shared = local_count.min(copy_count);
    if local.hash_at(shared) != copy.hash_at(shared) {
        return HeadComparison::Diverged;
    }
    match local_count.cmp(&copy_count) {
        Ordering::Equal if shared == 0 => HeadComparison::Unanchored,
        Ordering::Equal => HeadComparison::Match,
        Ordering::Greater => HeadComparison::CheckpointBehind {
            records: copy_count,
        },
        Ordering::Less => HeadComparison::LocalBehind {
            records: copy_count,
        },
    }
}

pub(super) fn read_record(path: &Path, key: &LedgerKey, history: &mut History) -> io::Result<()> {
    let record = parse_document_as(&fs::read_to_string(path)?, Kind::Evidence).map_err(invalid)?;
    key.verify_evidence(&record).map_err(invalid)?;
    check_key_separation(record.value(), key)?;
    history.check(record.value())?;
    history.push(record)
}

pub(super) fn check_key_separation(record: &Value, key: &LedgerKey) -> io::Result<()> {
    if record["event"] == "activated" && record["document"]["kind"] == "signers" {
        let list =
            Document::from_value(record["document"].clone(), Kind::Signers).map_err(invalid)?;
        key.check_signer_separation(&list).map_err(invalid)?;
    }
    Ok(())
}

fn read(path: &Path, initial: &SignerList) -> io::Result<History> {
    let history = storage::read(path, initial.ledger_key())?;
    let mut authority = RecordedSigners {
        initial,
        successor: None,
        defaults: None,
    };
    for record in &history.records {
        authority
            .check(record.value(), &history)
            .map_err(|error| context(&format!("record {}", record.value()["sequence"]), error))?;
    }
    Ok(history)
}

// Replay the signer keys and quorum needed to check embedded human approvals.
// This does not compile Cedar or re-evaluate requests against the estate.
struct RecordedSigners<'a> {
    initial: &'a SignerList,
    successor: Option<SignerList>,
    defaults: Option<Document>,
}

impl RecordedSigners<'_> {
    fn check(&mut self, record: &Value, history: &History) -> io::Result<()> {
        let signers = self.successor.as_ref().unwrap_or(self.initial);
        let value = &record["document"];
        match (string(&record["event"]), string(&value["kind"])) {
            ("approved" | "rejected", "approval") => {
                let answer =
                    Document::from_value(value.clone(), Kind::Approval).map_err(invalid)?;
                let asking = history.decision(string(&record["decision"]))?;
                signers
                    .verify_approval(&answer, approvers(asking))
                    .map_err(invalid)?;
            }
            ("activated", "defaults") => {
                let defaults =
                    Document::from_recorded(value.clone(), Kind::Defaults).map_err(invalid)?;
                signers
                    .verify_rules(&defaults, self.defaults.as_ref())
                    .map_err(invalid)?;
                self.defaults = Some(defaults);
            }
            ("activated", "signers") => {
                let current = document_hash(signers.authenticated_document().document().value())
                    .map_err(invalid)?;
                if value["replaces"].is_null()
                    && self.successor.is_none()
                    && document_hash(value).map_err(invalid)? == current
                {
                    return Ok(());
                }
                if value["replaces"] != current {
                    return Err(invalid(
                        "signer activation does not replace the trusted list",
                    ));
                }
                let candidate =
                    Document::from_value(value.clone(), Kind::Signers).map_err(invalid)?;
                self.successor = Some(
                    signers
                        .verify_successor(&candidate, self.defaults.as_ref())
                        .map_err(invalid)?,
                );
            }
            _ => {}
        }
        Ok(())
    }
}

fn context(label: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{label}: {error}"))
}
