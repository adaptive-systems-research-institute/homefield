//! Prepare a one-setting configuration change and its inverse on copies.
pub mod repair;
mod review;

pub use review::{Handoff, ReviewBundle, ReviewContext, Routing, VerifiedChange};

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    authority::canonical::{document_hash, sha256},
    estate::snapshot::Snapshot,
    formats::{Document, Kind, decode_signing_draft},
    gate::facts::FactSchema,
    properties::{CheckResult, FindingOutcome, WorkItem, check_task},
};

/// The catalog types and the single Boolean setting this proposal changes.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedFix {
    pub action_type: String,
    pub undo_type: String,
    pub setting: String,
    pub before: bool,
    pub after: bool,
}

/// Supply the original property and an observation of each copy using the same
/// local configuration reader. The observer receives only the copy's bytes.
pub struct Preparation<'a> {
    pub task: &'a WorkItem,
    pub property: &'a Document,
    pub schema: &'a FactSchema,
    pub original: &'a str,
    pub now: DateTime<Utc>,
    pub observe: &'a dyn Fn(&str) -> io::Result<Snapshot>,
}

#[derive(Debug, Deserialize, Serialize)]
struct Proof {
    baseline: Result<CheckResult, String>,
    repaired: Result<CheckResult, String>,
    restored: Result<CheckResult, String>,
    before_digest: String,
    after_digest: String,
    restored_digest: String,
}

impl Proof {
    fn passed(&self) -> bool {
        self.baseline == Ok(CheckResult::Failed)
            && self.repaired == Ok(CheckResult::Passed)
            && self.restored == self.baseline
            && self.restored_digest == self.before_digest
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct Artifact {
    task: WorkItem,
    diff: ProposedFix,
    expected_effect: String,
    checked_at: DateTime<Utc>,
    proof: Proof,
    // Preserve the exact bytes the inverse restores, including formatting.
    before: String,
    after: String,
}

/// Only a successful preparation produces this handle.
#[derive(Debug)]
pub struct Prepared {
    id: String,
    artifact: Box<Artifact>,
}

impl Prepared {
    pub fn asset_id(&self) -> &str {
        &self.id
    }

    /// Register the argument produced by preparation in a trusted snapshot.
    pub fn register_asset(&self, observed: &mut Snapshot, now: DateTime<Utc>) -> io::Result<()> {
        let asset = Document::from_value(
            serde_json::json!({
                "kind": "asset", "spec": "adf/0.1", "id": self.asset_id(), "type": "data",
                "owner": self.artifact.task.finding.owner, "criticality": 0,
                "depends_on": [], "dependents": [], "reachable_by": [], "tags": [],
                "shared_writable": false, "facts": [],
                "source": "source:harden-registry", "confirmed": crate::ledger::timestamp(now),
                "fresh_for": "1h",
            }),
            Kind::Asset,
        )
        .map_err(invalid)?;
        observed.register_asset(asset).map_err(invalid)
    }
}

impl Artifact {
    fn require_baseline(&self, current: &str) -> io::Result<()> {
        if sha256(current.as_bytes()) != self.proof.before_digest {
            return Err(invalid("target configuration changed since preparation"));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum PreparationOutcome {
    Tested(Prepared),
    Failed { evidence_digest: String },
}

/// The caller supplies a Homefield-owned directory. Records are installed
/// atomically and reused only when their existing bytes match.
pub struct Registry {
    directory: PathBuf,
}

impl Registry {
    pub fn open(directory: &Path) -> io::Result<Self> {
        fs::create_dir_all(directory)?;
        Ok(Self {
            directory: directory.to_path_buf(),
        })
    }

    pub fn prepare(
        &self,
        input: Preparation<'_>,
        diff: ProposedFix,
    ) -> io::Result<PreparationOutcome> {
        let finding = &input.task.finding;
        if input.task.closed_at.is_some()
            || finding.outcome != FindingOutcome::Violation
            || input.property.kind() != Kind::Property
            || input.property.value()["id"] != finding.property
            || document_hash(input.property.value()).map_err(invalid)? != finding.version
        {
            return Err(invalid(
                "expected an open violation and its original property",
            ));
        }
        finding.document().map_err(invalid)?;

        // Use the strict document parser to reject duplicate mapping keys.
        let before = decode_signing_draft(input.original).map_err(invalid)?;
        let mut copy = before.clone();
        let setting = copy
            .get_mut(&diff.setting)
            .ok_or_else(|| invalid("missing setting"))?;
        replace(setting, diff.before, diff.after)?;
        let after = serde_json::to_string_pretty(&copy)?;
        let baseline = input.original.to_owned();
        let mut inverse = decode_signing_draft(&after).map_err(invalid)?;
        replace(&mut inverse[&diff.setting], diff.after, diff.before)?;
        if inverse != before {
            return Err(invalid("inverse did not restore the configuration"));
        }

        // The inverse carries the original snapshot for exact byte restoration.
        let restored = baseline.clone();
        let run = |config: &str| {
            (input.observe)(config)
                .and_then(|observed| {
                    check_task(input.schema, input.property, finding, &observed, input.now)
                })
                .map_err(|error| error.to_string())
        };
        let proof = Proof {
            baseline: run(&baseline),
            repaired: run(&after),
            restored: run(&restored),
            before_digest: sha256(baseline.as_bytes()),
            after_digest: sha256(after.as_bytes()),
            restored_digest: sha256(restored.as_bytes()),
        };
        let artifact = Artifact {
            task: input.task.clone(),
            diff,
            expected_effect: input.property.value()["check"]
                .as_str()
                .expect("property check")
                .into(),
            checked_at: input.now,
            proof,
            before: baseline,
            after,
        };
        if !artifact.proof.passed() {
            let evidence_digest = self.store("attempt", &serde_json::to_vec(&artifact)?)?;
            return Ok(PreparationOutcome::Failed { evidence_digest });
        }
        let digest = self.store("artifact", &serde_json::to_vec(&artifact)?)?;
        Ok(PreparationOutcome::Tested(Prepared {
            id: format!("data:harden-{}", hex(&digest)),
            artifact: Box::new(artifact),
        }))
    }

    fn store(&self, kind: &str, bytes: &[u8]) -> io::Result<String> {
        let digest = sha256(bytes);
        let path = self.directory.join(format!("{kind}-{}.json", hex(&digest)));
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        match file.persist_noclobber(&path) {
            Ok(_) => Ok(digest),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                verify_bytes(&path, &digest)?;
                Ok(digest)
            }
            Err(error) => Err(error.error),
        }
    }

    fn verify(&self, prepared: &Prepared, current: &str) -> io::Result<()> {
        self.read_artifact(prepared.asset_id())?;
        prepared.artifact.require_baseline(current)
    }

    fn read_artifact(&self, asset: &str) -> io::Result<Vec<u8>> {
        let hex = asset
            .strip_prefix("data:harden-")
            .expect("registered artifact ID");
        let path = self.directory.join(format!("artifact-{hex}.json"));
        verify_bytes(&path, &format!("sha256:{hex}"))
    }
}

fn replace(setting: &mut Value, expected: bool, replacement: bool) -> io::Result<()> {
    if setting.as_bool() != Some(expected) || expected == replacement {
        return Err(invalid(
            "proposal does not match the current Boolean setting",
        ));
    }
    *setting = Value::Bool(replacement);
    Ok(())
}

fn verify_bytes(path: &Path, digest: &str) -> io::Result<Vec<u8>> {
    let bytes = fs::read(path)?;
    if sha256(&bytes) != digest {
        return Err(invalid(
            "registered artifact bytes do not match their digest",
        ));
    }
    Ok(bytes)
}

fn hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").expect("SHA-256 digest")
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
