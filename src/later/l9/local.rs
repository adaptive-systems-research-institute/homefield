//! The broker writes one recoverable receipt for the allow. The finding view
//! only applies it after verified execution evidence is committed.

use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        dispatch::{Attempt, Dispatch, Effect, ExecutionFacts, Request},
        leases::{self, ExpiryUndo, LeaseTarget, Reconciliation, UndoAttempt},
    },
    authority::{
        broker::{LocalEstate, LocalIssuer},
        canonical::sha256,
        store::AuthorityStore,
    },
    estate::snapshot::Snapshot,
    formats::{Document, FormatError, Kind, Problem},
    gate::{decide::RuntimeSnapshot, facts::FactSchema},
    ledger::{ResultKind, timestamp},
};

use super::{ACTIVE_FACT, ALLOW, CLOSE, REMOVE, SUPPRESS};

/// Private local disposition receipts. No host credential or external service
/// is needed to record how Homefield handles a finding.
#[derive(Clone)]
pub struct LocalDispositions(PathBuf);

#[derive(Deserialize, Serialize)]
struct Receipt {
    target: String,
    carried_out: DateTime<Utc>,
    active: bool,
}

impl LocalDispositions {
    pub fn open(installation: &Path) -> io::Result<Self> {
        let path = installation.join("dispositions");
        match fs::create_dir(&path) {
            Ok(()) => File::open(installation)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if !fs::symlink_metadata(&path)?.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid disposition directory",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
        Ok(Self(path))
    }

    /// Spend a live allow through the shared dispatcher and local broker.
    pub fn execute(
        &self,
        store: &mut AuthorityStore,
        dispatch: &Dispatch<'_>,
        request: Request<'_>,
        clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static,
    ) -> Result<Document, ActuationError> {
        let (decision, action) = store
            .ledger()
            .dispatch_documents(request.allow)
            .map_err(|_| ActuationError::Unauthorized)?;
        if request.target != decision["target"]
            || request.undo_of.is_some()
            || !super::is_disposition(&action["verb"])
        {
            return Err(ActuationError::ScopeMismatch);
        }
        let issuer = LocalIssuer::new(store.disposition_ledger_key(), self.clone(), clock);
        let facts = Observation {
            runtime: dispatch.facts,
            backend: self,
            decision: request.allow,
        };
        let dispatch = Dispatch {
            facts: &facts,
            ..*dispatch
        };
        match dispatch.execute(store, &issuer, request, &mut DispositionAdapter) {
            Err(
                error @ (ActuationError::AlreadyIssued
                | ActuationError::EffectFailed
                | ActuationError::Expired),
            ) => dispatch
                .reconcile::<_, DispositionAdapter>(store, &issuer, facts.decision)?
                .ok_or(error),
            result => result,
        }
    }

    pub fn expire(
        &mut self,
        store: &mut AuthorityStore,
        schema: &FactSchema,
        now: DateTime<Utc>,
    ) -> io::Result<Reconciliation> {
        leases::reconcile_selected(store.ledger(), self, schema, now, |action| {
            action.is_some_and(|action| super::is_disposition(&action["verb"]))
        })
    }

    fn path(&self, decision: &str) -> PathBuf {
        let hash = sha256(decision.as_bytes());
        self.0.join(&hash[7..])
    }

    fn receipt(&self, decision: &str, target: &str) -> io::Result<Receipt> {
        let receipt: Receipt = serde_json::from_reader(File::open(self.path(decision))?)?;
        if receipt.target != target {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "receipt target mismatch",
            ));
        }
        Ok(receipt)
    }

    fn save(&self, decision: &str, receipt: &Receipt, new: bool) -> io::Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(&self.0)?;
        serde_json::to_writer(&mut pending, receipt)?;
        pending.flush()?;
        pending.as_file().sync_all()?;
        let path = self.path(decision);
        if new {
            pending.persist_noclobber(path)?;
        } else {
            pending.persist(path)?;
        }
        File::open(&self.0)?.sync_all()
    }

    fn observe_receipt(
        &self,
        decision: &str,
        target: &str,
        now: DateTime<Utc>,
    ) -> io::Result<Snapshot> {
        let receipt = self.receipt(decision, target)?;
        let kind = match target.split_once(':').map(|(prefix, _)| prefix) {
            Some("host") => "server",
            Some("address") => "outside_address",
            Some(kind) => kind,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid receipt target",
                ));
            }
        };
        let snapshot = Document::from_value(json!({
            "kind": "asset", "spec": "adf/0.1", "id": target, "type": kind,
            "owner": "person:owner", "criticality": null, "depends_on": [], "dependents": [],
            "reachable_by": [], "tags": [], "shared_writable": false,
            "source": "source:local-dispositions", "confirmed": timestamp(now), "fresh_for": "1s",
            "facts": [{
                "name": ACTIVE_FACT, "value": receipt.active, "source": "source:local-dispositions",
                "confirmed": timestamp(now), "fresh_for": "1s"
            }]
        }), Kind::Asset)
            .and_then(|asset| Snapshot::new([asset]));
        snapshot.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

fn active(value: bool) -> Map<String, Value> {
    Map::from_iter([(ACTIVE_FACT.to_owned(), Value::Bool(value))])
}

impl LocalEstate for LocalDispositions {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        operation.adapter == DispositionAdapter::ID
            && matches!(operation.verb, CLOSE | SUPPRESS | ALLOW)
            && operation.arguments.as_object().is_some_and(Map::is_empty)
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        if !self.accepts(attempt.operation) || attempt.undo_of.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid disposition operation",
            ));
        }
        let receipt = Receipt {
            target: attempt.operation.target.into(),
            carried_out: attempt.at,
            active: true,
        };
        self.save(attempt.decision, &receipt, true)?;
        Ok(effect(&receipt))
    }

    fn recover(&mut self, attempt: Attempt<'_>) -> io::Result<Option<Effect>> {
        match self.receipt(attempt.decision, attempt.operation.target) {
            Ok(receipt) if receipt.active && receipt.carried_out >= attempt.at => {
                Ok(Some(effect(&receipt)))
            }
            Ok(_) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

fn effect(receipt: &Receipt) -> Effect {
    Effect {
        at: receipt.carried_out,
        result: ResultKind::Applied,
        before: active(false),
        after: active(true),
    }
}

struct DispositionAdapter;

impl Adapter for DispositionAdapter {
    const ID: &'static str = "adapter:local-dispositions";
    const ACTION_TYPE: &'static str = CLOSE;

    fn accepts_action(_action_type: &str, verb: &str) -> bool {
        matches!(verb, CLOSE | SUPPRESS | ALLOW)
    }

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

struct Observation<'a> {
    runtime: &'a dyn ExecutionFacts,
    backend: &'a LocalDispositions,
    decision: &'a str,
}

impl ExecutionFacts for Observation<'_> {
    fn runtime(&self, now: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        self.runtime.runtime(now)
    }

    fn snapshot(&self, now: DateTime<Utc>) -> Result<Option<Snapshot>, FormatError> {
        self.runtime.snapshot(now)
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        self.runtime.finding(id)
    }

    fn effect_snapshot(
        &self,
        target: &str,
        _arguments: &Value,
        now: DateTime<Utc>,
    ) -> Result<Option<Snapshot>, FormatError> {
        self.backend
            .observe_receipt(self.decision, target, now)
            .map(Some)
            .map_err(|error| {
                FormatError::new(Some(Kind::Asset), "", Problem::Invalid, error.to_string())
            })
    }
}

impl LeaseTarget for LocalDispositions {
    fn read(&mut self, undo: ExpiryUndo<'_>) -> io::Result<Map<String, Value>> {
        Ok(active(self.receipt(undo.decision, undo.target)?.active))
    }

    fn undo_if_unchanged(&mut self, undo: ExpiryUndo<'_>) -> io::Result<UndoAttempt> {
        if undo.verb != Some(REMOVE) || undo.restore != &active(false) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid disposition inverse",
            ));
        }
        let mut receipt = self.receipt(undo.decision, undo.target)?;
        let observed = active(receipt.active);
        if &observed != undo.expected {
            return Ok(UndoAttempt::Changed(observed));
        }
        receipt.active = false;
        self.save(undo.decision, &receipt, false)?;
        Ok(UndoAttempt::Executed(ResultKind::Applied))
    }

    fn observe(&mut self, undo: ExpiryUndo<'_>, now: DateTime<Utc>) -> io::Result<Snapshot> {
        self.observe_receipt(undo.decision, undo.target, now)
    }
}
