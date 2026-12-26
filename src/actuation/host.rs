//! Typed host isolation that leaves the owner's management path available.

use std::io;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use crate::{authority::broker::LocalEstate, estate::snapshot::Snapshot, ledger::ResultKind};

use super::{
    ActuationError, Adapter, Capability, Operation,
    dispatch::{Attempt, Effect},
    leases::{ExpiryUndo, LeaseTarget, UndoAttempt},
};

const ADAPTER: &str = "host-isolation";
pub const WORKLOAD_ACCESS: &str = "workload_access";

#[derive(Default)]
pub struct HostChange<const RELEASE: bool>;

pub type Isolate = HostChange<false>;
pub type Release = HostChange<true>;

impl<const RELEASE: bool> Adapter for HostChange<RELEASE> {
    const ID: &'static str = ADAPTER;
    const ACTION_TYPE: &'static str = if RELEASE {
        "release_host"
    } else {
        "isolate_host"
    };

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

/// Owner-provided backend for one host. The workload access control excludes
/// management traffic. The compare-and-set must be atomic with other changes
/// to that control and reports the value observed before the operation.
pub trait HostTarget {
    fn subject(&self) -> &str;
    /// An owner-side release must be armed before isolation is allowed.
    fn releases_without_homefield(&self) -> bool {
        false
    }
    fn workload_access(&mut self) -> io::Result<bool>;
    fn compare_and_set_workload(&mut self, expected: bool, replacement: bool) -> io::Result<bool>;
    fn observe(&mut self, now: DateTime<Utc>) -> io::Result<Snapshot>;
}

pub struct HostEstate<T>(pub T);

fn access(open: bool) -> Map<String, Value> {
    [(WORKLOAD_ACCESS.into(), Value::Bool(open))]
        .into_iter()
        .collect()
}

impl<T: HostTarget> LocalEstate for HostEstate<T> {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        operation.adapter == ADAPTER
            && operation.target.starts_with("host:")
            && operation.target == self.0.subject()
            && operation.arguments.as_object().is_some_and(Map::is_empty)
            && matches!(
                (operation.action_type, operation.verb),
                (Isolate::ACTION_TYPE, "contain") | (Release::ACTION_TYPE, "allow")
            )
    }

    fn releases_without_homefield(&self, operation: Operation<'_>) -> bool {
        operation.action_type == Isolate::ACTION_TYPE && self.0.releases_without_homefield()
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        if !self.accepts(attempt.operation) {
            return Err(io::Error::other("operation outside host isolation scope"));
        }
        let open = attempt.operation.action_type == Release::ACTION_TYPE;
        let before = self.0.compare_and_set_workload(!open, open)?;
        if before == open {
            return Err(io::Error::other(
                "workload access already in requested state",
            ));
        }
        Ok(Effect {
            at: attempt.at,
            result: ResultKind::Applied,
            before: access(before),
            after: access(open),
        })
    }
}

impl<T: HostTarget> LeaseTarget for HostEstate<T> {
    fn read(&mut self, undo: ExpiryUndo<'_>) -> io::Result<Map<String, Value>> {
        if undo.target != self.0.subject()
            || undo.expected.len() != 1
            || !undo.expected.contains_key(WORKLOAD_ACCESS)
        {
            return Err(io::Error::other("attributes outside host isolation scope"));
        }
        Ok(access(self.0.workload_access()?))
    }

    fn undo_if_unchanged(&mut self, undo: ExpiryUndo<'_>) -> io::Result<UndoAttempt> {
        if undo.requested_target != self.0.subject()
            || undo.target != self.0.subject()
            || undo.action_type != Release::ACTION_TYPE
            || !undo.arguments.as_object().is_some_and(Map::is_empty)
            || *undo.expected != access(false)
            || *undo.restore != access(true)
        {
            return Err(io::Error::other("inverse outside host isolation scope"));
        }
        let before = self.0.compare_and_set_workload(false, true)?;
        if before {
            Ok(UndoAttempt::Changed(access(before)))
        } else {
            Ok(UndoAttempt::Executed(ResultKind::Applied))
        }
    }

    fn observe(&mut self, undo: ExpiryUndo<'_>, now: DateTime<Utc>) -> io::Result<Snapshot> {
        if undo.target != self.0.subject() {
            return Err(io::Error::other("target outside host isolation scope"));
        }
        self.0.observe(now)
    }
}
