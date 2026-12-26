//! Apply only a reviewed Boolean configuration change or its requested inverse.

use std::io;

use serde_json::{Value, json};

use crate::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        dispatch::{Attempt, Effect},
    },
    authority::broker::LocalEstate,
    ledger::ResultKind,
};

use super::{Artifact, Handoff, Registry, invalid};

const ADAPTER: &str = "harden-configuration";

#[derive(Default)]
pub struct ConfigurationChange<const UNDO: bool>;

pub type Repair = ConfigurationChange<false>;
pub type Restore = ConfigurationChange<true>;

impl<const UNDO: bool> Adapter for ConfigurationChange<UNDO> {
    const ID: &'static str = ADAPTER;
    const ACTION_TYPE: &'static str = if UNDO {
        "restore_configuration"
    } else {
        "repair_configuration"
    };

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

/// An owner-provided writer for one configuration. The comparison and write
/// must be atomic with respect to other writes to this target.
pub trait ConfigurationTarget {
    fn subject(&self) -> &str;
    fn replace_if_current(&mut self, expected: &str, replacement: &str) -> io::Result<()>;
}

/// The issuer owns the writer and the A1 handoff. Requests can name the
/// reviewed artifact but cannot supply a configuration path or replacement.
pub struct RepairEstate<'a, T> {
    registry: &'a Registry,
    handoff: &'a Handoff,
    target: T,
    arguments: Value,
}

impl<'a, T> RepairEstate<'a, T> {
    pub fn new(registry: &'a Registry, handoff: &'a Handoff, target: T) -> Self {
        Self {
            registry,
            handoff,
            target,
            arguments: json!({"artifact": handoff.asset}),
        }
    }
}

impl<T: ConfigurationTarget> LocalEstate for RepairEstate<'_, T> {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        operation.adapter == ADAPTER
            && operation.target == self.target.subject()
            && operation.arguments == &self.arguments
            && matches!(
                (operation.action_type, operation.verb),
                (Repair::ACTION_TYPE, "remediate") | (Restore::ACTION_TYPE, "restore")
            )
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        let operation = attempt.operation;
        let original = self.handoff.decision_hash();
        let undo = operation.action_type == Restore::ACTION_TYPE;
        if !self.accepts(operation)
            || if undo {
                attempt.undo_of != Some(original) || attempt.decision == original
            } else {
                attempt.undo_of.is_some() || attempt.decision != original
            }
        {
            return Err(invalid(
                "decision does not match the reviewed configuration change",
            ));
        }

        // Re-read the bytes at the issuer's one-effect boundary. The digest
        // covers the exact configurations as well as their typed subject.
        let artifact: Artifact =
            serde_json::from_slice(&self.registry.read_artifact(&self.handoff.asset)?)?;
        if artifact.task.finding.subject != operation.target
            || artifact.diff.action_type != Repair::ACTION_TYPE
            || artifact.diff.undo_type != Restore::ACTION_TYPE
        {
            return Err(invalid("artifact is outside the typed configuration scope"));
        }
        let (expected, replacement, before, after) = if undo {
            (
                &artifact.after,
                &artifact.before,
                artifact.diff.after,
                artifact.diff.before,
            )
        } else {
            (
                &artifact.before,
                &artifact.after,
                artifact.diff.before,
                artifact.diff.after,
            )
        };
        self.target.replace_if_current(expected, replacement)?;
        Ok(Effect {
            at: attempt.at,
            result: ResultKind::Applied,
            before: [(artifact.diff.setting.clone(), Value::Bool(before))]
                .into_iter()
                .collect(),
            after: [(artifact.diff.setting, Value::Bool(after))]
                .into_iter()
                .collect(),
        })
    }
}
