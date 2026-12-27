//! Conditional lease ends. Dispatch can supply a local adapter without retaining
//! the credential that originally carried out the action.

use std::io;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    estate::snapshot::Snapshot,
    formats::Document,
    gate::{
        conditions::{ConditionUse, ConditionValue, Level},
        facts::FactSchema,
    },
    ledger::{ExpiryState, Ledger, Outcome, ResultKind, Verification},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OnFailure {
    Hold,
    Release,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseStatus {
    pub decision: String,
    pub lease_until: Option<DateTime<Utc>>,
    pub undo_window_until: Option<DateTime<Utc>>,
    /// Absent on older evidence that has no recorded execution state.
    pub on_adf_failure: Option<OnFailure>,
    pub in_force: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoticeKind {
    ConfirmOrUndo,
    EndNeedsAttention,
}

/// Stable within a ledger. Use the decision and kind to replace an existing
/// notice in the local inbox across ticks and restarts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseNotice {
    pub decision: String,
    pub target: String,
    pub kind: NoticeKind,
    pub approvers: Vec<String>,
    pub undo_window_until: Option<DateTime<Utc>>,
}

/// The inverse bound to the original activation and allow. The adapter may
/// restore only the named attributes and must leave all unrelated values alone.
#[derive(Clone, Copy)]
pub struct ExpiryUndo<'a> {
    pub now: DateTime<Utc>,
    pub decision: &'a str,
    /// The typed request target and the stable target resolved at authorization.
    pub requested_target: &'a str,
    pub target: &'a str,
    pub action_type: &'a str,
    pub verb: Option<&'a str>,
    pub arguments: &'a Value,
    pub expected: &'a Map<String, Value>,
    pub restore: &'a Map<String, Value>,
}

pub enum UndoAttempt {
    Changed(Map<String, Value>),
    Executed(ResultKind),
}

pub trait LeaseTarget {
    /// Return the values of the named attributes. Report known absence as
    /// null and return an error when the target cannot be read.
    fn read(&mut self, undo: ExpiryUndo<'_>) -> io::Result<Map<String, Value>>;

    /// Compare and restore as one target-side operation. A changed value
    /// wins even if the change occurred after the worker's initial read.
    fn undo_if_unchanged(&mut self, undo: ExpiryUndo<'_>) -> io::Result<UndoAttempt>;

    /// Read fresh facts for verification after an attempted undo.
    fn observe(&mut self, undo: ExpiryUndo<'_>, now: DateTime<Utc>) -> io::Result<Snapshot>;
}

pub struct Reconciliation {
    pub ends: Vec<Document>,
    pub notices: Vec<LeaseNotice>,
}

/// Evidence of an undo attempt or an independently observed end.
pub struct EarlyEnd<'a> {
    pub result: ResultKind,
    /// When the undo was attempted or the independent end was observed.
    pub executed_at: DateTime<Utc>,
    /// When the effect was verified and its evidence was ready to record.
    pub recorded_at: DateTime<Utc>,
    pub observed: Option<&'a Snapshot>,
}

/// One worker tick, also run on startup. Drive it from the serialized local
/// service on deadline wakeups. Notices are a durable inbox projection.
pub fn reconcile(
    ledger: &mut Ledger<'_>,
    adapter: &mut impl LeaseTarget,
    schema: &FactSchema,
    now: DateTime<Utc>,
) -> io::Result<Reconciliation> {
    reconcile_selected(ledger, adapter, schema, now, |_action| {
        #[cfg(feature = "l9")]
        if _action.is_some_and(|action| crate::later::l9::is_disposition(&action["verb"])) {
            return false;
        }
        true
    })
}

pub(crate) fn reconcile_selected(
    ledger: &mut Ledger<'_>,
    adapter: &mut impl LeaseTarget,
    schema: &FactSchema,
    now: DateTime<Utc>,
    selects: impl Fn(Option<&Value>) -> bool,
) -> io::Result<Reconciliation> {
    let ends =
        ledger.reconcile_expiries(now, selects, |expiry| attempt(adapter, schema, expiry, now))?;
    Ok(Reconciliation {
        ends,
        notices: ledger.lease_notices(now)?,
    })
}

pub(crate) struct Expiry<'a> {
    pub undo: ExpiryUndo<'a>,
    pub undo_type: Option<&'a Value>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub(crate) enum End {
    Left,
    Outcome(Outcome),
}

impl End {
    pub(crate) const UNREADABLE: Self = Self::Outcome(Outcome {
        result: ResultKind::Failed,
        verification: Verification::Unverifiable,
    });

    pub(crate) fn fields(self) -> Value {
        match self {
            Self::Left => json!({"result": "left", "verified": true}),
            Self::Outcome(outcome) => outcome.fields(),
        }
    }
}

fn attempt(
    adapter: &mut impl LeaseTarget,
    schema: &FactSchema,
    expiry: Expiry<'_>,
    now: DateTime<Utc>,
) -> End {
    let undo = expiry.undo;
    let observed = adapter.read(undo).ok();
    match ExpiryState::compare(undo.expected, observed.as_ref()) {
        ExpiryState::Changed => return End::Left,
        ExpiryState::Unreadable => return End::UNREADABLE,
        ExpiryState::Unchanged => {}
    }
    let Some(undo_type) = expiry.undo_type else {
        return End::UNREADABLE;
    };
    // The original allow covers expiry. The undo window schedules the
    // operator prompt, and the adapter reports whether the inverse succeeds.
    let target = undo.target;
    let expected = undo.expected;
    match adapter.undo_if_unchanged(undo) {
        Ok(UndoAttempt::Changed(observed))
            if ExpiryState::compare(expected, Some(&observed)) == ExpiryState::Changed =>
        {
            End::Left
        }
        Ok(UndoAttempt::Executed(result)) => End::Outcome(Outcome {
            result,
            verification: verify(
                schema,
                Some(undo_type),
                adapter.observe(undo, now).ok().as_ref(),
                target,
                now,
            ),
        }),
        _ => End::UNREADABLE,
    }
}

pub(crate) fn verify(
    schema: &FactSchema,
    acting_type: Option<&Value>,
    observed: Option<&Snapshot>,
    target: &str,
    now: DateTime<Utc>,
) -> Verification {
    let evaluate = || {
        let condition = acting_type?["verification"].as_str()?;
        let condition = schema.compile(condition, ConditionUse::Verification).ok()?;
        let facts = schema
            .snapshot(observed?.resolve_target(target, now))
            .ok()?;
        Some(condition.evaluate(&facts, Level::A0).ok()?.value)
    };
    match evaluate() {
        Some(ConditionValue::True) => Verification::Holds,
        Some(ConditionValue::False) => Verification::Fails,
        _ => Verification::Unverifiable,
    }
}
