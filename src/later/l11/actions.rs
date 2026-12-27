//! Local actuation for one pre-registered inert marker.

use std::io;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        dispatch::{Attempt, Effect},
        leases::{ExpiryUndo, LeaseTarget, UndoAttempt},
    },
    authority::broker::LocalEstate,
    estate::snapshot::Snapshot,
    ledger::ResultKind,
};

use super::inventory::registered;

pub const PLACE: &str = "place_decoy";
pub const REMOVE: &str = "remove_decoy";
pub const CATALOG_PROPOSALS: &str = include_str!("actions.yaml");
const ADAPTER: &str = "local-decoy";
pub(crate) const MARKER: &str = "decoy_placement";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ownership {
    Owned,
    Unknown,
    Disputed,
    ThirdParty,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Content {
    SyntheticCredential,
    PassiveText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Placement {
    decision: String,
    content: Content,
}

impl Placement {
    /// Fixed inert bytes. The decision distinguishes successive activations
    /// at the same slot. Use the local contact sensor to report a visit.
    pub fn text(&self) -> String {
        let text = match self.content {
            Content::SyntheticCredential => "Synthetic credential: HOMEFIELD-INVALID",
            Content::PassiveText => "Synthetic service inventory marker",
        };
        format!("{text}\nPlacement: {}\n", self.decision)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Marker {
    Absent,
    Placed(Placement),
    /// The path contains different content. Never import it into the ledger.
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlacementBlock {
    Ownership,
    Registration,
    FirstPartyExclusion,
    Occupied,
}

/// Trusted inputs from the owner-controlled local target. The registration
/// must be committed before the marker slot can be exposed.
pub struct Slot {
    pub ownership: Ownership,
    pub inventory: Option<Snapshot>,
    pub first_party_exclusion_verified: bool,
    pub marker: Marker,
}

impl Slot {
    pub fn placement_ready(&self, subject: &str, now: DateTime<Utc>) -> Result<(), PlacementBlock> {
        if self.ownership != Ownership::Owned {
            return Err(PlacementBlock::Ownership);
        }
        let map = self
            .inventory
            .as_ref()
            .ok_or(PlacementBlock::Registration)?;
        registered(map, subject, now).map_err(|_| PlacementBlock::Registration)?;
        if !self.first_party_exclusion_verified
            || map.routine_assets(now).any(|asset| asset.id() == subject)
        {
            return Err(PlacementBlock::FirstPartyExclusion);
        }
        if self.marker != Marker::Absent {
            return Err(PlacementBlock::Occupied);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub struct Receipt {
    pub at: DateTime<Utc>,
    pub before: Marker,
    pub after: Marker,
}

pub enum Change {
    Keep,
    Place(Placement),
    Remove,
}

/// One owner-provisioned local slot. Serialize inspection, registration and
/// writes (including operator writes) against update. Commit the new marker
/// and the correlated receipt together, or leave the slot as it was. Inspect
/// must distinguish exact managed bytes from operator changes and unreadable
/// state. Only the fixed placement text belongs in the exposed slot.
pub trait DecoyTarget {
    fn subject(&self) -> &str;
    fn inspect(&self, now: DateTime<Utc>) -> io::Result<Slot>;
    fn update(
        &mut self,
        now: DateTime<Utc>,
        decision: Option<&str>,
        change: impl FnOnce(&Slot) -> io::Result<Change>,
    ) -> io::Result<(Marker, Marker)>;
    fn recover(&mut self, attempt: Attempt<'_>) -> io::Result<Option<Receipt>>;
    /// Independently observe the declared verification facts after an end.
    fn observe(&self, now: DateTime<Utc>) -> io::Result<Snapshot>;
}

#[derive(Default)]
pub struct DecoyChange<const REMOVE_MARKER: bool>;

pub type Place = DecoyChange<false>;
pub type Remove = DecoyChange<true>;

impl<const REMOVE_MARKER: bool> Adapter for DecoyChange<REMOVE_MARKER> {
    const ID: &'static str = ADAPTER;
    const ACTION_TYPE: &'static str = if REMOVE_MARKER { REMOVE } else { PLACE };

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

/// The installer binds a target to a single owned workflow slot and one
/// fixed content class. A request cannot supply a path, bytes or destination.
pub struct DecoyEstate<T> {
    target: T,
    content: Content,
}

impl<T: DecoyTarget> DecoyEstate<T> {
    pub fn new(target: T, content: Content) -> Self {
        Self { target, content }
    }

    pub fn plan_placement(&self, now: DateTime<Utc>) -> io::Result<()> {
        self.target
            .inspect(now)?
            .placement_ready(self.target.subject(), now)
            .map_err(readiness_error)
    }

    fn check_inverse(&self, undo: ExpiryUndo<'_>) -> io::Result<()> {
        if undo.target == self.target.subject()
            && undo.requested_target == undo.target
            && undo.action_type == REMOVE
            && undo.verb == Some("remove")
            && empty(undo.arguments)
            && undo.expected.len() == 1
            && undo
                .expected
                .get(MARKER)
                .is_some_and(|value| value["decision"] == undo.decision)
            && *undo.restore == recorded_marker(&Marker::Absent)
        {
            Ok(())
        } else {
            Err(denied("inverse outside the decoy placement scope"))
        }
    }
}

impl<T: DecoyTarget> LocalEstate for DecoyEstate<T> {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        operation.adapter == ADAPTER
            && operation.target.starts_with("service:")
            && operation.target == self.target.subject()
            && operation.requested_target == operation.target
            && empty(operation.arguments)
            && matches!(
                (operation.action_type, operation.verb),
                (PLACE, "place") | (REMOVE, "remove")
            )
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        if !self.accepts(attempt.operation) {
            return Err(denied("operation outside the decoy slot scope"));
        }
        let (before, after) = self
            .target
            .update(attempt.at, Some(attempt.decision), |slot| {
                if attempt.operation.action_type == PLACE {
                    slot.placement_ready(attempt.operation.target, attempt.at)
                        .map_err(readiness_error)?;
                    return Ok(Change::Place(Placement {
                        decision: attempt.decision.into(),
                        content: self.content,
                    }));
                }
                let Marker::Placed(placement) = &slot.marker else {
                    return Err(denied("no managed marker at this slot"));
                };
                if slot.ownership != Ownership::Owned
                    || attempt.undo_of.is_some_and(|id| placement.decision != id)
                {
                    return Err(denied("removal outside the owned placement scope"));
                }
                Ok(Change::Remove)
            })?;
        Ok(effect(attempt.at, &before, &after))
    }

    fn recover(&mut self, attempt: Attempt<'_>) -> io::Result<Option<Effect>> {
        if !self.accepts(attempt.operation) {
            return Err(denied("recovery outside the decoy slot scope"));
        }
        Ok(self
            .target
            .recover(attempt)?
            .map(|receipt| effect(receipt.at, &receipt.before, &receipt.after)))
    }
}

impl<T: DecoyTarget> LeaseTarget for DecoyEstate<T> {
    fn read(&mut self, undo: ExpiryUndo<'_>) -> io::Result<Map<String, Value>> {
        self.check_inverse(undo)?;
        let slot = self.target.inspect(undo.now)?;
        if slot.ownership != Ownership::Owned {
            return Err(denied("decoy ownership could not be verified"));
        }
        Ok(recorded_marker(&slot.marker))
    }

    fn undo_if_unchanged(&mut self, undo: ExpiryUndo<'_>) -> io::Result<UndoAttempt> {
        self.check_inverse(undo)?;
        let (before, _) = self.target.update(undo.now, None, |slot| {
            if slot.ownership != Ownership::Owned {
                return Err(denied("decoy ownership could not be verified"));
            }
            if recorded_marker(&slot.marker) == *undo.expected {
                Ok(Change::Remove)
            } else {
                Ok(Change::Keep)
            }
        })?;
        let before = recorded_marker(&before);
        if before == *undo.expected {
            Ok(UndoAttempt::Executed(ResultKind::Applied))
        } else {
            Ok(UndoAttempt::Changed(before))
        }
    }

    fn observe(&mut self, undo: ExpiryUndo<'_>, now: DateTime<Utc>) -> io::Result<Snapshot> {
        self.check_inverse(undo)?;
        self.target.observe(now)
    }
}

fn effect(at: DateTime<Utc>, before: &Marker, after: &Marker) -> Effect {
    Effect {
        at,
        result: ResultKind::Applied,
        before: recorded_marker(before),
        after: recorded_marker(after),
    }
}

fn empty(arguments: &Value) -> bool {
    arguments.as_object().is_some_and(Map::is_empty)
}

fn recorded_marker(marker: &Marker) -> Map<String, Value> {
    let value = match marker {
        Marker::Placed(placement) => serde_json::json!(placement),
        Marker::Absent => Value::Null,
        Marker::Other => Value::Bool(false),
    };
    [(MARKER.into(), value)].into_iter().collect()
}

fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn readiness_error(block: PlacementBlock) -> io::Error {
    denied(match block {
        PlacementBlock::Ownership => "decoy ownership could not be verified",
        PlacementBlock::Registration => "fresh decoy registration required",
        PlacementBlock::FirstPartyExclusion => "first-party decoy exclusion could not be verified",
        PlacementBlock::Occupied => "decoy slot is occupied",
    })
}
