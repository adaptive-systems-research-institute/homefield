//! Execution state and restart-safe lease work under the ledger writer lock.

use std::{collections::BTreeMap, io};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    actuation::leases::{
        self, EarlyEnd, End, Expiry, ExpiryUndo, LeaseNotice, LeaseStatus, NoticeKind, OnFailure,
    },
    gate::facts::FactSchema,
};

use super::{
    Document, Execution, Ledger, Outcome, ResultKind, Transition, UndoBy, Verification,
    duration_seconds, invalid, string, time,
};

#[derive(Deserialize, Serialize)]
pub(super) struct Effect {
    sequence: u64,
    values_set: Map<String, Value>,
    window_until: Option<DateTime<Utc>>,
    on_adf_failure: Option<OnFailure>,
    prompt_at: Option<DateTime<Utc>>,
    expiry: Option<Attempt>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Attempt {
    Started,
    Finished(End),
}

#[derive(Clone, Copy)]
struct Lifecycle<'a> {
    execution: &'a Value,
    lease: &'a Value,
    in_force: bool,
    end: Option<&'a Value>,
    expiry_recorded: bool,
}

/// Whether validated end evidence establishes that the action has stopped.
pub(crate) fn end_stops_action(record: &Value) -> bool {
    record["result"] != "failed" && record["verified"] == true
}

impl Lifecycle<'_> {
    fn lease_until(&self) -> Option<DateTime<Utc>> {
        self.lease["lease_until"]
            .as_str()
            .and_then(|end| end.parse().ok())
    }

    fn can_confirm(&self, now: DateTime<Utc>) -> bool {
        self.in_force
            && self.end.is_none()
            && self.lease["event"] != "confirmed"
            && time(&self.execution["recorded"]).is_ok_and(|start| now >= start)
            && self.lease_until().is_none_or(|end| now < end)
    }

    fn due(&self, now: DateTime<Utc>) -> bool {
        self.in_force && !self.expiry_recorded && self.lease_until().is_some_and(|end| now >= end)
    }
}

impl Ledger<'_> {
    #[cfg(feature = "l9")]
    pub(super) fn retains_disposition_expiry(&self, allow: &str) -> bool {
        self.history
            .action_at(allow)
            .is_some_and(|action| action["keeps_expiry"] == true)
    }

    #[cfg(feature = "l9")]
    pub(crate) fn confirm_disposition(
        &mut self,
        confirmation: &crate::later::l9::Confirmation,
        now: DateTime<Utc>,
    ) -> io::Result<Document> {
        let allow = &confirmation.decision;
        let action = self
            .history
            .action_at(allow)
            .filter(|action| action["keeps_expiry"] == true)
            .ok_or_else(|| invalid("decision has no disposition lease"))?;
        let lifecycle = self.lifecycle(allow)?;
        let prior = lifecycle
            .lease_until()
            .filter(|end| *end == confirmation.lease_until && lifecycle.can_confirm(now))
            .filter(|_| {
                lifecycle.execution["verified"] == true
                    && lifecycle.execution["result"] == "applied"
            })
            .ok_or_else(|| {
                invalid("confirmation requires the current end of a verified open lease")
            })?;
        if now < time(&lifecycle.lease["recorded"])? {
            return Err(invalid("confirmation precedes the previous lease event"));
        }
        let lease_until = add_duration(prior, string(&action["lease"]))?;
        let (event, decision, fields) = Transition::Extended {
            allow,
            by: &confirmation.person,
            lease_until,
        }
        .fields()?;
        self.append(event, decision, now, fields)
    }

    pub(super) fn prepare_effect(
        &self,
        allow: &str,
        execution: &mut Execution,
        lease_until: Option<DateTime<Utc>>,
    ) -> io::Result<()> {
        let decision = self.history.allowed(allow)?;
        let window = &decision["computed"]["reversibility"]["undo_window"];
        let start = execution.carried_out_at;
        let window_until = window
            .as_str()
            .filter(|duration| *duration != "none")
            .map(|duration| add_duration(start, duration))
            .transpose()?;
        let action = self.history.action_at(allow);
        if let Some(action) = action
            && action["reversibility"]["undo"].as_str()
                != execution
                    .undo
                    .as_ref()
                    .map(|undo| undo.action_type.as_str())
        {
            return Err(invalid("execution undo does not match the authorized type"));
        }
        if let Some(undo) = &mut execution.undo {
            undo.window_until = window_until;
        }
        let band = string(&decision["computed"]["band"]);
        let deadline = self
            .approval_terms(band)
            .and_then(|terms| terms["deadline"].as_str());
        let prompt_at = match (window_until, deadline) {
            (Some(window), Some(deadline)) => {
                let end = lease_until.map_or(window, |lease| window.min(lease));
                let lead = delta(deadline)?;
                Some(end.checked_sub_signed(lead).unwrap_or(start).max(start))
            }
            _ => None,
        };
        let values_set = execution
            .after
            .iter()
            .filter(|(name, value)| execution.before.get(*name) != Some(*value))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        self.storage.save_effect(
            allow,
            &Effect {
                sequence: self.history.sequence(),
                values_set,
                window_until,
                on_adf_failure: action.and_then(|action| {
                    serde_json::from_value(action["on_adf_failure"].clone()).ok()
                }),
                prompt_at,
                expiry: None,
            },
        )
    }

    pub fn lease_status(&self, allow: &str) -> io::Result<LeaseStatus> {
        let lifecycle = self.lifecycle(allow)?;
        let effect = self.effect(allow, lifecycle.execution);
        Ok(LeaseStatus {
            decision: allow.into(),
            lease_until: lifecycle.lease_until(),
            undo_window_until: effect
                .as_ref()
                .and_then(|effect| effect.window_until)
                .or_else(|| time(&lifecycle.execution["undo"]["window_until"]).ok()),
            on_adf_failure: effect.and_then(|effect| effect.on_adf_failure),
            in_force: lifecycle.in_force,
        })
    }

    /// The caller supplies the authenticated person's identity.
    pub fn confirm_lease(
        &mut self,
        allow: &str,
        by: &str,
        now: DateTime<Utc>,
    ) -> io::Result<Document> {
        self.check_person(by)?;
        if !self.lifecycle(allow)?.can_confirm(now) {
            return Err(invalid("action cannot be confirmed at this time"));
        }
        self.transition(Transition::Confirmed { allow, by }, now)
    }

    /// Add the person's stated duration to the current lease end.
    pub fn extend_lease(
        &mut self,
        allow: &str,
        by: &str,
        duration: &str,
        now: DateTime<Utc>,
    ) -> io::Result<Document> {
        self.check_person(by)?;
        let action = self.lifecycle(allow)?;
        let prior = action
            .lease_until()
            .filter(|_| action.can_confirm(now))
            .ok_or_else(|| invalid("action has no open lease"))?;
        let lease_until = add_duration(prior, duration)?;
        if lease_until <= prior {
            return Err(invalid("extension must increase the lease"));
        }
        self.transition(
            Transition::Extended {
                allow,
                by,
                lease_until,
            },
            now,
        )
    }

    pub(crate) fn check_requested_undo(
        &self,
        original: &str,
        undo: &str,
        executed_at: DateTime<Utc>,
    ) -> io::Result<Option<DateTime<Utc>>> {
        let lifecycle = self.lifecycle(original)?;
        let original = self.history.allowed(original)?;
        let decision = self.history.check_execution(undo)?;
        if !lifecycle.in_force
            || executed_at < time(&lifecycle.execution["recorded"])?
            || target(decision) != target(original)
            || decision["action_type"] != lifecycle.execution["undo"]["action_type"]
            || lifecycle.execution["undo"]["action_type"].is_null()
        {
            return Err(invalid("undo allow does not match an effect in force"));
        }
        if executed_at < time(&decision["decided"])?
            || executed_at >= time(&decision["valid_until"])?
        {
            return Err(invalid("undo is outside the allow's execution window"));
        }
        let window = lifecycle.execution["undo"]["window_until"]
            .as_str()
            .map(|value| value.parse::<DateTime<Utc>>().map_err(invalid))
            .transpose()?;
        if window.is_some_and(|end| executed_at >= end) {
            return Err(invalid("the original action's undo window expired"));
        }
        Ok(window)
    }

    pub(crate) fn record_requested_end(
        &mut self,
        original: &str,
        undo: &str,
        at: DateTime<Utc>,
        outcome: Outcome,
    ) -> io::Result<Document> {
        self.check_requested_undo(original, undo, at)?;
        self.transition(
            Transition::Undone {
                allow: original,
                by: UndoBy::Decision(undo),
                outcome,
            },
            at,
        )
    }

    /// Record an independently observed end. A requested undo must already
    /// have passed the gate as its own action. Dispatch owns its execution.
    pub fn record_early_end(
        &mut self,
        allow: &str,
        by: UndoBy<'_>,
        schema: &FactSchema,
        evidence: EarlyEnd<'_>,
    ) -> io::Result<Document> {
        let EarlyEnd {
            result,
            executed_at,
            recorded_at,
            observed,
        } = evidence;
        if recorded_at < executed_at {
            return Err(invalid("undo evidence was recorded before the effect"));
        }
        let lifecycle = self.lifecycle(allow)?;
        if !lifecycle.in_force || executed_at < time(&lifecycle.execution["recorded"])? {
            return Err(invalid("early end needs an action in force"));
        }
        let original = self.history.allowed(allow)?;
        let action = string(&lifecycle.execution["undo"]["action_type"]);
        let undo_type = match by {
            UndoBy::Person(person) => {
                self.check_person(person)?;
                self.history.related_action_at(allow, action)
            }
            UndoBy::Decision(hash) => {
                self.check_requested_undo(allow, hash, executed_at)?;
                self.history.action_at(hash)
            }
            UndoBy::Condition => self.history.related_action_at(allow, action),
        };
        let verification =
            leases::verify(schema, undo_type, observed, target(original), recorded_at);
        if matches!(by, UndoBy::Condition)
            && !matches!(
                (result, verification),
                (ResultKind::Applied, Verification::Holds)
            )
        {
            return Err(invalid("the condition did not establish an end"));
        }
        // The A.9 event time also anchors the undo's rolling count.
        self.transition(
            Transition::Undone {
                allow,
                by,
                outcome: Outcome {
                    result,
                    verification,
                },
            },
            executed_at,
        )
    }

    pub fn lease_notices(&self, now: DateTime<Utc>) -> io::Result<Vec<LeaseNotice>> {
        let mut notices = Vec::new();
        for (allow, lifecycle) in self.lifecycles() {
            if !lifecycle.in_force {
                continue;
            }
            let original = self.history.allowed(allow)?;
            let band = string(&original["computed"]["band"]);
            let Some(approvers) = self
                .approval_terms(band)
                .and_then(|terms| terms["approvers"].as_array())
            else {
                continue;
            };
            let effect = self.effect(allow, lifecycle.execution);
            let window_until = effect
                .as_ref()
                .and_then(|effect| effect.window_until)
                .or_else(|| time(&lifecycle.execution["undo"]["window_until"]).ok());
            let kind = if lifecycle.end.is_some() {
                NoticeKind::EndNeedsAttention
            } else if lifecycle.can_confirm(now)
                && effect
                    .and_then(|effect| effect.prompt_at)
                    .is_some_and(|prompt| now >= prompt)
                && window_until.is_some_and(|end| now <= end)
            {
                NoticeKind::ConfirmOrUndo
            } else {
                continue;
            };
            notices.push(LeaseNotice {
                decision: allow.into(),
                target: target(original).into(),
                kind,
                approvers: approvers
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                undo_window_until: window_until,
            });
        }
        Ok(notices)
    }

    pub(crate) fn reconcile_expiries(
        &mut self,
        now: DateTime<Utc>,
        selects: impl Fn(Option<&Value>) -> bool,
        mut attempt: impl FnMut(Expiry<'_>) -> End,
    ) -> io::Result<Vec<Document>> {
        let due: Vec<_> = self
            .lifecycles()
            .into_iter()
            .filter(|(allow, lifecycle)| {
                lifecycle.due(now) && selects(self.history.action_at(allow))
            })
            .map(|(allow, lifecycle)| (allow.to_owned(), lifecycle.execution.clone()))
            .collect();
        let mut ends = Vec::new();
        for (allow, execution) in due {
            self.require_writable()?;
            let end = if let Some(mut effect) = self.effect(&allow, &execution) {
                match effect.expiry {
                    Some(Attempt::Started) => End::UNREADABLE,
                    Some(Attempt::Finished(end)) => end,
                    None => {
                        let original = self.history.allowed(&allow)?;
                        let action_type = string(&execution["undo"]["action_type"]);
                        let undo_type = self.history.related_action_at(&allow, action_type);
                        let before = execution["state_before"]
                            .as_object()
                            .expect("validated A.9");
                        let arguments = Value::Object(
                            original["arguments"]
                                .as_object()
                                .expect("validated arguments")
                                .iter()
                                .filter(|(name, _)| {
                                    undo_type.is_some_and(|action| {
                                        action["arguments"].get(*name).is_some()
                                    })
                                })
                                .map(|(name, value)| (name.clone(), value.clone()))
                                .collect(),
                        );
                        effect.expiry = Some(Attempt::Started);
                        self.storage.save_effect(&allow, &effect)?;
                        let end = attempt(Expiry {
                            undo: ExpiryUndo {
                                now,
                                decision: &allow,
                                requested_target: string(&original["target"]),
                                target: target(original),
                                action_type,
                                verb: undo_type.and_then(|action| action["verb"].as_str()),
                                arguments: &arguments,
                                expected: &effect.values_set,
                                restore: before,
                            },
                            undo_type,
                        });
                        effect.expiry = Some(Attempt::Finished(end));
                        self.storage.save_effect(&allow, &effect)?;
                        end
                    }
                }
            } else {
                End::UNREADABLE
            };
            ends.push(self.append("ended", json!(allow), now, end.fields())?);
        }
        Ok(ends)
    }

    fn effect(&self, allow: &str, execution: &Value) -> Option<Effect> {
        let effect: Effect = self.storage.read_effect(allow).ok()?;
        let before = execution["state_before"]
            .as_object()
            .expect("validated A.9");
        (execution["sequence"].as_u64() == Some(effect.sequence)
            && before.keys().eq(effect.values_set.keys()))
        .then_some(effect)
    }

    fn lifecycle(&self, allow: &str) -> io::Result<Lifecycle<'_>> {
        self.lifecycles()
            .remove(allow)
            .ok_or_else(|| invalid("no recorded action"))
    }

    /// Project a verified, separately authorized removal from its existing
    /// carried-out record. The exact prior placement and target must match.
    #[cfg(feature = "l11")]
    fn retire_removed_decoy(
        &self,
        actions: &mut BTreeMap<&str, Lifecycle<'_>>,
        removal: &Value,
        allow: &str,
    ) {
        use crate::later::l11::actions::{MARKER, PLACE, REMOVE};

        let removed = &removal["state_before"][MARKER];
        let Some(placement) = removed["decision"].as_str() else {
            return;
        };
        if removal["result"] == "applied"
            && removal["verified"] == true
            && self
                .effect(allow, removal)
                .is_some_and(|effect| effect.values_set.get(MARKER) == Some(&Value::Null))
            && let (Ok(placed), Ok(allowed)) =
                (self.history.allowed(placement), self.history.allowed(allow))
            && placed["action_type"] == PLACE
            && allowed["action_type"] == REMOVE
            && target(placed) == target(allowed)
            && let Some(original) = actions.get_mut(placement)
            && self
                .effect(placement, original.execution)
                .is_some_and(|effect| effect.values_set.get(MARKER) == Some(removed))
        {
            original.in_force = false;
        }
    }

    fn lifecycles(&self) -> BTreeMap<&str, Lifecycle<'_>> {
        let mut actions = BTreeMap::<_, Lifecycle<'_>>::new();
        for record in self.records().iter().map(Document::value) {
            let allow = string(&record["decision"]);
            match string(&record["event"]) {
                "carried_out" => {
                    #[cfg(feature = "l11")]
                    self.retire_removed_decoy(&mut actions, record, allow);
                    let in_force = record["result"] == "applied"
                        || record["state_before"]
                            .as_object()
                            .is_some_and(|before| !before.is_empty());
                    actions.insert(
                        allow,
                        Lifecycle {
                            execution: record,
                            lease: record,
                            in_force,
                            end: None,
                            expiry_recorded: false,
                        },
                    );
                }
                "confirmed" | "extended" => {
                    if let Some(action) = actions.get_mut(allow) {
                        action.lease = record;
                    }
                }
                "ended" | "undone" => {
                    if let Some(action) = actions.get_mut(allow) {
                        action.in_force = !end_stops_action(record);
                        action.end = Some(record);
                        action.expiry_recorded |= record["event"] == "ended";
                    }
                }
                _ => {}
            }
        }
        actions
    }

    fn approval_terms(&self, band: &str) -> Option<&Value> {
        self.records()
            .iter()
            .rev()
            .map(Document::value)
            .find(|record| {
                record["event"] == "activated" && record["document"]["kind"] == "defaults"
            })
            .and_then(|record| record["document"]["approval"].get(band))
    }

    fn check_person(&self, by: &str) -> io::Result<()> {
        if self.signers()?.contains_person(by) {
            Ok(())
        } else {
            Err(invalid("lease change needs a known person"))
        }
    }
}

fn target(allow: &Value) -> &str {
    allow["computed"]["target"]
        .as_str()
        .unwrap_or_else(|| string(&allow["target"]))
}

fn delta(duration: &str) -> io::Result<TimeDelta> {
    if !crate::formats::duration(duration) {
        return Err(invalid("invalid duration"));
    }
    duration_seconds(duration)
        .and_then(|duration| i64::try_from(duration).ok())
        .and_then(TimeDelta::try_seconds)
        .ok_or_else(|| invalid("duration is outside the timestamp range"))
}

fn add_duration(start: DateTime<Utc>, duration: &str) -> io::Result<DateTime<Utc>> {
    start
        .checked_add_signed(delta(duration)?)
        .ok_or_else(|| invalid("deadline is outside the timestamp range"))
}
