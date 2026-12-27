//! Live execution under the authority store's exclusive writer lock.

use std::{cell::OnceCell, io};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    authority::{
        broker::{LocalEstate, LocalIssuer},
        store::AuthorityStore,
    },
    estate::snapshot::{ResolvedTarget, Snapshot},
    formats::{Document, FormatError},
    gate::{decide::RuntimeSnapshot, facts::FactSchema},
    ledger::{Attribution, Execution, ExecutionRecheck, Outcome, ResultKind, UndoHandle},
};

use super::{ActuationError, Adapter, Operation, adapters::eviction, leases};
use ActuationError::{
    AlreadyIssued, EffectFailed, Expired, ScopeMismatch, Unauthorized, Unavailable,
};

#[derive(Clone, Copy)]
pub enum Profile {
    Map,
    Harden,
    Hold,
    Respond,
    #[cfg(feature = "l11")]
    RespondWithDeceive,
}

impl Profile {
    fn permits(self, action: &Value, decision: &Value) -> bool {
        match self {
            Self::Map => false,
            Self::Harden => {
                action["function"] == "harden"
                    && decision["autonomy"] == "A1"
                    && decision["approvals"]
                        .as_array()
                        .is_some_and(|approvals| !approvals.is_empty())
            }
            Self::Hold => matches!(action["function"].as_str(), Some("harden" | "isolate")),
            #[cfg(feature = "l11")]
            Self::RespondWithDeceive => {
                use crate::later::l11::actions::{PLACE, REMOVE};
                (action["function"] == "deceive"
                    && matches!(action["id"].as_str(), Some(PLACE | REMOVE)))
                    || Self::Respond.permits(action, decision)
            }
            Self::Respond => matches!(
                action["function"].as_str(),
                Some("harden" | "isolate" | "evict" | "restore")
            ),
        }
    }
}

#[cfg(test)]
#[test]
fn core_profiles_carry_only_their_cumulative_action_functions() {
    use serde_json::json;

    for (function, first_profile) in [
        ("model", None),
        ("detect", None),
        ("harden", Some(1)),
        ("isolate", Some(2)),
        ("evict", Some(3)),
        ("restore", Some(3)),
        ("deceive", None),
    ] {
        let action = json!({"function": function});
        for (index, profile) in [
            Profile::Map,
            Profile::Harden,
            Profile::Hold,
            Profile::Respond,
        ]
        .into_iter()
        .enumerate()
        {
            for (level, approved) in [("A1", false), ("A1", true), ("A2", false), ("A3", false)] {
                let approvals = if approved {
                    vec!["fixture-approval"]
                } else {
                    vec![]
                };
                let decision = json!({"autonomy": level, "approvals": approvals});
                let expected = first_profile.is_some_and(|first| index >= first)
                    && (index != 1 || (level == "A1" && approved));
                assert_eq!(
                    profile.permits(&action, &decision),
                    expected,
                    "{function} in profile {index} at {level} with approval={approved}"
                );
            }
        }
    }
}

/// Read from the trusted estate and sensing plane at the time of each check.
/// Dispatch excludes its own allow from the durable rate count.
pub trait ExecutionFacts {
    fn runtime(&self, now: DateTime<Utc>) -> RuntimeSnapshot<'_>;
    fn snapshot(&self, now: DateTime<Utc>) -> Result<Option<Snapshot>, FormatError>;
    /// Observe this operation independently of the effect receipt. A scoped
    /// observation can represent an address that has no inventory asset.
    fn effect_snapshot(
        &self,
        _target: &str,
        _arguments: &Value,
        now: DateTime<Utc>,
    ) -> Result<Option<Snapshot>, FormatError> {
        self.snapshot(now)
    }
    fn finding(&self, _id: &str) -> Option<(&Document, &str)> {
        None
    }
}

pub struct Dispatch<'a> {
    pub profile: Profile,
    pub schema: &'a FactSchema,
    pub facts: &'a dyn ExecutionFacts,
    pub attribution: &'a Attribution<'a>,
}

pub struct Request<'a> {
    pub allow: &'a str,
    pub target: &'a str,
    pub undo_of: Option<&'a str>,
}

/// The estate can retain a receipt keyed by the allow. Only the broker passes
/// this information to its backend, with no authority to execute a second time.
#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub decision: &'a str,
    pub undo_of: Option<&'a str>,
    pub operation: Operation<'a>,
    pub at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct Effect {
    pub at: DateTime<Utc>,
    pub result: ResultKind,
    /// Include the observed pre- and post-values for the affected attributes.
    /// Known absence is null. Unchanged entries are filtered by the ledger.
    pub before: Map<String, Value>,
    pub after: Map<String, Value>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Claim {
    pub(super) undo_of: Option<String>,
    #[cfg(feature = "l10")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checked_tool: Option<crate::later::l10::CheckedPin>,
    pub(crate) state: ClaimState,
}

#[derive(Deserialize, Serialize)]
pub(crate) enum ClaimState {
    Claimed,
    Started(DateTime<Utc>),
    Observed {
        at: DateTime<Utc>,
        before: Map<String, Value>,
        after: Map<String, Value>,
        outcome: Outcome,
    },
}

impl Dispatch<'_> {
    /// Record a separately allowed Respond observation without issuing a
    /// write capability. An unreadable target leaves explicit evidence.
    pub fn check_eviction(
        &self,
        store: &mut AuthorityStore,
        allow: &str,
        target: &str,
        now: DateTime<Utc>,
    ) -> Result<Document, ActuationError> {
        let authority = Authorization::read(store, allow)?;
        let supports_eviction_check = match self.profile {
            Profile::Respond => true,
            #[cfg(feature = "l11")]
            Profile::RespondWithDeceive => true,
            _ => false,
        };
        if !supports_eviction_check
            || !target.starts_with("identity:")
            || authority.decision["target"] != target
            || authority.decision["computed"]["target"] != target
            || authority.decision["action_type"] != eviction::CHECK
            || authority.decision["arguments"] != serde_json::json!({})
            || authority.action["function"] != "detect"
            || authority.action["verb"] != "query"
            || authority.action["changes_state"] != false
            || authority.action["verification"] != eviction::CLEAR
        {
            return Err(Unauthorized);
        }
        if now >= authority.expiry()? {
            return Err(Expired);
        }
        if store.ledger().dispatch_outcome(allow).is_some() {
            return Err(AlreadyIssued);
        }
        self.recheck(store, &authority, now)?;
        let snapshot = self
            .facts
            .effect_snapshot(target, &authority.decision["arguments"], now)
            .ok()
            .flatten();
        let verification = leases::verify(
            self.schema,
            Some(&authority.action),
            snapshot.as_ref(),
            target,
            now,
        );
        store
            .record_execution(
                allow,
                self.attribution,
                Execution {
                    before: Map::new(),
                    after: Map::new(),
                    undo: None,
                    outcome: Outcome {
                        result: ResultKind::Applied,
                        verification,
                    },
                    carried_out_at: now,
                },
                now,
            )
            .map_err(storage_error)
    }

    /// Recheck and spend one durable allow before invoking a typed adapter.
    /// The mutable authority store orders policy, claim and rate transitions.
    pub fn execute<E: LocalEstate, A: Adapter>(
        &self,
        store: &mut AuthorityStore,
        issuer: &LocalIssuer<E>,
        request: Request<'_>,
        adapter: &mut A,
    ) -> Result<Document, ActuationError> {
        if !store.matches_estate(issuer.ledger_key()) {
            return Err(Unauthorized);
        }
        let Request {
            allow,
            target,
            undo_of,
        } = request;
        let authority = Authorization::read(store, allow)?;
        let now = issuer.now()?;
        let expires = authority.expiry()?;
        if now >= expires {
            return Err(Expired);
        }
        if store.ledger().dispatch_outcome(allow).is_some()
            || store
                .ledger()
                .claim(allow)
                .map_err(storage_error)?
                .is_some()
        {
            return Err(AlreadyIssued);
        }
        let deadline = self.recheck(store, &authority, now)?;
        let operation = authority.operation::<A>()?;
        if target != authority.decision["target"]
            || !self.profile.permits(&authority.action, &authority.decision)
        {
            return Err(Unauthorized);
        }
        #[cfg(feature = "l10")]
        let checked_tool = issuer.check_tool(store, operation, allow)?;
        let requires_release = authority.action["on_adf_failure"] == "release";
        issuer.check_scope(operation, requires_release)?;
        if let Some(original) = undo_of {
            store
                .ledger()
                .check_requested_undo(original, allow, now)
                .map_err(|_| Unauthorized)?;
        }
        let mut claim = Claim {
            #[cfg(feature = "l10")]
            checked_tool,
            undo_of: undo_of.map(str::to_owned),
            state: ClaimState::Claimed,
        };
        store
            .ledger()
            .write_claim(allow, &claim, true)
            .map_err(storage_error)?;
        let mut effect = None;
        let result = issuer.issue(
            Attempt {
                decision: allow,
                undo_of,
                operation,
                at: now,
            },
            (expires, deadline),
            requires_release,
            adapter,
            |starts, _estate| {
                let mut change = self.recheck(store, &authority, starts)?;
                if let Some(original) = undo_of
                    && let Some(window) = store
                        .ledger()
                        .check_requested_undo(original, allow, starts)
                        .map_err(|_| Unauthorized)?
                {
                    change = Some(change.map_or(window, |deadline| deadline.min(window)));
                }
                #[cfg(feature = "l10")]
                {
                    let checked = store.check_tool(
                        operation.adapter,
                        operation.verb,
                        _estate
                            .tool_definition(operation.adapter, operation.verb)
                            .as_ref(),
                        Some(allow),
                    )?;
                    if checked != claim.checked_tool {
                        return Err(Unauthorized);
                    }
                }
                claim.state = ClaimState::Started(starts);
                store
                    .ledger()
                    .write_claim(allow, &claim, false)
                    .map_err(storage_error)?;
                Ok(change)
            },
            &mut effect,
        );
        if let Some(effect) = effect {
            self.record_observation(store, issuer.now()?, &authority, claim, effect)
        } else {
            result?;
            Err(EffectFailed)
        }
    }

    /// Read-only estate reconciliation. A spent allow is never issued again,
    /// even when the backend cannot establish whether the effect occurred.
    pub fn reconcile<E: LocalEstate, A: Adapter>(
        &self,
        store: &mut AuthorityStore,
        issuer: &LocalIssuer<E>,
        allow: &str,
    ) -> Result<Option<Document>, ActuationError> {
        if !store.matches_estate(issuer.ledger_key()) {
            return Err(Unauthorized);
        }
        if let Some(record) = store.ledger().dispatch_outcome(allow) {
            return Ok(Some(record.clone()));
        }
        let Some(claim) = store.ledger().claim(allow).map_err(storage_error)? else {
            return Ok(None);
        };
        let authority = Authorization::read(store, allow)?;
        match claim.state {
            ClaimState::Claimed => Ok(None),
            ClaimState::Observed { .. } => self
                .commit(store, allow, &authority.action, claim)
                .map(Some),
            ClaimState::Started(at) => {
                let operation = authority.operation::<A>()?;
                let Some(effect) = issuer.recover(Attempt {
                    decision: allow,
                    undo_of: claim.undo_of.as_deref(),
                    operation,
                    at,
                })?
                else {
                    return Ok(None);
                };
                self.record_observation(store, issuer.now()?, &authority, claim, effect)
                    .map(Some)
            }
        }
    }

    fn recheck(
        &self,
        store: &mut AuthorityStore,
        authority: &Authorization<'_>,
        now: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>, ActuationError> {
        let snapshot = OnceCell::new();
        let authorized = store
            .recheck_execution(
                self.schema,
                authority.id,
                ExecutionRecheck {
                    now,
                    runtime: self.facts.runtime(now),
                },
                self.attribution,
                || {
                    snapshot
                        .get_or_init(|| self.facts.snapshot(now))
                        .as_ref()
                        .map(Option::as_ref)
                        .map_err(Clone::clone)
                },
                |id| self.facts.finding(id),
            )
            .map_err(|error| {
                if error.kind() == io::ErrorKind::InvalidData {
                    Unauthorized
                } else {
                    Unavailable
                }
            })?;
        let mapped = snapshot
            .get()
            .and_then(|result| result.as_ref().ok())
            .and_then(Option::as_ref)
            .is_some_and(|snapshot| {
                match snapshot.resolve_target(text(&authority.decision["target"]), now) {
                    ResolvedTarget::Registered(asset) => asset.is_fresh(),
                    ResolvedTarget::UnregisteredAddress(_) => {
                        snapshot.assets(now).any(|asset| asset.is_fresh())
                    }
                    ResolvedTarget::Unknown => false,
                }
            });
        if mapped {
            authorized.ok_or(Unauthorized)
        } else {
            Err(Unauthorized)
        }
    }

    fn record_observation(
        &self,
        store: &mut AuthorityStore,
        now: DateTime<Utc>,
        authority: &Authorization<'_>,
        mut claim: Claim,
        effect: Effect,
    ) -> Result<Document, ActuationError> {
        let ClaimState::Started(started) = claim.state else {
            return Err(Unavailable);
        };
        if effect.at < started
            || effect.at >= authority.expiry()?
            || effect.at > now
            || effect.before.keys().ne(effect.after.keys())
        {
            return Err(Unavailable);
        }
        let target = text(&authority.decision["target"]);
        let snapshot = self
            .facts
            .effect_snapshot(target, &authority.decision["arguments"], now)
            .ok()
            .flatten();
        claim.state = ClaimState::Observed {
            at: effect.at,
            before: effect.before,
            after: effect.after,
            outcome: Outcome {
                result: effect.result,
                verification: leases::verify(
                    self.schema,
                    Some(&authority.action),
                    snapshot.as_ref(),
                    target,
                    now,
                ),
            },
        };
        store
            .ledger()
            .write_claim(authority.id, &claim, false)
            .map_err(storage_error)?;
        self.commit(store, authority.id, &authority.action, claim)
    }

    fn commit(
        &self,
        store: &mut AuthorityStore,
        allow: &str,
        action: &Value,
        claim: Claim,
    ) -> Result<Document, ActuationError> {
        let ClaimState::Observed {
            at,
            before,
            after,
            outcome,
        } = claim.state
        else {
            return Err(Unavailable);
        };
        if let Some(original) = claim.undo_of {
            return store
                .ledger()
                .record_requested_end(&original, allow, at, outcome)
                .map_err(storage_error);
        }
        let undo = action["reversibility"]["undo"]
            .as_str()
            .map(|action_type| UndoHandle {
                action_type: action_type.into(),
                window_until: None,
            });
        store
            .record_execution(
                allow,
                self.attribution,
                Execution {
                    before,
                    after,
                    undo,
                    outcome,
                    carried_out_at: at,
                },
                at,
            )
            .map_err(storage_error)
    }
}

struct Authorization<'a> {
    id: &'a str,
    decision: Value,
    action: Value,
}

impl<'a> Authorization<'a> {
    fn read(store: &mut AuthorityStore, id: &'a str) -> Result<Self, ActuationError> {
        let (decision, action) = store
            .ledger()
            .dispatch_documents(id)
            .map_err(|_| Unauthorized)?;
        Ok(Self {
            id,
            decision: decision.clone(),
            action: action.clone(),
        })
    }

    fn operation<A: Adapter>(&self) -> Result<Operation<'_>, ActuationError> {
        let action_type = text(&self.decision["action_type"]);
        let verb = text(&self.action["verb"]);
        if self.action["changes_state"] != true || !A::accepts_action(action_type, verb) {
            return Err(ScopeMismatch);
        }
        Ok(Operation {
            adapter: A::ID,
            action_type,
            verb,
            requested_target: text(&self.decision["target"]),
            target: self.decision["computed"]["target"]
                .as_str()
                .unwrap_or_else(|| text(&self.decision["target"])),
            arguments: &self.decision["arguments"],
        })
    }

    fn expiry(&self) -> Result<DateTime<Utc>, ActuationError> {
        text(&self.decision["valid_until"])
            .parse()
            .map_err(|_| Unauthorized)
    }
}

fn text(value: &Value) -> &str {
    value.as_str().expect("validated action field")
}

fn storage_error(error: io::Error) -> ActuationError {
    if error.kind() == io::ErrorKind::AlreadyExists {
        AlreadyIssued
    } else {
        Unavailable
    }
}
