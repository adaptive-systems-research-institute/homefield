//! Local, model-free issuance against an allow already recorded by the gate.

use std::{collections::BTreeMap, io, sync::Mutex};

use chrono::{DateTime, Utc};

use crate::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        dispatch::{Attempt, Effect},
    },
    authority::signatures::LedgerKey,
};

use ActuationError::{
    AlreadyIssued, EffectFailed, Expired, Inactive, ScopeMismatch, Unauthorized, Unavailable,
};

/// The owner implements this boundary for one estate and registers its typed
/// operations here. Only the issuer calls the effect. The implementation must
/// perform one synchronous operation on the named target using the given
/// arguments, without access to Homefield's ledger or policy storage.
pub trait LocalEstate {
    fn accepts(&self, operation: Operation<'_>) -> bool;

    /// Return the definition from this executing instance. `None` denotes a
    /// native operation. A tool with a missing definition returns `Some(Err)`.
    /// For pinned operations the registered verb identifies the tool. Lookup
    /// and apply must resolve the same instance while the issuer holds its lock.
    #[cfg(feature = "l10")]
    fn tool_definition(
        &self,
        _adapter: &str,
        _tool: &str,
    ) -> Option<io::Result<serde_json::Value>> {
        None
    }
    /// True only for a target-side release that survives withdrawal of issuer
    /// access or loss of the Homefield process.
    fn releases_without_homefield(&self, _operation: Operation<'_>) -> bool {
        false
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect>;

    /// Recover an authoritative result correlated with this decision. A
    /// matching target value alone does not establish which actor set it.
    fn recover(&mut self, _attempt: Attempt<'_>) -> io::Result<Option<Effect>> {
        Ok(None)
    }
}

struct Claim {
    expires_at: DateTime<Utc>,
    pending: bool,
}

struct State<E> {
    available: bool,
    last_time: Option<DateTime<Utc>>,
    claims: BTreeMap<String, Claim>,
    estate: E,
}

/// An owner-controlled issuer for a local estate. A single lock orders effects
/// against revocation and issuer loss. Before applying an effect, it checks
/// that the allow still matches effective signed policy. Revocation prevents
/// an effect that has yet to start. An operation already committed is governed
/// by its lifecycle.
pub struct LocalIssuer<E> {
    estate_ledger: LedgerKey,
    state: Mutex<State<E>>,
    clock: Box<dyn Fn() -> DateTime<Utc> + Send + Sync>,
}

impl<E: LocalEstate> LocalIssuer<E> {
    /// Bind this issuer to the estate's evidence key and the trusted gate clock.
    pub fn new(
        estate_ledger: LedgerKey,
        estate: E,
        clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static,
    ) -> Self {
        Self {
            estate_ledger,
            state: Mutex::new(State {
                available: true,
                last_time: None,
                claims: BTreeMap::new(),
                estate,
            }),
            clock: Box::new(clock),
        }
    }

    /// Revoke the pending use, if any. Its allow remains spent until expiry.
    pub fn revoke(&self, decision: &str) {
        if let Ok(mut state) = self.state.lock()
            && let Some(claim) = state.claims.get_mut(decision)
        {
            claim.pending = false;
        }
    }

    /// Withdrawal invalidates all pending handles. Restoring issuer access
    /// permits new decisions to obtain handles for their own effects.
    pub fn set_available(&self, available: bool) -> Result<(), ActuationError> {
        let mut state = self.state.lock().map_err(|_| Unavailable)?;
        state.available = available;
        if !available {
            for claim in state.claims.values_mut() {
                claim.pending = false;
            }
        }
        Ok(())
    }

    fn time(&self, state: &mut State<E>) -> Result<DateTime<Utc>, ActuationError> {
        let now = (self.clock)();
        if state.last_time.is_some_and(|last| now < last) {
            return Err(Unavailable);
        }
        state.last_time = Some(now);
        Ok(now)
    }

    fn confirm_window(
        &self,
        state: &mut State<E>,
        expires_at: DateTime<Utc>,
        next_policy_change: Option<DateTime<Utc>>,
    ) -> Result<DateTime<Utc>, ActuationError> {
        let now = self.time(state)?;
        if now >= expires_at {
            return Err(Expired);
        }
        if next_policy_change.is_some_and(|change| now >= change) {
            return Err(Unauthorized);
        }
        Ok(now)
    }

    pub(crate) fn ledger_key(&self) -> &LedgerKey {
        &self.estate_ledger
    }

    pub(crate) fn now(&self) -> Result<DateTime<Utc>, ActuationError> {
        let mut state = self.state.lock().map_err(|_| Unavailable)?;
        self.time(&mut state)
    }

    pub(crate) fn check_scope(
        &self,
        operation: Operation<'_>,
        requires_release: bool,
    ) -> Result<(), ActuationError> {
        let state = self.state.lock().map_err(|_| Unavailable)?;
        if !state.available {
            return Err(Unavailable);
        }
        if !state.estate.accepts(operation) {
            return Err(ScopeMismatch);
        }
        if requires_release && !state.estate.releases_without_homefield(operation) {
            return Err(Unavailable);
        }
        Ok(())
    }

    /// Load a reviewed version from this issuer's own tool instance. The
    /// signed pin attests to the exact bytes reviewed by the owner.
    #[cfg(feature = "l10")]
    pub fn load_tool_pin(
        &self,
        store: &mut super::store::AuthorityStore,
        schema: &crate::gate::facts::FactSchema,
        pin: &crate::formats::Document,
        witnesses: &[super::candidate::WitnessSeed<'_>],
    ) -> Result<super::store::ActivationReceipt, super::store::StoreError> {
        use super::store::StoreError;
        if pin.kind() != crate::formats::Kind::ToolPin || !store.matches_estate(self.ledger_key()) {
            return Err(StoreError::Rejected(
                "expected a tool pin for this issuer's estate",
            ));
        }
        let adapter = pin.value()["adapter"].as_str().expect("validated adapter");
        let tool = pin.value()["tool"].as_str().expect("validated tool");
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other(Unavailable))?;
        let now = self.time(&mut state).map_err(io::Error::other)?;
        let definition = state.estate.tool_definition(adapter, tool);
        // Inspect any effective pin before considering a replacement. A
        // failed replacement cannot erase an observed withdrawal.
        if let Err(ActuationError::Unavailable) =
            store.check_tool(adapter, tool, definition.as_ref(), None)
        {
            return Err(StoreError::Rejected("current tool state unavailable"));
        }
        let definition = definition.ok_or(StoreError::Rejected("unknown tool instance"))??;
        store.admit_tool_pin(schema, pin, &definition, now, witnesses)
    }

    /// Check an already signed version when the issuer loads a tool, including
    /// after restart. An observed mismatch withdraws the version durably.
    #[cfg(feature = "l10")]
    pub fn load_pinned_tool(
        &self,
        store: &mut super::store::AuthorityStore,
        adapter: &str,
        tool: &str,
    ) -> Result<(), ActuationError> {
        if !store.matches_estate(self.ledger_key()) {
            return Err(Unauthorized);
        }
        let state = self.state.lock().map_err(|_| Unavailable)?;
        store
            .check_tool(
                adapter,
                tool,
                state.estate.tool_definition(adapter, tool).as_ref(),
                None,
            )?
            .ok_or(Unauthorized)?;
        Ok(())
    }

    #[cfg(feature = "l10")]
    pub(crate) fn check_tool(
        &self,
        store: &mut super::store::AuthorityStore,
        operation: Operation<'_>,
        allow: &str,
    ) -> Result<Option<crate::later::l10::CheckedPin>, ActuationError> {
        let state = self.state.lock().map_err(|_| Unavailable)?;
        store.check_tool(
            operation.adapter,
            operation.verb,
            state
                .estate
                .tool_definition(operation.adapter, operation.verb)
                .as_ref(),
            Some(allow),
        )
    }

    /// The caller must hold the ledger writer and consume the durable allow
    /// before entering this boundary. Only this method lends a capability.
    pub(crate) fn issue<A: Adapter>(
        &self,
        attempt: Attempt<'_>,
        window: (DateTime<Utc>, Option<DateTime<Utc>>),
        requires_release: bool,
        adapter: &mut A,
        mut start: impl FnMut(DateTime<Utc>, &E) -> Result<Option<DateTime<Utc>>, ActuationError>,
        effect: &mut Option<Effect>,
    ) -> Result<(), ActuationError> {
        let Attempt {
            decision,
            operation: scope,
            undo_of,
            at: _,
        } = attempt;
        let (expires_at, policy_deadline) = window;
        let mut state = self.state.lock().map_err(|_| Unavailable)?;
        let now = self.time(&mut state)?;
        state.claims.retain(|_, claim| now < claim.expires_at);
        if !state.available {
            return Err(Unavailable);
        }
        self.confirm_window(&mut state, expires_at, policy_deadline)?;
        if state.claims.contains_key(decision) {
            return Err(AlreadyIssued);
        }
        state.claims.insert(
            decision.into(),
            Claim {
                expires_at,
                pending: true,
            },
        );
        drop(state);

        let _teardown = Teardown {
            issuer: self,
            decision,
        };
        let mut invoke = |operation: Operation<'_>| {
            if operation != scope {
                return Err(ScopeMismatch);
            }
            let mut state = self.state.lock().map_err(|_| Unavailable)?;
            let now = self.confirm_window(&mut state, expires_at, policy_deadline)?;
            if !state.available {
                return Err(Unavailable);
            }
            let claim = state.claims.get_mut(decision).ok_or(Inactive)?;
            if !claim.pending {
                return Err(Inactive);
            }
            claim.pending = false;
            let next_change = start(now, &state.estate)?;
            let at = self.confirm_window(&mut state, expires_at, next_change)?;
            if requires_release && !state.estate.releases_without_homefield(operation) {
                return Err(Unavailable);
            }
            *effect = Some(
                state
                    .estate
                    .apply(Attempt {
                        decision,
                        undo_of,
                        operation,
                        at,
                    })
                    .map_err(|_| EffectFailed)?,
            );
            Ok(())
        };
        let mut capability = Capability::new(&mut invoke);
        let result = adapter.execute(scope, &mut capability);
        capability.finish(result)
    }

    pub(crate) fn recover(&self, attempt: Attempt<'_>) -> Result<Option<Effect>, ActuationError> {
        let mut state = self.state.lock().map_err(|_| Unavailable)?;
        if !state.estate.accepts(attempt.operation) {
            return Err(ScopeMismatch);
        }
        state.estate.recover(attempt).map_err(|_| Unavailable)
    }
}

struct Teardown<'a, E: LocalEstate> {
    issuer: &'a LocalIssuer<E>,
    decision: &'a str,
}

impl<E: LocalEstate> Drop for Teardown<'_, E> {
    fn drop(&mut self) {
        self.issuer.revoke(self.decision);
    }
}
