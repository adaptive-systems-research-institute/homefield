//! Local, model-free issuance against an allow already recorded by the gate.

use std::{collections::BTreeMap, io, sync::Mutex};

use chrono::{DateTime, Utc};

use crate::{
    actuation::{ActuationError, Adapter, Capability, Operation},
    authority::{
        signatures::LedgerKey,
        store::{AuthorityStore, ExecutionAllow},
    },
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
    fn apply(&mut self, operation: Operation<'_>) -> io::Result<()>;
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
    ) -> Result<(), ActuationError> {
        let now = self.time(state)?;
        if now >= expires_at {
            return Err(Expired);
        }
        if next_policy_change.is_some_and(|change| now >= change) {
            return Err(Unauthorized);
        }
        Ok(())
    }

    /// Issue just in time and keep the capability in one adapter invocation.
    /// Reuse this issuer for the estate. Durable claims and execution-time gate
    /// re-evaluation belong to the dispatch path that calls this boundary.
    pub fn dispatch<A: Adapter>(
        &self,
        store: &AuthorityStore,
        decision: &str,
        adapter: &mut A,
    ) -> Result<(), ActuationError> {
        let mut state = self.state.lock().map_err(|_| Unavailable)?;
        let now = self.time(&mut state)?;
        // Retire spent entries only when an expired allow can never be
        // admitted again by this issuer, even after clock rollback.
        state.claims.retain(|_, claim| now < claim.expires_at);
        let ExecutionAllow {
            decision: allow,
            action,
            next_policy_change,
        } = store
            .execution_allow(&self.estate_ledger, decision, now)
            .ok_or(Unauthorized)?;
        let decided: DateTime<Utc> = allow["decided"]
            .as_str()
            .and_then(|value| value.parse().ok())
            .ok_or(Unauthorized)?;
        let expires_at: DateTime<Utc> = allow["valid_until"]
            .as_str()
            .and_then(|value| value.parse().ok())
            .ok_or(Unauthorized)?;
        if now >= expires_at {
            return Err(Expired);
        }
        if now < decided {
            return Err(Unauthorized);
        }
        let scope = Operation {
            adapter: A::ID,
            action_type: allow["action_type"].as_str().ok_or(Unauthorized)?,
            verb: action["verb"].as_str().ok_or(Unauthorized)?,
            target: allow["target"].as_str().ok_or(Unauthorized)?,
            arguments: &allow["arguments"],
        };
        if !state.available {
            return Err(Unavailable);
        }
        if scope.action_type != A::ACTION_TYPE || !state.estate.accepts(scope) {
            return Err(ScopeMismatch);
        }
        self.confirm_window(&mut state, expires_at, next_policy_change)?;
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

        let teardown = Teardown {
            issuer: self,
            decision,
        };
        let mut invoke = |operation: Operation<'_>| {
            if operation != scope {
                return Err(ScopeMismatch);
            }
            self.apply(store, decision, scope, expires_at)
        };
        let mut capability = Capability::new(&mut invoke);
        let result = adapter.execute(scope, &mut capability);
        let result = capability.finish(result);
        drop(teardown);
        result
    }

    fn apply(
        &self,
        store: &AuthorityStore,
        decision: &str,
        scope: Operation<'_>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ActuationError> {
        let mut state = self.state.lock().map_err(|_| Unavailable)?;
        let now = self.time(&mut state)?;
        if now >= expires_at {
            return Err(Expired);
        }
        if !state.available {
            return Err(Unavailable);
        }
        let claim = state.claims.get_mut(decision).ok_or(Inactive)?;
        if !claim.pending {
            return Err(Inactive);
        }
        claim.pending = false;
        // The adapter may have waited while a grant expired. Holding the
        // issuer lock orders this check and the effect with revocation.
        let allow = store
            .execution_allow(&self.estate_ledger, decision, now)
            .ok_or(Unauthorized)?;
        self.confirm_window(&mut state, expires_at, allow.next_policy_change)?;
        state.estate.apply(scope).map_err(|_| EffectFailed)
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
